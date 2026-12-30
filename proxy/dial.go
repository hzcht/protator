package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	utls "github.com/metacubex/utls"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/websocket"
	"h12.io/socks"
)

// proxyDialer is the common signature of every non-plain-HTTP tunnel dialer.
type proxyDialer func(*Proxy, time.Duration, context.Context, string, string) (net.Conn, error)

// proxyDialerFor returns the protocol-specific dialer and whether p needs a
// custom dialer. http/https return false because net/http's ProxyURL already
// handles CONNECT; keeping this table in one place means a new protocol adds
// one case instead of editing dialProxy and checker_probe separately.
func proxyDialerFor(schema string) (proxyDialer, bool) {
	switch schema {
	case "socks4", "socks5":
		return socksDialTimeout, true
	case "vless":
		return dialVLESS, true
	case "vmess":
		return dialVMess, true
	case "trojan":
		return dialTrojan, true
	case "ss":
		return dialShadowsocks, true
	case "hy2", "hysteria2":
		return dialHysteria2, true
	case "tuic":
		return dialTUIC, true
	default:
		return nil, false
	}
}

// dialProxy opens a TCP connection to addr tunnelling through proxy p.
// Works for http/https (CONNECT), socks4/socks5, vless, trojan, shadowsocks,
// hysteria2 and tuic.
func dialProxy(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	if dial, ok := proxyDialerFor(p.Schema); ok {
		return dial(p, timeout, ctx, network, addr)
	}
	return connectHTTPProxy(p, timeout, ctx, network, addr)
}

// connectHTTPProxy establishes a CONNECT tunnel through an http/https proxy.
func connectHTTPProxy(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := dialTCP(ctx, timeout, network, p.Addr())
	if err != nil {
		return nil, err
	}

	if p.Schema == "https" {
		tconn := tls.Client(conn, &tls.Config{
			ServerName:         p.Host,
			InsecureSkipVerify: true, // #nosec G402 -- proxy nodes are self-signed; REALITY authenticates separately
		})
		_ = tconn.SetDeadline(time.Now().Add(timeout))
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = tconn.SetDeadline(time.Time{})
		conn = tconn
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\nProxy-Connection: keep-alive\r\n"
	if user, pass, ok := p.authUserinfo(); ok {
		// RFC 7617 Basic auth for the proxy itself (not the target). The
		// values are the percent-decoded userinfo; without the header a
		// credentialed proxy answers 407 and the tunnel never comes up.
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	status, err := readCONNECTResponse(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if status != 200 {
		_ = conn.Close()
		return nil, errors.New("proxy CONNECT rejected with status " + strconv.Itoa(status))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// readCONNECTResponse reads and drains the proxy's HTTP/1.x reply, returning
// the status code.
func readCONNECTResponse(conn net.Conn) (int, error) {
	const bufSize = 512
	buf := make([]byte, bufSize)
	var resp []byte
	// scanned is the prefix of resp already searched for the header
	// terminator. The next search starts three bytes back so a terminator
	// split across two reads is still found; rescanning the whole buffer
	// after every Read made a fragmented reply quadratic.
	scanned := 0
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			resp = append(resp, buf[:n]...)
			from := scanned - 3
			if from < 0 {
				from = 0
			}
			if bytes.Contains(resp[from:], []byte("\r\n\r\n")) {
				break
			}
			scanned = len(resp)
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0, errors.New("proxy closed during CONNECT")
			}
			return 0, err
		}
		// n == 0 with err == nil is legal for an io.Reader; the read
		// deadline set by the caller is the only thing that bounds this
		// loop, so there is nothing extra to guard here.
		if len(resp) > 8192 {
			return 0, errors.New("proxy sent oversized CONNECT reply")
		}
	}
	return parseHTTPStatus(resp)
}

func parseHTTPStatus(b []byte) (int, error) {
	// "HTTP/1.1 200 Connection established\r\n"
	if len(b) < 12 {
		return 0, errors.New("short CONNECT reply")
	}
	i := 0
	for i < len(b) && b[i] != ' ' {
		i++
	}
	if i >= len(b) {
		return 0, errors.New("malformed CONNECT reply")
	}
	i++
	var code int
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		code = code*10 + int(b[i]-'0')
		i++
	}
	if code == 0 {
		return 0, errors.New("malformed CONNECT reply status")
	}
	return code, nil
}

// socksDialRes is the outcome of one background SOCKS dial.
type socksDialRes struct {
	conn net.Conn
	err  error
}

// socksDialTimeout bounds h12.io/socks's blocking dial.
//
// The timeout has to be handed to the library as a query parameter, not just
// enforced by the select below: h12.io/socks only sets deadlines on the socket
// when cfg.Timeout > 0, so without ?timeout= the connect, the greeting and the
// SOCKS handshake all run unbounded. The select still returns on time, but the
// abandoned goroutine below then parks on an operation that can take minutes —
// which is how a scraped proxy that accepts TCP and ignores the greeting leaks
// a goroutine and a socket per attempt.
func socksDialTimeout(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	// Chained mode cannot use h12.io/socks (it dials on its own): reach the
	// socks5 pool proxy through the chain and run the CONNECT handshake over
	// that conn. socks4 has no chain support.
	if ch := chainFrom(ctx); ch != nil {
		if p.Schema != "socks5" {
			return nil, errors.New("socks4 upstream is not supported with server.chain_proxy")
		}
		conn, err := dialTCP(ctx, timeout, "tcp", p.Addr())
		if err != nil {
			return nil, err
		}
		user, pass, hasAuth := p.authUserinfo()
		if err := socks5ConnectHandshake(conn, timeout, user, pass, hasAuth, addr); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	dial := socks.Dial(socksProxyURL(p, timeout))
	ch := make(chan socksDialRes, 1)
	go func() {
		// The send must be unconditional: a recovered panic skipped it, and
		// closeLateSocksDial (started on the timeout/cancel paths) parked on
		// <-ch forever — the single-slot channel is a fixed-count handoff and
		// needs the same GuardedSend shape as the checker's sub-probes.
		var res socksDialRes
		defer func() {
			RecoverPanic("socks: dial")
			ch <- res
		}()
		res.conn, res.err = dial(network, addr)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err == nil && r.conn != nil {
			// The library armed socket deadlines for its own handshake and
			// clears them on the socks4 path only — socks5 returns the conn
			// still carrying them. Nothing downstream refreshes a *write*
			// deadline, so leaving it armed means the first client write at
			// dial_timeout (5s on the serving path) fails with i/o timeout and
			// every long session dies. Clear them here.
			if err := r.conn.SetDeadline(time.Time{}); err != nil {
				_ = r.conn.Close()
				return nil, err
			}
		}
		return r.conn, r.err
	case <-ctx.Done():
		closeLateSocksDial(ch)
		return nil, ctx.Err()
	case <-timer.C:
		closeLateSocksDial(ch)
		return nil, errSocksDialTimeout
	}
}

// socksProxyURL is the proxy address with h12.io/socks's timeout query
// parameter appended, so the library bounds its own socket operations.
func socksProxyURL(p *Proxy, timeout time.Duration) string {
	return p.URL() + "?timeout=" + timeout.String()
}

// closeLateSocksDial reaps a dial that finished after the caller gave up, so
// its connection is closed rather than leaked. The library's own deadline
// bounds how long this parks.
func closeLateSocksDial(ch <-chan socksDialRes) {
	go func() {
		defer RecoverPanic("socks: late dial cleanup")
		if r := <-ch; r.conn != nil {
			_ = r.conn.Close()
		}
	}()
}

// dialVLESS establishes a VLESS connection through a VLESS proxy.
// The wire header/response/Vision framing is implemented by sing-vmess; this
// function only owns the TLS/REALITY handshake and the target endpoint.
func dialVLESS(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	if !p.IsVLESS() || p.GetVLESSUUID() == "" {
		return nil, errors.New("VLESS UUID required")
	}
	if _, err := parseUUID(p.GetVLESSUUID()); err != nil {
		return nil, err
	}
	flow := p.GetVLESSFlow()
	if flow != "" && flow != vlessFlowVision {
		return nil, fmt.Errorf("unsupported VLESS flow %q", flow)
	}
	transport, wsPath, wsHost := p.GetTransport()
	if transport != "" && transport != "ws" {
		return nil, fmt.Errorf("unsupported VLESS transport %q", transport)
	}
	if transport == "ws" && flow != "" {
		return nil, fmt.Errorf("VLESS flow %q is not supported over ws", flow)
	}
	if flow == vlessFlowVision && p.GetVLESSNoTLS() {
		return nil, errors.New("VLESS Vision requires TLS 1.3 or REALITY")
	}
	if flow == vlessFlowVision && !vlessVisionSupported {
		return nil, errors.New("VLESS Vision requires a build with -tags with_utls")
	}

	rawConn, err := dialTCP(ctx, timeout, network, p.Addr())
	if err != nil {
		return nil, err
	}
	closeOnError := func(err error) (net.Conn, error) {
		_ = rawConn.Close()
		return nil, err
	}

	sni := p.GetVLESSSNI()
	if sni == "" {
		sni = strings.Trim(strings.TrimSpace(p.Host), "[]")
	}

	tconn := rawConn
	if !p.GetVLESSNoTLS() {
		nextProtos := []string{"h2", "http/1.1"}
		if transport == "ws" {
			nextProtos = []string{"http/1.1"}
		}
		tlsConfig := &utls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // REALITY authenticates separately; standard VLESS lists use self-signed nodes.
			NextProtos:         nextProtos,
			MinVersion:         utls.VersionTLS12,
		}
		if p.GetVLESSPbk() != "" {
			uconn, realityErr := dialVLESSReality(rawConn, ctx, timeout, sni, p.GetVLESSPbk(), p.GetVLESSSid(), p.GetVLESSFP(), tlsConfig)
			if realityErr != nil {
				return closeOnError(realityErr)
			}
			tconn = uconn
		} else {
			uconn := utls.UClient(rawConn, tlsConfig, vlessUTLSFingerprint(p.GetVLESSFP()))
			_ = uconn.SetDeadline(time.Now().Add(timeout))
			if err := uconn.HandshakeContext(ctx); err != nil {
				_ = uconn.Close()
				return closeOnError(err)
			}
			_ = uconn.SetDeadline(time.Time{})
			if flow == vlessFlowVision && uconn.ConnectionState().Version != utls.VersionTLS13 {
				_ = uconn.Close()
				return closeOnError(errors.New("VLESS Vision requires TLS 1.3"))
			}
			tconn = uconn
		}
	}

	if transport == "ws" {
		wsConn, err := wrapWSConn(tconn, timeout, p, wsPath, wsHost)
		if err != nil {
			_ = tconn.Close()
			return nil, err
		}
		tconn = wsConn
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		_ = tconn.Close()
		return nil, fmt.Errorf("invalid VLESS target address: %w", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		_ = tconn.Close()
		return nil, fmt.Errorf("invalid VLESS target port %q", portStr)
	}
	client, err := vless.NewClient(p.GetVLESSUUID(), flow, logger.NOP())
	if err != nil {
		_ = tconn.Close()
		return nil, fmt.Errorf("VLESS: %w", err)
	}
	if err := tconn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = tconn.Close()
		return nil, err
	}
	conn, err := client.DialConn(tconn, M.ParseSocksaddrHostPort(host, uint16(port))) // #nosec G115 -- port is validated to 1..65535.
	if err != nil {
		_ = tconn.Close()
		return nil, err
	}
	if err := tconn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// `spider`/`spiderX` is REALITY anti-probing configuration; it is not
	// emitted as bytes on the VLESS data stream.
	return conn, nil
}

// parseUUID parses a UUID string (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx) to 16 bytes.
func parseUUID(s string) ([]byte, error) {
	// Remove hyphens
	clean := make([]byte, 0, 32)
	for i := 0; i < len(s); i++ {
		if s[i] != '-' {
			clean = append(clean, s[i])
		}
	}
	if len(clean) != 32 {
		return nil, errors.New("invalid UUID length")
	}
	var out [16]byte
	if _, err := hex.Decode(out[:], clean); err != nil {
		return nil, err
	}
	return out[:], nil
}

// dialTrojan establishes a Trojan connection through a trojan proxy.
// Protocol: TCP dial -> TLS handshake (or plaintext when security=none) ->
// trojan request (HEX(SHA224(password)) CRLF CMD ATYP ADDR PORT CRLF) ->
// the tunnel. Trojan sends no handshake reply: a wrong password just gets
// the connection closed, so dial success only means "the server is there" —
// real proof comes from the exit-IP fetch (checker) or the first tunneled
// byte (serving path).
//
// TLS uses the stdlib, not uTLS: trojan mimics plain HTTPS and has no
// REALITY-style fingerprint dance (reality entries are rejected at
// extraction). InsecureSkipVerify is the norm here, same as the VLESS
// standard path: these lists are full of self-signed nodes.
func dialTrojan(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	pw := p.GetTrojanPassword()
	if pw == "" {
		return nil, errors.New("trojan password required")
	}
	// The password is stored in URL form (still percent-encoded); the server
	// hashes the decoded bytes. A stored form that does not decode is used
	// as-is rather than failing: hashing something is strictly more useful
	// than refusing to dial.
	if decoded, err := url.QueryUnescape(pw); err == nil {
		pw = decoded
	}
	sum := sha256.Sum224([]byte(pw))

	transport, wsPath, wsHost := p.GetTransport()
	if transport != "" && transport != "ws" {
		return nil, fmt.Errorf("unsupported trojan transport %q", transport)
	}
	conn, err := dialTCP(ctx, timeout, network, p.Addr())
	if err != nil {
		return nil, err
	}
	if !p.GetTrojanNoTLS() {
		sni := p.GetTrojanSNI()
		if sni == "" {
			// The TLS peer is the trojan server, not the destination: fall
			// back to the proxy host, never to the tunneled target.
			sni = p.Host
		}
		tlsConfig := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // #nosec G402 -- proxy nodes are self-signed; REALITY authenticates separately
		}
		if transport == "ws" {
			tlsConfig.NextProtos = []string{"http/1.1"}
		}
		tconn := tls.Client(conn, tlsConfig)
		_ = tconn.SetDeadline(time.Now().Add(timeout))
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = tconn.SetDeadline(time.Time{})
		conn = tconn
	}
	if transport == "ws" {
		wsConn, err := wrapWSConn(conn, timeout, p, wsPath, wsHost)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wsConn
	}
	if err := trojanHandshake(conn, sum[:], addr, timeout); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// dialVMess establishes a VMess connection through a VMess proxy. The root
// sing-vmess package implements the VMess AEAD header and stream; TLS and the
// optional WebSocket upgrade wrap the transport below it.
func dialVMess(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	uuid := p.GetVMessUUID()
	if !p.IsVMess() || uuid == "" {
		return nil, errors.New("VMess UUID required")
	}
	if _, err := parseUUID(uuid); err != nil {
		return nil, err
	}
	transport, wsPath, wsHost := p.GetTransport()
	if transport != "" && transport != "ws" {
		return nil, fmt.Errorf("unsupported VMess transport %q", transport)
	}
	security := p.GetVMessSecurity()
	if security == "" {
		security = "auto"
	}
	rawConn, err := dialTCP(ctx, timeout, network, p.Addr())
	if err != nil {
		return nil, err
	}
	closeOnError := func(err error) (net.Conn, error) {
		_ = rawConn.Close()
		return nil, err
	}
	tconn := rawConn
	if !p.GetVMessNoTLS() {
		sni := p.GetVMessSNI()
		if sni == "" {
			sni = strings.Trim(strings.TrimSpace(p.Host), "[]")
		}
		nextProtos := []string{"h2", "http/1.1"}
		if transport == "ws" {
			nextProtos = []string{"http/1.1"}
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // #nosec G402 -- proxy nodes are self-signed
			NextProtos:         nextProtos,
		})
		_ = tlsConn.SetDeadline(time.Now().Add(timeout))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = tlsConn.Close()
			return closeOnError(err)
		}
		_ = tlsConn.SetDeadline(time.Time{})
		tconn = tlsConn
	}
	if transport == "ws" {
		wsConn, err := wrapWSConn(tconn, timeout, p, wsPath, wsHost)
		if err != nil {
			_ = tconn.Close()
			return nil, err
		}
		tconn = wsConn
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		_ = tconn.Close()
		return nil, fmt.Errorf("invalid VMess target address: %w", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		_ = tconn.Close()
		return nil, fmt.Errorf("invalid VMess target port %q", portStr)
	}
	client, err := vmess.NewClient(uuid, security, p.GetVMessAlterID())
	if err != nil {
		_ = tconn.Close()
		return nil, fmt.Errorf("VMess: %w", err)
	}
	if err := tconn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = tconn.Close()
		return nil, err
	}
	conn, err := client.DialConn(tconn, M.ParseSocksaddrHostPort(host, uint16(port))) // #nosec G115 -- port is validated to 1..65535.
	if err != nil {
		_ = tconn.Close()
		return nil, err
	}
	if err := tconn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// wrapWSConn performs the WebSocket HTTP/1.1 upgrade announced by VLESS/Trojan
// entries (type=ws) over an already-established TCP/TLS connection. The
// returned websocket.Conn implements net.Conn; VLESS/Trojan frames travel as
// WebSocket frames on top of it.
func wrapWSConn(conn net.Conn, timeout time.Duration, p *Proxy, path, hostHeader string) (net.Conn, error) {
	if path == "" {
		path = "/"
	}
	if path[0] != '/' {
		path = "/" + path
	}
	if hostHeader == "" {
		hostHeader = strings.Trim(strings.TrimSpace(p.Host), "[]")
	}
	location, err := url.Parse("ws://" + hostHeader + path)
	if err != nil || location.Host == "" {
		return nil, fmt.Errorf("invalid ws transport path/host")
	}
	origin := &url.URL{Scheme: "http", Host: hostHeader}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	ws, err := websocket.NewClient(&websocket.Config{
		Location: location,
		Origin:   origin,
		Version:  websocket.ProtocolVersionHybi13,
	}, conn)
	if err != nil {
		return nil, fmt.Errorf("ws handshake: %w", err)
	}
	if err := ws.SetDeadline(time.Time{}); err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ws, nil
}

// dialFailClass is the operator-facing cause of a failed dial.
type dialFailClass int

const (
	dialFailOther dialFailClass = iota
	dialFailTimeout
	dialFailRefused
	dialFailTLS
	dialFailReset
)

// errSocksDialTimeout is the sentinel for the h12.io/socks path, which reports
// its own deadline as a plain error rather than a net.Error.
var errSocksDialTimeout = errors.New("socks dial timeout")

// classifyDialErr buckets a dial error into the handful of causes an operator
// can act on. The classes are ordered by how much they explain: a deadline is
// a timeout even when the inner error looks like a reset, and "the peer is not
// speaking TLS" is a property of the upstream, not of the target.
func classifyDialErr(err error) dialFailClass {
	if err == nil {
		return dialFailOther
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return dialFailTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errSocksDialTimeout) {
		return dialFailTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return dialFailRefused
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return dialFailReset
	}
	var recErr tls.RecordHeaderError
	var unknownCA x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &recErr) || errors.As(err, &unknownCA) ||
		errors.As(err, &hostnameErr) || errors.As(err, &certInvalid) {
		return dialFailTLS
	}
	return dialFailOther
}

// countDialFailure records one dial failure: the shared total plus exactly one
// class counter, so the classes always add up to dial_failures_total.
func countDialFailure(err error) {
	Stats.DialFailures.Add(1)
	switch classifyDialErr(err) {
	case dialFailTimeout:
		Stats.DialTimeout.Add(1)
	case dialFailRefused:
		Stats.DialRefused.Add(1)
	case dialFailTLS:
		Stats.DialTLS.Add(1)
	case dialFailReset:
		Stats.DialReset.Add(1)
	default:
		Stats.DialOther.Add(1)
	}
}

// trojanHandshake writes the trojan request for target addr: the hex SHA224
// of the password, CRLF, CONNECT command, SOCKS-style address, CRLF.
func trojanHandshake(conn net.Conn, pwHash []byte, addr string, timeout time.Duration) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid trojan target port %q", portStr)
	}
	if len(host) > 255 {
		return fmt.Errorf("destination host too long for trojan handshake: %d bytes (max 255)", len(host))
	}
	// 56 (hex hash) + 2 + 1 + up to 1+1+255 + 2 + 2.
	var buf [56 + 2 + 1 + 1 + 1 + 255 + 2 + 2]byte
	n := 0
	n += hex.Encode(buf[n:], pwHash)
	copy(buf[n:], "\r\n")
	n += 2
	buf[n] = 0x01 // CONNECT
	n++
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		buf[n] = 0x01 // IPv4
		n++
		copy(buf[n:], ip.To4())
		n += 4
	case ip != nil:
		buf[n] = 0x04 // IPv6
		n++
		copy(buf[n:], ip.To16())
		n += 16
	default:
		buf[n] = 0x03 // domain
		n++
		buf[n] = byte(len(host)) // #nosec G115 -- host is bounded to 255 above.
		n++
		copy(buf[n:], host)
		n += len(host)
	}
	binary.BigEndian.PutUint16(buf[n:], uint16(port)) // #nosec G115 -- port is validated to 1..65535.
	n += 2
	copy(buf[n:], "\r\n")
	n += 2

	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := conn.Write(buf[:n]); err != nil {
		return err
	}
	// Same rule as vlessHandshake: the tunnel is long-lived from here, and
	// an armed write deadline kills sessions that write later than that.
	return conn.SetDeadline(time.Time{})
}
