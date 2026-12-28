package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

type tuicCachedClient struct {
	client *tuic.Client
	cancel context.CancelFunc
}

var tuicClients = protocolClientCache[*tuicCachedClient]{
	close: func(c *tuicCachedClient) {
		if c != nil && c.client != nil {
			_ = c.client.CloseWithError(errors.New("tuic: idle close"))
		}
		if c != nil && c.cancel != nil {
			c.cancel()
		}
	},
}

// dialTUIC opens one TCP stream through a TUIC v5 UDP/QUIC client. A private
// client context owns background work; the per-call context owns only setup.
func dialTUIC(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	if p == nil {
		return nil, errors.New("tuic: nil proxy")
	}
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("tuic: unsupported network %q", network)
	}
	if timeout <= 0 {
		return nil, errors.New("tuic: non-positive timeout")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !isTUICSchema(p.Schema) {
		return nil, errors.New("tuic: wrong proxy schema")
	}
	if p.Port <= 0 || p.Port > 65535 || strings.TrimSpace(p.Host) == "" {
		return nil, errors.New("tuic: invalid server address")
	}
	m := tuicNormalizeMeta(p.GetTUIC())
	uuidText, ok := parseTUICUUID(m.UUID)
	if !ok {
		return nil, errors.New("tuic: invalid UUID")
	}
	var uuid [16]byte
	if err := parseTUICUUIDBytes(uuidText, &uuid); err != nil {
		return nil, errors.New("tuic: invalid UUID")
	}

	serverHost := strings.Trim(strings.TrimSpace(p.Host), "[]")
	serverName := strings.TrimSpace(m.SNI)
	if serverName == "" {
		serverName = serverHost
	}
	alpn := splitTUICALPN(m.ALPN)
	if len(alpn) == 0 {
		alpn = []string{tuicALPN}
	}
	tlsConfig := &tuicTLSConfig{cfg: &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: m.Insecure, // #nosec G402 -- proxy nodes are self-signed; REALITY authenticates separately
		MinVersion:         tls.VersionTLS12,
		NextProtos:         alpn,
	}}
	cached, release, err := tuicClients.acquire(p.Key(), func() (*tuicCachedClient, error) {
		clientCtx, clientCancel := context.WithCancel(context.Background())
		client, err := tuic.NewClient(tuic.ClientOptions{
			Context:           clientCtx,
			Dialer:            N.SystemDialer,
			ServerAddress:     M.ParseSocksaddrHostPort(serverHost, uint16(p.Port)), // #nosec G115 -- port is validated to 1..65535 above.
			TLSConfig:         tlsConfig,
			CongestionControl: m.Congestion,
			ZeroRTTHandshake:  m.ZeroRTT,
			Heartbeat:         m.Heartbeat,
			UUID:              uuid,
			Password:          m.Password,
			UDPStream:         false,
		})
		if err != nil {
			clientCancel()
			return nil, fmt.Errorf("tuic: create client: %w", err)
		}
		return &tuicCachedClient{client: client, cancel: clientCancel}, nil
	})
	if err != nil {
		return nil, err
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, timeout)
	defer dialCancel()
	target, err := tuicSocksaddr(addr)
	if err != nil {
		release()
		return nil, fmt.Errorf("tuic: invalid target address: %w", err)
	}
	type dialResult struct {
		conn net.Conn
		err  error
	}
	resultCh := make(chan dialResult, 1)
	go func() {
		defer RecoverPanic("tuic dial")
		conn, err := cached.client.DialConn(dialCtx, target)
		GuardedSend(resultCh, dialResult{conn: conn, err: err})
	}()
	select {
	case r := <-resultCh:
		if r.err != nil {
			tuicClients.invalidate(p.Key(), cached)
			release()
			return nil, fmt.Errorf("tuic: open target stream: %w", r.err)
		}
		return &tuicConn{Conn: &eofDataConn{Conn: r.conn}, release: release}, nil
	case <-dialCtx.Done():
		dialCancel()
		// A late successful DialConn may still land in resultCh; close the
		// stream it returns instead of leaking it.
		go func() {
			r := <-resultCh
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		tuicClients.invalidate(p.Key(), cached)
		release()
		return nil, fmt.Errorf("tuic: connect timeout or canceled: %w", dialCtx.Err())
	}
}

func parseTUICUUIDBytes(value string, out *[16]byte) error {
	compact := strings.ReplaceAll(value, "-", "")
	raw, err := hexDecodeTUIC(compact)
	if err != nil || len(raw) != 16 || out == nil {
		return errors.New("invalid UUID")
	}
	copy(out[:], raw)
	return nil
}

func hexDecodeTUIC(value string) ([]byte, error) {
	if len(value)%2 != 0 {
		return nil, errors.New("odd hex")
	}
	out := make([]byte, len(value)/2)
	for i := range out {
		hi, okHi := hexNibbleTUIC(value[2*i])
		lo, okLo := hexNibbleTUIC(value[2*i+1])
		if !okHi || !okLo {
			return nil, errors.New("bad hex")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexNibbleTUIC(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func tuicSocksaddr(addr string) (M.Socksaddr, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil || strings.TrimSpace(host) == "" {
		return M.Socksaddr{}, errors.New("expected host:port")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return M.Socksaddr{}, errors.New("invalid port")
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		host = ip.String()
	}
	return M.ParseSocksaddrHostPort(host, uint16(port)), nil
}

func splitTUICALPN(value string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func tuicNormalizeMeta(m TUICMeta) TUICMeta {
	m.UUID = strings.TrimSpace(m.UUID)
	if canonical, ok := parseTUICUUID(m.UUID); ok {
		m.UUID = canonical
	}
	m.SNI = strings.TrimSpace(m.SNI)
	if normalized, ok := normalizeTUICALPN(m.ALPN); ok {
		m.ALPN = normalized
	} else {
		m.ALPN = tuicALPN
	}
	m.Congestion = strings.ToLower(strings.TrimSpace(m.Congestion))
	if !validTUICCongestion(m.Congestion) {
		m.Congestion = "cubic"
	}
	m.UDPRelay = strings.ToLower(strings.TrimSpace(m.UDPRelay))
	if !validTUICUDPRelay(m.UDPRelay) {
		m.UDPRelay = "native"
	}
	if m.Heartbeat <= 0 {
		m.Heartbeat = 10 * time.Second
	}
	return m
}

// tuicTLSConfig adapts crypto/tls to sing-quic's sing-tls interface without
// pulling in sing-box. QUIC uses STDConfig directly; Client/Server are kept
// complete for callers and tests.
type tuicTLSConfig struct {
	cfg              *tls.Config
	handshakeTimeout time.Duration
}

type tuicTLSConn struct{ *tls.Conn }

func (t *tuicTLSConfig) ServerName() string { return t.cfg.ServerName }
func (t *tuicTLSConfig) SetServerName(name string) {
	t.cfg.ServerName = name
}
func (t *tuicTLSConfig) NextProtos() []string { return append([]string(nil), t.cfg.NextProtos...) }
func (t *tuicTLSConfig) SetNextProtos(protos []string) {
	t.cfg.NextProtos = append([]string(nil), protos...)
}
func (t *tuicTLSConfig) HandshakeTimeout() time.Duration     { return t.handshakeTimeout }
func (t *tuicTLSConfig) SetHandshakeTimeout(d time.Duration) { t.handshakeTimeout = d }
func (t *tuicTLSConfig) STDConfig() (*tls.Config, error)     { return t.cfg.Clone(), nil }
func (t *tuicTLSConfig) Client(conn net.Conn) (aTLS.Conn, error) {
	return &tuicTLSConn{Conn: tls.Client(conn, t.cfg.Clone())}, nil
}

func (t *tuicTLSConfig) Server(conn net.Conn) (aTLS.Conn, error) {
	return &tuicTLSConn{Conn: tls.Server(conn, t.cfg.Clone())}, nil
}

func (t *tuicTLSConfig) Clone() aTLS.Config {
	cloned := *t
	cloned.cfg = t.cfg.Clone()
	return &cloned
}
func (t *tuicTLSConfig) Start() error { return nil }
func (t *tuicTLSConfig) Close() error { return nil }

// tuicConn closes the stream and releases its reference to the shared client.
type tuicConn struct {
	net.Conn
	release   func()
	closeOnce sync.Once
}

func (c *tuicConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.Conn != nil {
			err = c.Conn.Close()
		}
		if c.release != nil {
			c.release()
		}
	})
	return err
}

// CloseWrite forwards a half-close when the TUIC stream exposes one.
func (c *tuicConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
