package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	hy2client "github.com/hzcht/protator/third_party/hysteria/client"
)

// hy2Schema is the canonical schema; hysteria2 is accepted as an input alias.
const hy2Schema = "hy2"

var hy2Clients = protocolClientCache[hy2client.Client]{
	close: func(c hy2client.Client) { _ = c.Close() },
}

func isHy2Schema(s string) bool { return s == "hy2" || s == "hysteria2" }

func appendHy2URL(buf []byte, p *Proxy) []byte {
	buf = append(buf, hy2Schema...)
	buf = append(buf, "://"...)
	if a := p.GetHy2Auth(); a != "" {
		buf = append(buf, hy2EscapeUserinfo(a)...)
		buf = append(buf, '@')
	}
	buf = append(buf, p.Addr()...)
	sep := byte('?')
	if sni := p.GetHy2SNI(); sni != "" {
		buf = append(buf, sep)
		buf = append(buf, "sni="...)
		buf = append(buf, url.QueryEscape(sni)...)
		sep = '&'
	}
	if p.GetHy2Insecure() {
		buf = append(buf, sep)
		buf = append(buf, "insecure=1"...)
	}
	return buf
}

func hy2EscapeUserinfo(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func hy2IdentityQuery(sni string, insecure bool) string {
	var params []string
	if sni != "" {
		params = append(params, "sni="+url.QueryEscape(sni))
	}
	if insecure {
		params = append(params, "insecure=1")
	}
	if len(params) == 0 {
		return ""
	}
	return "?" + strings.Join(params, "&")
}

// parseHysteria2URL parses hy2:// and hysteria2:// share links. The userinfo
// (or auth query) is Hysteria2 auth; sni/peer and insecure mirror common
// publishers. Obfuscated Salamander and port-hopping forms are not emitted
// because this dialer does not implement those transports.
func parseHysteria2URL(token string) (Candidate, bool) {
	u, err := url.Parse(strings.TrimSpace(token))
	if err != nil || !isHy2Schema(strings.ToLower(u.Scheme)) {
		return Candidate{}, false
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" || !validShareHost(host) {
		return Candidate{}, false
	}
	p, ok := parsePort(port)
	if !ok {
		return Candidate{}, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Candidate{}, false
	}
	auth := ""
	if u.User != nil {
		auth = u.User.Username()
		if rawPassword, hasPassword := u.User.Password(); hasPassword {
			auth = auth + ":" + rawPassword
		}
	}
	if qa := q.Get("auth"); qa != "" {
		auth = qa
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	insecure := false
	for _, key := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify", "skip_cert_verify"} {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			parsed, err := strconv.ParseBool(v)
			if err != nil {
				if v == "1" || strings.EqualFold(v, "yes") || strings.EqualFold(v, "on") {
					parsed = true
				} else if v != "0" && !strings.EqualFold(v, "no") && !strings.EqualFold(v, "off") {
					return Candidate{}, false
				}
			}
			insecure = parsed
		}
	}
	// Reject transports we do not implement rather than silently connecting
	// without obfuscation or port hopping.
	if obfs := strings.TrimSpace(q.Get("obfs")); obfs != "" && !strings.EqualFold(obfs, "none") {
		return Candidate{}, false
	}
	if strings.TrimSpace(q.Get("obfs-password")) != "" || strings.TrimSpace(q.Get("obfs_password")) != "" {
		return Candidate{}, false
	}
	if strings.TrimSpace(q.Get("mport")) != "" || strings.TrimSpace(q.Get("mhop")) != "" || strings.TrimSpace(q.Get("hop")) != "" {
		return Candidate{}, false
	}
	if strings.TrimSpace(q.Get("pinSHA256")) != "" || strings.TrimSpace(q.Get("pin_sha256")) != "" {
		return Candidate{}, false
	}
	return Candidate{
		Schema:      hy2Schema,
		Host:        host,
		Port:        p,
		Hy2Auth:     auth,
		Hy2SNI:      sni,
		Hy2Insecure: insecure,
	}, true
}

// dialHysteria2 opens one TCP stream through a Hysteria2 QUIC connection.
// No TCP pre-dial is valid for a Hysteria2 server; NewClient performs UDP
// QUIC + HTTP/3 authentication and dialHysteria2 enforces timeout itself.
func dialHysteria2(p *Proxy, timeout time.Duration, ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "" && network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("hysteria2: unsupported network %q", network)
	}
	if p == nil || p.Host == "" || p.Port < 1 || p.Port > 65535 {
		return nil, errors.New("hysteria2: bad server address")
	}
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("hysteria2: empty target address")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("hysteria2: bad target address: %w", err)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	serverAddr, err := resolveHy2Server(ctx, p.Addr())
	if err != nil {
		return nil, fmt.Errorf("hysteria2: resolve server: %w", err)
	}
	connectTimeout := timeout - time.Since(start)
	if connectTimeout <= 0 {
		return nil, errors.New("hysteria2: connect timeout")
	}
	c, release, err := hy2Clients.acquire(p.Key(), func() (hy2client.Client, error) {
		return newHy2Client(ctx, p, serverAddr, connectTimeout)
	})
	if err != nil {
		return nil, err
	}
	remaining := timeout - time.Since(start)
	if remaining <= 0 {
		hy2Clients.invalidate(p.Key(), c)
		release()
		return nil, errors.New("hysteria2: connect timeout")
	}
	stream, err := openHy2Stream(ctx, c, addr, remaining)
	if err != nil {
		hy2Clients.invalidate(p.Key(), c)
		release()
		return nil, fmt.Errorf("hysteria2: open target stream: %w", err)
	}
	return &hy2Conn{Conn: &eofDataConn{Conn: stream}, release: release}, nil
}

// resolveHy2Server resolves with the caller's context; net.ResolveUDPAddr has
// no cancellation and could outlive the whole dial on a stalled DNS server.
func resolveHy2Server(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portText)
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: port}, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address for %s", host)
	}
	chosen := ips[0]
	for _, ip := range ips {
		if ip.Is4() {
			chosen = ip
			break
		}
	}
	return &net.UDPAddr{IP: net.IP(chosen.AsSlice()), Port: port}, nil
}

func openHy2Stream(ctx context.Context, c hy2client.Client, addr string, timeout time.Duration) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	ch := make(chan result)
	cancel := make(chan struct{})
	go func() {
		conn, err := c.TCP(addr)
		if err != nil {
			select {
			case ch <- result{err: err}:
			case <-cancel:
			}
			return
		}
		select {
		case ch <- result{conn: conn}:
		case <-cancel:
			_ = conn.Close()
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		return r.conn, nil
	case <-ctx.Done():
		close(cancel)
		return nil, ctx.Err()
	case <-timer.C:
		close(cancel)
		return nil, fmt.Errorf("timeout after %s", timeout)
	}
}

func newHy2Client(ctx context.Context, p *Proxy, serverAddr net.Addr, timeout time.Duration) (hy2client.Client, error) {
	serverName := p.GetHy2SNI()
	if serverName == "" {
		serverName = strings.Trim(strings.TrimSpace(p.Host), "[]")
	}
	factory := &hy2ConnFactory{timeout: timeout, network: "udp6"}
	if ua, ok := serverAddr.(*net.UDPAddr); ok && ua.IP.To4() != nil {
		factory.network = "udp4"
	}
	cfg := &hy2client.Config{
		ConnFactory: factory,
		ServerAddr:  serverAddr,
		Auth:        p.GetHy2Auth(),
		TLSConfig: hy2client.TLSConfig{
			ServerName:         serverName,
			InsecureSkipVerify: p.GetHy2Insecure(),
		},
		QUICConfig: hy2client.QUICConfig{
			MaxIdleTimeout:          30 * time.Second,
			KeepAlivePeriod:         10 * time.Second,
			DisableChromeParrot:     true,
			DisableGSO:              true,
			DisablePathMTUDiscovery: true,
		},
		CongestionConfig: hy2client.CongestionConfig{Type: "bbr"},
	}
	type result struct {
		c   hy2client.Client
		err error
	}
	ch := make(chan result)
	cancel := make(chan struct{})
	go func() {
		c, _, err := hy2client.NewClient(cfg)
		if err != nil {
			select {
			case ch <- result{err: err}:
			case <-cancel:
			}
			return
		}
		select {
		case ch <- result{c: c}:
		case <-cancel:
			_ = c.Close()
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			factory.close()
			return nil, fmt.Errorf("hysteria2: connect: %w", r.err)
		}
		factory.clearDeadline()
		return r.c, nil
	case <-ctx.Done():
		close(cancel)
		factory.close()
		return nil, fmt.Errorf("hysteria2: %w", ctx.Err())
	case <-timer.C:
		close(cancel)
		factory.close()
		return nil, fmt.Errorf("hysteria2: connect timeout after %s", timeout)
	}
}

type hy2ConnFactory struct {
	timeout time.Duration
	network string
	mu      sync.Mutex
	conns   []net.PacketConn
}

func (f *hy2ConnFactory) New(addr net.Addr) (net.PacketConn, error) {
	var local *net.UDPAddr
	if ua, ok := addr.(*net.UDPAddr); ok && ua.IP.IsLoopback() {
		local = &net.UDPAddr{IP: ua.IP}
	}
	c, err := net.ListenUDP(f.network, local)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(f.timeout))
	f.mu.Lock()
	f.conns = append(f.conns, c)
	f.mu.Unlock()
	return c, nil
}

func (f *hy2ConnFactory) clearDeadline() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		_ = c.SetDeadline(time.Time{})
	}
}

func (f *hy2ConnFactory) close() {
	f.mu.Lock()
	conns := f.conns
	f.conns = nil
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

type hy2Conn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *hy2Conn) Close() error {
	var err error
	c.once.Do(func() {
		if c.Conn != nil {
			err = c.Conn.Close()
		}
		if c.release != nil {
			c.release()
		}
	})
	return err
}

// CloseWrite forwards a half-close when the Hysteria stream exposes one.
func (c *hy2Conn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
