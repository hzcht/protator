package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// Proxy chaining (server.chain_proxy): every serving-path connection to the
// chosen pool proxy is tunnelled through one fixed upstream proxy first:
//
//	client -> protator -> chain_proxy -> pool proxy -> target
//
// The chain proxy is http/https (HTTP CONNECT) or socks5 (RFC 1928 CONNECT).
// The chain is carried in the dial context so the shared protocol dialers pick
// it up through dialTCP; UDP transports (hysteria2/tuic) are dialed directly and
// are not chained, and socks4 pool proxies are refused while a chain is active.
type ChainDialer struct {
	proxy *Proxy
}

// NewChainDialer parses a chain proxy URL (scheme://[user:pass@]host:port).
// Only http, https and socks5 are supported.
func NewChainDialer(raw string) (*ChainDialer, error) {
	p, err := ParseProxyLine(raw)
	if err != nil {
		return nil, err
	}
	switch p.Schema {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("chain_proxy: unsupported scheme %q (want http, https or socks5)", p.Schema)
	}
	return &ChainDialer{proxy: p}, nil
}

type chainKey struct{}

// withChain attaches a chain dialer to the context. A nil chain is a no-op.
func withChain(ctx context.Context, c *ChainDialer) context.Context {
	if c == nil {
		return ctx
	}
	return context.WithValue(ctx, chainKey{}, c)
}

func chainFrom(ctx context.Context) *ChainDialer {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(chainKey{}).(*ChainDialer)
	return c
}

// withoutChain clears the chain from the context so the connection to the
// chain proxy itself dials directly instead of recursing.
func withoutChain(ctx context.Context) context.Context {
	return context.WithValue(ctx, chainKey{}, (*ChainDialer)(nil))
}

// dialTCP is the shared TCP connect for the protocol dialers. With a chain in
// the context it tunnels through the chain proxy; otherwise it is a plain
// net.Dialer call.
func dialTCP(ctx context.Context, timeout time.Duration, network, addr string) (net.Conn, error) {
	if ch := chainFrom(ctx); ch != nil && (network == "tcp" || network == "tcp4" || network == "tcp6") {
		return ch.dial(ctx, timeout, network, addr)
	}
	d := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, network, addr)
}

// dial reaches addr through the chain proxy (a CONNECT tunnel).
func (c *ChainDialer) dial(ctx context.Context, timeout time.Duration, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("chain_proxy supports tcp only")
	}
	if c.proxy.Schema == "socks5" {
		d := net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		conn, err := d.DialContext(ctx, network, c.proxy.Addr())
		if err != nil {
			return nil, err
		}
		user, pass, hasAuth := c.proxy.authUserinfo()
		if err := socks5ConnectHandshake(conn, timeout, user, pass, hasAuth, addr); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	return connectHTTPProxy(c.proxy, timeout, withoutChain(ctx), network, addr)
}

// socks5ConnectHandshake runs greeting (+ RFC 1929 auth when required) and a
// SOCKS5 CONNECT to addr over an already-dialed TCP connection. On success the
// connection is ready for tunnel traffic with deadlines cleared.
func socks5ConnectHandshake(conn net.Conn, timeout time.Duration, user, pass string, hasAuth bool, addr string) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var methodCount byte = 1
	methods := []byte{0x00}
	if hasAuth {
		methodCount = 2
		methods = []byte{0x00, 0x02}
	}
	if _, err := conn.Write(append([]byte{0x05, methodCount}, methods...)); err != nil {
		return err
	}
	var mresp [2]byte
	if _, err := io.ReadFull(conn, mresp[:]); err != nil {
		return err
	}
	if mresp[0] != 0x05 {
		return errors.New("socks5: bad version")
	}
	if mresp[1] == 0x02 {
		if !hasAuth || len(user) > 255 || len(pass) > 255 {
			return errors.New("socks5: requires auth we do not have")
		}
		ab := []byte{0x01, byte(len(user))} // #nosec G115 -- length checked above (<=255)
		ab = append(ab, user...)
		ab = append(ab, byte(len(pass))) // #nosec G115 -- length checked above (<=255)
		ab = append(ab, pass...)
		if _, err := conn.Write(ab); err != nil {
			return err
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			return err
		}
		if ar[1] != 0x00 {
			return errors.New("socks5: auth rejected")
		}
	} else if mresp[1] != 0x00 {
		return errors.New("socks5: no acceptable auth method")
	}
	req, err := socks5ConnectRequest(addr)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 0x05 {
		return errors.New("socks5: bad reply version")
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5: connect rejected code %d", head[1])
	}
	if _, _, err := readSocks5Addr(conn, head[3], true); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

// socks5ConnectRequest builds a SOCKS5 CONNECT request for addr (IP or domain
// target).
func socks5ConnectRequest(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid target host length")
		}
		req = append(req, 0x03, byte(len(host))) // #nosec G115 -- checked above
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	return req, nil
}
