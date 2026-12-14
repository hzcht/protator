package proxy

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// eofDataConn normalizes a QUIC stream Read that returns the last bytes and
// io.EOF together. quic-go delivers FIN this way when it arrives with the
// final data; crypto/tls treats (n>0, io.EOF) as a plain error and discards
// the bytes, so a TLS server response was lost and the request failed with
// EOF even though every record had arrived. The EOF is remembered and
// returned on the next Read, which is the shape every caller expects.
type eofDataConn struct {
	net.Conn
	eof atomic.Bool
}

func (c *eofDataConn) Read(p []byte) (int, error) {
	if c.eof.Load() {
		return 0, io.EOF
	}
	n, err := c.Conn.Read(p)
	if n > 0 && errors.Is(err, io.EOF) {
		c.eof.Store(true)
		return n, nil
	}
	return n, err
}

// CloseWrite forwards a half-close through the wrapper, like firstByteConn and
// proxyConn: embedding net.Conn does not promote CloseWrite.
func (c *eofDataConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// firstByteConn enforces a first-response-byte deadline on a plain-HTTP
// upstream. A proxy that accepts the connection and then never answers is a
// blackhole: without this, the client waits out the whole
// response_header_timeout (10s by default) on one dead proxy, which is most of
// the failover budget gone. The deadline is cleared by the first byte that
// arrives, so a slow-but-working proxy is unaffected — only silence is fatal.
type firstByteConn struct {
	net.Conn
	window  time.Duration
	armed   sync.Once
	cleared sync.Once
}

// Read arms the first-byte deadline once and clears it as soon as data
// arrives, so only silence past the window is fatal.
func (c *firstByteConn) Read(p []byte) (int, error) {
	c.armed.Do(func() { _ = c.SetReadDeadline(time.Now().Add(c.window)) })
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.cleared.Do(func() { _ = c.SetReadDeadline(time.Time{}) })
	}
	return n, err
}

// CloseWrite forwards a write-side half-close through the wrapper chain (same
// contract as proxyConn.CloseWrite): embedding net.Conn does not promote
// CloseWrite into this type's method set, so a type assertion on the wrapped
// chain would silently skip this wrapper and a peer's FIN would never reach
// the real socket.
func (c *firstByteConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// proxyConn wraps a live tunnel so closing it releases the proxy's in-flight
// counter, keeping the load-aware picker honest.
type proxyConn struct {
	net.Conn
	p    *Proxy
	once sync.Once
}

// Close releases the proxy's in-flight counter exactly once, then closes the
// underlying connection.
func (c *proxyConn) Close() error {
	c.once.Do(func() {
		if c.p != nil {
			c.p.MarkInFlightDone()
		}
	})
	return c.Conn.Close()
}

// CloseWrite forwards a write-side half-close through the wrapper chain.
// net.Conn does not carry CloseWrite, so the type assertions in pipe() and
// the CONNECT forwarder would silently skip *proxyConn and a peer's FIN would
// never reach the real socket — the whole half-close propagation depends on
// this passthrough. Underlying conns without half-close support (none in the
// production wiring) keep the old full-teardown behavior.
func (c *proxyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Dial implements goproxy's ConnectDial func(network, addr).
