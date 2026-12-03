package proxy

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// scriptedConn feeds readCONNECTResponse a fixed sequence of chunks. The tiny
// chunk sizes are the point: the old implementation rescanned the whole buffer
// after every Read, which is quadratic exactly on a reply split into many
// fragments.
type scriptedConn struct {
	chunks [][]byte
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	if n == len(c.chunks[0]) {
		c.chunks = c.chunks[1:]
	} else {
		c.chunks[0] = c.chunks[0][n:]
	}
	return n, nil
}

func (c *scriptedConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *scriptedConn) Close() error                     { return nil }
func (c *scriptedConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *scriptedConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *scriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

type testAddr string

func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }

func chunked(reply string, size int) *scriptedConn {
	c := &scriptedConn{}
	for len(reply) > 0 {
		n := size
		if n > len(reply) {
			n = len(reply)
		}
		c.chunks = append(c.chunks, []byte(reply[:n]))
		reply = reply[n:]
	}
	return c
}

func TestReadCONNECTResponseFragmented(t *testing.T) {
	reply := "HTTP/1.1 200 Connection established\r\n\r\n"
	for _, size := range []int{1, 3, 7, len(reply)} {
		c := chunked(reply, size)
		code, err := readCONNECTResponse(c)
		if err != nil {
			t.Fatalf("chunk size %d: %v", size, err)
		}
		if code != 200 {
			t.Fatalf("chunk size %d: code = %d, want 200", size, code)
		}
	}
}

func TestReadCONNECTResponseKeepsStatus(t *testing.T) {
	c := chunked("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", 5)
	code, err := readCONNECTResponse(c)
	if err != nil {
		t.Fatal(err)
	}
	if code != 407 {
		t.Fatalf("code = %d, want 407", code)
	}
}

func TestReadCONNECTResponseOversized(t *testing.T) {
	c := chunked(strings.Repeat("x", 9000), 512)
	if _, err := readCONNECTResponse(c); err == nil {
		t.Fatal("oversized reply accepted")
	}
}

func TestReadCONNECTResponseClosed(t *testing.T) {
	c := &scriptedConn{chunks: [][]byte{[]byte("HTTP/1.1 200 Connection established\r\n")}}
	// The next Read reports a closed connection instead of EOF.
	_, err := readCONNECTResponse(&closedConn{scriptedConn: c})
	if err == nil || !strings.Contains(err.Error(), "proxy closed during CONNECT") {
		t.Fatalf("err = %v, want proxy closed during CONNECT", err)
	}
}

type closedConn struct{ *scriptedConn }

func (c *closedConn) Read(p []byte) (int, error) {
	n, err := c.scriptedConn.Read(p)
	if errors.Is(err, io.EOF) {
		return n, net.ErrClosed
	}
	return n, err
}

func TestProxyDialerForSchemas(t *testing.T) {
	for _, schema := range []string{"socks4", "socks5", "vless", "trojan", "ss", "hy2", "hysteria2", "tuic"} {
		if _, ok := proxyDialerFor(schema); !ok {
			t.Errorf("proxyDialerFor(%q) = no dialer", schema)
		}
	}
	for _, schema := range []string{"", "http", "https", "gopher"} {
		if _, ok := proxyDialerFor(schema); ok {
			t.Errorf("proxyDialerFor(%q) unexpectedly has a custom dialer", schema)
		}
	}
}
