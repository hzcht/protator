package proxy

import (
	"io"
	"net"
	"testing"
)

type stepReadConn struct {
	net.Conn
	data []byte
	err  error
	done bool
	cw   bool
}

func (c *stepReadConn) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	c.done = true
	n := copy(p, c.data)
	return n, c.err
}

func (c *stepReadConn) CloseWrite() error { c.cw = true; return nil }

// A QUIC stream may return the last bytes and io.EOF in the same Read;
// crypto/tls drops that data. eofDataConn must hand the bytes over with a nil
// error and deliver the EOF on the next call, and keep CloseWrite forwarded.
func TestEOFDataConnDelaysCoalescedEOF(t *testing.T) {
	raw := &stepReadConn{data: []byte("last-record"), err: io.EOF}
	c := &eofDataConn{Conn: raw}
	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "last-record" {
		t.Fatalf("first Read = %q, %v; want data,nil", buf[:n], err)
	}
	if n, err := c.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("second Read = %d, %v; want 0,io.EOF", n, err)
	}
	if n, err := c.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("third Read = %d, %v; want 0,io.EOF", n, err)
	}
	if err := c.CloseWrite(); err != nil || !raw.cw {
		t.Fatalf("CloseWrite not forwarded: err=%v cw=%v", err, raw.cw)
	}
}

func TestEOFDataConnPassesErrorsThrough(t *testing.T) {
	boom := io.ErrUnexpectedEOF
	c := &eofDataConn{Conn: &stepReadConn{data: []byte("x"), err: boom}}
	buf := make([]byte, 8)
	if n, err := c.Read(buf); n != 1 || err != boom {
		t.Fatalf("Read = %d, %v; want 1,%v", n, err, boom)
	}
}
