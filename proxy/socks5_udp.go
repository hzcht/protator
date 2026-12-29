package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"time"
)

// SOCKS5 UDP ASSOCIATE (RFC 1928): the client sends a UDP ASSOCIATE request
// over the control TCP connection, receives a relay endpoint, and sends UDP
// datagrams encapsulated as [RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT DATA] to
// that endpoint. protator relays those datagrams through a live SOCKS5
// upstream from the queue (only SOCKS5 supports UDP relay); when no SOCKS5
// upstream is available the association is refused with "command not
// supported" rather than silently leaking direct traffic.

// udpTunnel is one upstream SOCKS5 UDP association: the TCP control connection
// that keeps the association alive and the UDP socket bound to the upstream
// relay endpoint.
type udpTunnel struct {
	tcp       net.Conn
	udp       *net.UDPConn
	relayAddr *net.UDPAddr
}

func (t *udpTunnel) close() {
	if t == nil {
		return
	}
	if t.udp != nil {
		_ = t.udp.Close()
	}
	if t.tcp != nil {
		_ = t.tcp.Close()
	}
}

// readSocks5Addr reads ATYP + address + port from r. allowZero permits port 0
// (the common UDP ASSOCIATE request target 0.0.0.0:0).
func readSocks5Addr(r io.Reader, atyp byte, allowZero bool) (host string, port int, err error) {
	var raw string
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		raw = net.IP(b).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		raw = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		raw = net.IP(b).String()
	default:
		return "", 0, errors.New("unknown ATYP")
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, err
	}
	p := int(binary.BigEndian.Uint16(pb[:]))
	if p == 0 && !allowZero {
		return "", 0, errors.New("zero port")
	}
	return raw, p, nil
}

// readTargetAllowZero reads a SOCKS5 target allowing port 0 (UDP ASSOCIATE).
func readTargetAllowZero(conn net.Conn, atyp byte) (string, error) {
	host, port, err := readSocks5Addr(conn, atyp, true)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// writeSocks5ReplyWithAddr writes a VER=5 reply carrying addr as BND.
func writeSocks5ReplyWithAddr(w io.Writer, rep byte, addr *net.UDPAddr) error {
	var b []byte
	if ip4 := addr.IP.To4(); ip4 != nil {
		b = append(b, 0x05, rep, 0x00, 0x01)
		b = append(b, ip4...)
	} else {
		ip16 := addr.IP.To16()
		if ip16 == nil {
			ip16 = net.IPv4zero.To16()
		}
		b = append(b, 0x05, rep, 0x00, 0x04)
		b = append(b, ip16...)
	}
	b = append(b, byte(addr.Port>>8), byte(addr.Port)) // #nosec G115 -- Port is a validated UDP port (0..65535)
	_, err := w.Write(b)
	return err
}

// pickUDPUpstream chooses a live SOCKS5 proxy from the bucket for the relay.
func (s *Socks5Server) pickUDPUpstream() (*Proxy, bool) {
	if s.dialer == nil || s.dialer.bucket == nil {
		return nil, false
	}
	snap := s.dialer.bucket.Snapshot()
	cands := make([]*Proxy, 0, 32)
	for _, p := range snap {
		if p.Schema == "socks5" && s.dialer.bucket.CountryAllowed(p) {
			cands = append(cands, p)
		}
	}
	if len(cands) == 0 {
		return nil, false
	}
	return cands[rand.IntN(len(cands))], true // #nosec G404 -- selection jitter, not cryptographic
}

// openUDPTunnel dials p, authenticates if needed, sends UDP ASSOCIATE and
// returns the relay endpoint as a UDP socket.
func (s *Socks5Server) openUDPTunnel(p *Proxy) (*udpTunnel, error) {
	var (
		tcp net.Conn
		err error
	)
	if s.dialer != nil && s.dialer.chain != nil {
		ctx, cancel := context.WithTimeout(context.Background(), s.dialTO)
		tcp, err = s.dialer.chain.dial(ctx, s.dialTO, "tcp", p.Addr())
		cancel()
	} else {
		d := net.Dialer{Timeout: s.dialTO}
		tcp, err = d.Dial("tcp", p.Addr())
	}
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*udpTunnel, error) {
		_ = tcp.Close()
		return nil, err
	}
	_ = tcp.SetDeadline(time.Now().Add(s.dialTO))

	user, pass, hasAuth := p.authUserinfo()
	var methodCount byte = 1
	methods := []byte{0x00}
	if hasAuth {
		methodCount = 2
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, methodCount}, methods...)
	if _, err := tcp.Write(greet); err != nil {
		return fail(err)
	}
	var mresp [2]byte
	if _, err := io.ReadFull(tcp, mresp[:]); err != nil {
		return fail(err)
	}
	if mresp[0] != 0x05 {
		return fail(errors.New("bad socks5 version"))
	}
	if mresp[1] == 0x02 {
		if !hasAuth || len(user) > 255 || len(pass) > 255 {
			return fail(errors.New("upstream requires auth we do not have"))
		}
		ab := []byte{0x01, byte(len(user))} // #nosec G115 -- length checked above (<=255)
		ab = append(ab, user...)
		ab = append(ab, byte(len(pass))) // #nosec G115 -- length checked above (<=255)
		ab = append(ab, pass...)
		if _, err := tcp.Write(ab); err != nil {
			return fail(err)
		}
		var ar [2]byte
		if _, err := io.ReadFull(tcp, ar[:]); err != nil {
			return fail(err)
		}
		if ar[1] != 0x00 {
			return fail(errors.New("upstream auth rejected"))
		}
	} else if mresp[1] != 0x00 {
		return fail(errors.New("no acceptable upstream auth method"))
	}

	// UDP ASSOCIATE with an unspecified target (the client supplies it per
	// datagram).
	if _, err := tcp.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(tcp, head); err != nil {
		return fail(err)
	}
	if head[0] != 0x05 {
		return fail(errors.New("bad socks5 reply version"))
	}
	if head[1] != 0x00 {
		return fail(fmt.Errorf("upstream udp associate rejected: code %d", head[1]))
	}
	host, port, err := readSocks5Addr(tcp, head[3], true)
	if err != nil {
		return fail(err)
	}
	if host == "0.0.0.0" || host == "::" {
		host = p.Host
	}
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return fail(err)
	}
	udp, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		return fail(err)
	}
	_ = tcp.SetDeadline(time.Time{})
	return &udpTunnel{tcp: tcp, udp: udp, relayAddr: relay}, nil
}

// handleUDPAssociate serves one UDP ASSOCIATE session until the control TCP
// connection closes. It binds a relay socket, reports it to the client and
// forwards encapsulated datagrams through an upstream SOCKS5 association.
func (s *Socks5Server) handleUDPAssociate(conn net.Conn, reqTarget string) {
	p, ok := s.pickUDPUpstream()
	if !ok {
		s.reply(conn, 0x07)
		return
	}
	tunnel, err := s.openUDPTunnel(p)
	if err != nil {
		Stats.ServeFailures.Add(1)
		if fails := p.MarkServeFail(); fails >= int64(s.dialer.serveMaxFails) {
			evictProxy(s.dialer.bucket, p, false)
		}
		s.reply(conn, 0x01)
		return
	}
	defer tunnel.close()

	lhost, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	cip := net.ParseIP(lhost)
	cudp, err := net.ListenUDP("udp", &net.UDPAddr{IP: cip, Port: 0})
	if err != nil {
		s.reply(conn, 0x01)
		return
	}
	defer func() { _ = cudp.Close() }()

	replyAddr := cudp.LocalAddr().(*net.UDPAddr)
	bnd := &net.UDPAddr{IP: replyAddr.IP, Port: replyAddr.Port}
	if bnd.IP == nil || bnd.IP.IsUnspecified() {
		bnd.IP = cip
	}
	if err := writeSocks5ReplyWithAddr(conn, 0x00, bnd); err != nil {
		return
	}

	// The TCP control connection lifetime bounds the association.
	stop := make(chan struct{})
	go func() {
		defer close(stop)
		var b [1]byte
		_, _ = conn.Read(b[:])
	}()

	var clientMu sync.Mutex
	var clientAddr *net.UDPAddr
	setClient := func(a *net.UDPAddr) {
		clientMu.Lock()
		if clientAddr == nil {
			clientAddr = a
		}
		clientMu.Unlock()
	}
	getClient := func() *net.UDPAddr {
		clientMu.Lock()
		defer clientMu.Unlock()
		return clientAddr
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer RecoverPanic("socks5: udp client relay")
		buf := make([]byte, 65535)
		for {
			_ = cudp.SetReadDeadline(time.Now().Add(s.idleTO))
			n, from, err := cudp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			setClient(from)
			// Enforce the destination deny list per datagram. The header is
			// RSV(2) FRAG(1) ATYP ADDR PORT DATA.
			if n < 4 {
				continue
			}
			host, _, aerr := readUDPDest(buf[:n])
			if aerr != nil {
				continue
			}
			if DestinationDenied(s.dialer.deny, host) {
				Stats.DestinationDenied.Add(1)
				continue
			}
			if _, err := tunnel.udp.Write(buf[:n]); err != nil {
				return
			}
			Stats.BytesOut.Add(int64(n))
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer RecoverPanic("socks5: udp upstream relay")
		buf := make([]byte, 65535)
		for {
			_ = tunnel.udp.SetReadDeadline(time.Now().Add(s.idleTO))
			n, err := tunnel.udp.Read(buf)
			if err != nil {
				return
			}
			to := getClient()
			if to == nil {
				continue
			}
			if _, err := cudp.WriteToUDP(buf[:n], to); err != nil {
				return
			}
			Stats.BytesIn.Add(int64(n))
		}
	}()

	select {
	case <-stop:
	case <-time.After(s.idleTO):
		_ = conn.Close()
	}
	_ = cudp.Close()
	tunnel.close()
	wg.Wait()
}

// readUDPDest extracts the destination host from an encapsulated SOCKS5 UDP
// datagram (RFC 1928 section 7).
func readUDPDest(pkt []byte) (string, int, error) {
	if len(pkt) < 5 {
		return "", 0, errors.New("short udp datagram")
	}
	if pkt[2] != 0x00 {
		return "", 0, errors.New("fragmented datagrams are not supported")
	}
	atyp := pkt[3]
	rest := pkt[4:]
	switch atyp {
	case 0x01:
		if len(rest) < 4+2 {
			return "", 0, errors.New("short ipv4 udp header")
		}
		host := net.IP(rest[:4]).String()
		port := int(binary.BigEndian.Uint16(rest[4:6]))
		return host, port, nil
	case 0x03:
		if len(rest) < 1 {
			return "", 0, errors.New("short domain udp header")
		}
		l := int(rest[0])
		if len(rest) < 1+l+2 {
			return "", 0, errors.New("short domain udp header")
		}
		host := string(rest[1 : 1+l])
		port := int(binary.BigEndian.Uint16(rest[1+l : 1+l+2]))
		return host, port, nil
	case 0x04:
		if len(rest) < 16+2 {
			return "", 0, errors.New("short ipv6 udp header")
		}
		host := net.IP(rest[:16]).String()
		port := int(binary.BigEndian.Uint16(rest[16:18]))
		return host, port, nil
	default:
		return "", 0, errors.New("unknown udp atyp")
	}
}
