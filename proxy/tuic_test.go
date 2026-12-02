package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const tuicTestUUID = "00112233-4455-6677-8899-aabbccddeeff"

func TestParseTUICURLForms(t *testing.T) {
	raw := "TUIC://00112233445566778899AABBCCDDEEFF:p%40ss%3Aword@1.2.3.4:443?version=5&sni=example.com&alpn=h3&congestion_control=bbr&udp_relay_mode=native&insecure=1&zero_rtt=1&heartbeat=2s#tag"
	c, ok := parseTUICURL(raw)
	if !ok {
		t.Fatalf("rejected %q", raw)
	}
	if c.Schema != tuicSchema || c.Host != "1.2.3.4" || c.Port != 443 {
		t.Fatalf("bad address: %+v", c)
	}
	if c.TUIC.UUID != tuicTestUUID || c.TUIC.Password != "p@ss:word" || c.TUIC.SNI != "example.com" || c.TUIC.ALPN != "h3" || c.TUIC.Congestion != "bbr" || !c.TUIC.Insecure || !c.TUIC.ZeroRTT || c.TUIC.Heartbeat != 2*time.Second {
		t.Fatalf("bad TUIC metadata: %+v", c.TUIC)
	}
}

func TestParseTUICURLRejectsUnsupported(t *testing.T) {
	for _, raw := range []string{
		"tuic://1.2.3.4:443", "tuic://not-a-uuid:secret@1.2.3.4:443", "tuic://uuid:secret@1.2.3.4",
		"tuic://uuid:secret@1.2.3.4:443?version=4", "tuic://uuid:secret@1.2.3.4:443?congestion_control=brutal",
		"tuic://uuid:secret@1.2.3.4:443?udp_relay_mode=native", "tuic://" + tuicTestUUID + "@1.2.3.4:443",
		"tuic://" + tuicTestUUID + ":secret@1.2.3.4:443?insecure=maybe", "tuic://" + tuicTestUUID + ":secret@bad host:443",
		"tuic://" + tuicTestUUID + ":secret@1.2.3.4:443?alpn=h3%0A", "http://" + tuicTestUUID + ":secret@1.2.3.4:443",
	} {
		if c, ok := parseTUICURL(raw); ok {
			t.Fatalf("accepted unsupported %q: %+v", raw, c)
		}
	}
}

func TestTUICURLRoundTrip(t *testing.T) {
	raw := "tuic://" + tuicTestUUID + ":p%40ss%3Aword%2Bx@[::1]:443?sni=example.com&alpn=h3&congestion_control=new_reno&udp_relay_mode=quic&insecure=1&zero_rtt=1&heartbeat=1500ms"
	p, err := ParseProxyLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.Schema != tuicSchema || !p.IsTUIC() || p.GetTUIC().Password != "p@ss:word+x" || p.Host != "::1" {
		t.Fatalf("unexpected proxy: %+v %+v", p, p.GetTUIC())
	}
	q, err := ParseProxyLine(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	if q.URL() != p.URL() || q.Key() != p.Key() || q.GetTUIC() != p.GetTUIC() {
		t.Fatalf("round trip mismatch: %q -> %q", p.URL(), q.URL())
	}
	if p.URLLen() != len(p.URL()) || string(p.AppendURL(nil)) != p.URL() {
		t.Fatalf("URLLen/AppendURL mismatch: %q %d", p.URL(), p.URLLen())
	}
}

func TestExtractTUICLink(t *testing.T) {
	e, err := NewExtractor(nil)
	if err != nil {
		t.Fatal(err)
	}
	got := e.Extract([]byte("x tuic://" + tuicTestUUID + ":secret@1.2.3.4:443?version=5&congestion_control=bbr y TUIC://" + tuicTestUUID + ":secret@[::1]:443"))
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	for _, c := range got {
		if c.Schema != tuicSchema || c.TUIC.UUID != tuicTestUUID || c.TUIC.Password != "secret" {
			t.Fatalf("unexpected candidate: %+v", c)
		}
	}
}

func TestTUICForCandidateCarriesMetadata(t *testing.T) {
	c, ok := parseTUICURL("tuic://" + tuicTestUUID + ":secret@1.2.3.4:443?sni=example.com&insecure=1&congestion_control=bbr&zero_rtt=1")
	if !ok {
		t.Fatal("parse failed")
	}
	p := proxyForCandidate(c, tuicSchema)
	if !p.IsTUIC() || p.GetTUIC() != c.TUIC || p.Key() != p.URL() {
		t.Fatalf("metadata lost: %+v %+v", p, p.GetTUIC())
	}
}

func TestTUICEndToEndStress(t *testing.T) {
	tuicProxy := startTUICService(t, tuicTestUUID, "secret")
	echo := startTCPEcho(t)
	const workers = 8
	const rounds = 3
	payload := make([]byte, 8*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, workers*rounds)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer RecoverPanic("test tuic worker")
			for r := 0; r < rounds; r++ {
				if err := tuicRoundTrip(tuicProxy, echo, payload); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestTUICRoundTripSingleStream(t *testing.T) {
	tuicProxy := startTUICService(t, tuicTestUUID, "secret")
	echo := startTCPEcho(t)
	if err := tuicRoundTrip(tuicProxy, echo, []byte("hello tuic")); err != nil {
		t.Fatal(err)
	}
}

func TestTUICCanceledContext(t *testing.T) {
	p := &Proxy{Schema: tuicSchema, Host: "127.0.0.1", Port: 1, meta: &ProxyMeta{}}
	p.SetTUIC(TUICMeta{UUID: tuicTestUUID, Password: "secret", Insecure: true})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := dialTUIC(p, time.Second, ctx, "tcp", "127.0.0.1:1")
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("expected cancellation")
	}
}

func tuicRoundTrip(p *Proxy, target string, payload []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialProxy(p, 10*time.Second, ctx, "tcp", target)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func startTUICService(t *testing.T, uuidText, password string) *Proxy {
	t.Helper()
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := LoadOrCreateTLS("", "")
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	tlsCfg := &tuicTLSConfig{cfg: &tls.Config{Certificates: []tls.Certificate{cert}}}
	if err := qtls.ConfigureHTTP3(tlsCfg); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	service, err := tuic.NewService[int](tuic.ServiceOptions{
		Context:           context.Background(),
		Logger:            logger.NOP(),
		TLSConfig:         tlsCfg,
		CongestionControl: "cubic",
		Handler:           tuicTestHandler{},
	})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	uuid, ok := parseTUICUUID(uuidText)
	if !ok {
		_ = conn.Close()
		t.Fatal("bad test UUID")
	}
	var uuidBytes [16]byte
	if err := parseTUICUUIDBytes(uuid, &uuidBytes); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	service.UpdateUsers([]int{0}, [][16]byte{uuidBytes}, []string{password})
	if err := service.Start(conn); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close(); _ = conn.Close() })
	port := conn.LocalAddr().(*net.UDPAddr).Port
	p := &Proxy{Schema: tuicSchema, Host: "::1", Port: port, meta: &ProxyMeta{}}
	p.SetTUIC(TUICMeta{UUID: uuid, Password: password, Insecure: true})
	p.keyCache = p.URL()
	return p
}

type tuicTestHandler struct{}

func (tuicTestHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	go func() {
		defer RecoverPanic("test tuic relay")
		if onClose != nil {
			defer onClose(nil)
		}
		defer func() { _ = conn.Close() }()
		target, err := net.DialTimeout("tcp", destination.String(), 5*time.Second)
		if err != nil {
			return
		}
		defer func() { _ = target.Close() }()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); defer RecoverPanic("test tuic copy in"); _, _ = io.Copy(target, conn) }()
		go func() { defer wg.Done(); defer RecoverPanic("test tuic copy out"); _, _ = io.Copy(conn, target) }()
		wg.Wait()
	}()
}

func (tuicTestHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer RecoverPanic("test tuic udp")
	_ = conn.Close()
	if onClose != nil {
		onClose(nil)
	}
}

func TestTUICPasswordRoundTrip(t *testing.T) {
	p := &Proxy{Schema: tuicSchema, Host: "example.com", Port: 443, meta: &ProxyMeta{}}
	p.SetTUIC(TUICMeta{UUID: strings.ToUpper(tuicTestUUID), Password: "x+y z@:?#%", SNI: "example.com"})
	q, err := ParseProxyLine(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	if q.GetTUIC().Password != "x+y z@:?#%" || q.URL() != p.URL() {
		t.Fatalf("password round trip failed: %q %+v", p.URL(), q.GetTUIC())
	}
}
