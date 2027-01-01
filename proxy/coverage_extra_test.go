package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

func TestLabeledCounterAddGetSnapshot(t *testing.T) {
	var c LabeledCounter
	if got := c.Get("missing"); got != 0 {
		t.Fatalf("empty Get = %d, want 0", got)
	}
	c.Add("http", 2)
	c.Add("http", 3)
	c.Add("socks5", 1)
	if got := c.Get("http"); got != 5 {
		t.Fatalf("Get(http) = %d, want 5", got)
	}
	snap := c.Snapshot()
	if snap["http"] != 5 || snap["socks5"] != 1 {
		t.Fatalf("Snapshot = %v", snap)
	}
	snap["http"] = 99
	if got := c.Get("http"); got != 5 {
		t.Fatalf("Snapshot aliased internal map: %d", got)
	}
}

func TestExitReasonString(t *testing.T) {
	cases := map[ExitReason]string{
		ExitStopped:       "stopped",
		ExitChannelClosed: "candidate channel closed",
		ExitPanicStreak:   "panic streak",
		ExitReason(99):    "unknown",
	}
	for r, want := range cases {
		if got := r.String(); got != want {
			t.Errorf("ExitReason(%d).String() = %q, want %q", r, got, want)
		}
	}
}

func TestCertNotAfterAndSelfSigned(t *testing.T) {
	cert, err := LoadOrCreateTLS("", "")
	if err != nil {
		t.Fatal(err)
	}
	exp, ok := CertNotAfter(cert)
	if !ok || exp.Before(time.Now()) {
		t.Fatalf("generated cert NotAfter = %v, %v", exp, ok)
	}
	// Leaf nil: falls back to parsing Certificate[0].
	cert.Leaf = nil
	if exp2, ok := CertNotAfter(cert); !ok || !exp2.Equal(exp) {
		t.Fatalf("parsed NotAfter = %v, %v, want %v", exp2, ok, exp)
	}
	if _, ok := CertNotAfter(tls.Certificate{}); ok {
		t.Fatal("empty certificate reported an expiry")
	}
}

func TestRateLimiterSweepExpired(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	l := NewRateLimiter(2)
	l.now = func() time.Time { return now }
	l.buckets["old"] = &rateBucket{reset: now.Add(-time.Second)}
	l.buckets["live"] = &rateBucket{reset: now.Add(time.Minute), count: 1}
	l.mu.Lock()
	l.sweepExpiredLocked(now)
	l.mu.Unlock()
	if _, ok := l.buckets["old"]; ok {
		t.Fatal("expired bucket survived sweep")
	}
	if _, ok := l.buckets["live"]; !ok {
		t.Fatal("live bucket removed by sweep")
	}
}

func TestSocks5ListenServeCloseLifecycle(t *testing.T) {
	s := &Socks5Server{listenAddr: "127.0.0.1:0"}
	if err := s.Serve(context.Background()); err == nil {
		t.Fatal("Serve before Listen must fail")
	}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	if s.closed() {
		t.Fatal("server reports closed after Listen")
	}
	// Idempotent Listen.
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after cancel", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop on context cancel")
	}
	if !s.closed() {
		t.Fatal("server reports open after Serve exit")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close on closed server = %v", err)
	}
}

func TestProxyHelpersCoverage(t *testing.T) {
	p := &Proxy{Schema: "hy2"}
	if !p.IsHy2() {
		t.Fatal("hy2 schema not recognized")
	}
	p.Schema = "http"
	if p.IsHy2() {
		t.Fatal("http schema recognized as hy2")
	}
	p.MarkCheckFail()
	p.MarkCheckOK()
	if p.CheckFails() != 0 {
		t.Fatalf("CheckFails after MarkCheckOK = %d", p.CheckFails())
	}
	q7 := NewPrivateQuota("", 7, 9)
	if got := q7.LimitServe(); got != 7 || q7.LimitCheck() != 9 {
		t.Fatalf("quota limits = %d/%d, want 7/9", got, q7.LimitCheck())
	}
	qNeg := NewPrivateQuota("", -3, -4)
	if qNeg.LimitServe() != 0 || qNeg.LimitCheck() != 0 {
		t.Fatal("negative quota limits not clamped")
	}
	deny, _ := ParseDestinationDenylist([]string{"10.0.0.0/8"})
	d := &ForwardDialer{deny: deny}
	if !d.TargetDenied("10.1.2.3:80") || d.TargetDenied("203.0.113.1:80") {
		t.Fatal("TargetDenied mismatch")
	}
}

func TestProxyConnCloseWritePassthrough(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	p := &Proxy{Schema: "http"}
	c := &proxyConn{Conn: a, p: p}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite = %v", err)
	}
	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Close = %v", err)
	}
}
