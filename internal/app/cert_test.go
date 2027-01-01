package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

// TestCertGuard pins the cert-expiry state machine: a level is announced once,
// repeats stay quiet, entering the warning window warns, and crossing into
// expiry produces one critical. Unknown expiry never alerts.
func TestCertGuard(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		steps []struct {
			notAfter time.Time
			known    bool
			want     certVerdict
		}
	}{
		{
			name: "unknown is quiet",
			steps: []struct {
				notAfter time.Time
				known    bool
				want     certVerdict
			}{
				{notAfter: now.Add(-time.Hour), known: false, want: certQuiet},
				{notAfter: now.Add(-time.Hour), known: false, want: certQuiet},
			},
		},
		{
			name: "healthy stays quiet",
			steps: []struct {
				notAfter time.Time
				known    bool
				want     certVerdict
			}{
				{notAfter: now.Add(90 * 24 * time.Hour), known: true, want: certQuiet},
				{notAfter: now.Add(proxy.CertWarnDays), known: true, want: certQuiet}, // boundary is not yet warning
				{notAfter: now.Add(proxy.CertWarnDays - time.Second), known: true, want: certWarn},
				{notAfter: now.Add(time.Hour), known: true, want: certQuiet}, // already warned
				{notAfter: now.Add(0), known: true, want: certExpired},
				{notAfter: now.Add(-time.Hour), known: true, want: certQuiet}, // already critical
			},
		},
		{
			name: "already expired alerts once",
			steps: []struct {
				notAfter time.Time
				known    bool
				want     certVerdict
			}{
				{notAfter: now.Add(-time.Hour), known: true, want: certExpired},
				{notAfter: now.Add(-time.Hour), known: true, want: certQuiet},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var g certGuard
			for i, s := range tc.steps {
				got, _ := g.observe(now, s.notAfter, s.known)
				if got != s.want {
					t.Fatalf("step %d: verdict %v, want %v", i+1, got, s.want)
				}
			}
		})
	}
}

func TestCertAlertWebhook(t *testing.T) {
	type post struct {
		Kind     string `json:"kind"`
		Severity string `json:"severity"`
		Message  string `json:"message"`
	}
	posts := make(chan post, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p post
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode webhook: %v", err)
		}
		posts <- p
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	newNotifier := func() *webhookNotifier {
		return newWebhookNotifier(&proxy.Config{Alerts: proxy.AlertsConfig{
			WebhookURL:      srv.URL,
			WebhookCooldown: proxy.Duration{Duration: time.Hour},
			WebhookTimeout:  proxy.Duration{Duration: time.Second},
		}})
	}

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	before := proxy.Stats.CertAlerts.Load()
	var g certGuard

	if !certAlert(&g, newNotifier(), now, now.Add(10*24*time.Hour), true) {
		t.Fatal("warning alert was not emitted")
	}
	select {
	case p := <-posts:
		if p.Kind != "cert_expiry" || p.Severity != "warning" || !strings.Contains(p.Message, "10 days") {
			t.Fatalf("warning payload = %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("warning webhook not delivered")
	}

	if certAlert(&g, newNotifier(), now, now.Add(10*24*time.Hour), true) {
		t.Fatal("repeated warning emitted again")
	}

	// Fresh notifier so the warning's cooldown does not hide the critical.
	if !certAlert(&g, newNotifier(), now, now.Add(-3*time.Hour), true) {
		t.Fatal("expired alert was not emitted")
	}
	select {
	case p := <-posts:
		if p.Kind != "cert_expiry" || p.Severity != "critical" || !strings.Contains(p.Message, "expired") {
			t.Fatalf("expired payload = %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expired webhook not delivered")
	}

	if certAlert(&g, newNotifier(), now, now.Add(90*24*time.Hour), true) {
		t.Fatal("healthy certificate emitted an alert")
	}
	if delta := proxy.Stats.CertAlerts.Load() - before; delta != 2 {
		t.Fatalf("cert_alerts delta = %d, want 2", delta)
	}
}

func TestExportCertAlertKindAndExpiry(t *testing.T) {
	posts := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Kind    string `json:"kind"`
			Message string `json:"message"`
		}
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode webhook: %v", err)
		}
		posts <- p.Kind + "|" + p.Message
	}))
	defer srv.Close()
	notifier := newWebhookNotifier(&proxy.Config{Alerts: proxy.AlertsConfig{
		WebhookURL:      srv.URL,
		WebhookCooldown: proxy.Duration{Duration: time.Hour},
		WebhookTimeout:  proxy.Duration{Duration: time.Second},
	}})
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var g certGuard
	if !certAlertKind(&g, notifier, now, now.Add(5*24*time.Hour), true, "export_cert_expiry", "export tls") {
		t.Fatal("export cert warning not emitted")
	}
	select {
	case got := <-posts:
		if !strings.Contains(got, "export_cert_expiry|") || !strings.Contains(got, "export tls") {
			t.Fatalf("export warning = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("export warning webhook not delivered")
	}
}

func TestExportCertExpiryFromConfig(t *testing.T) {
	if _, ok := exportCertExpiryFromConfig(nil); ok {
		t.Fatal("nil config reported an export expiry")
	}
	if _, ok := exportCertExpiryFromConfig(&proxy.Config{}); ok {
		t.Fatal("plain HTTP export reported a certificate expiry")
	}
	bad := &proxy.Config{}
	bad.Export.TLSCertFile = t.TempDir() + "/missing.pem"
	bad.Export.TLSKeyFile = t.TempDir() + "/missing.key"
	if _, ok := exportCertExpiryFromConfig(bad); ok {
		t.Fatal("missing export cert pair reported an expiry")
	}
	dir := t.TempDir()
	now := time.Now()
	certPath, keyPath := writeTestCertPair(t, dir, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	cfg := &proxy.Config{}
	cfg.Export.TLSCertFile, cfg.Export.TLSKeyFile = certPath, keyPath
	exp, ok := exportCertExpiryFromConfig(cfg)
	if !ok || exp.Before(now) {
		t.Fatalf("export cert expiry = %v, %v", exp, ok)
	}
}

func TestCertExpiryFromConfig(t *testing.T) {
	if _, ok := certExpiryFromConfig(nil); ok {
		t.Fatal("nil config reported a known expiry")
	}
	// With no TLS files configured the listener uses the generated self-signed
	// certificate, which is valid for a year.
	exp, ok := certExpiryFromConfig(&proxy.Config{})
	if !ok {
		t.Fatal("self-signed certificate expiry unknown")
	}
	if left := time.Until(exp); left < proxy.CertWarnDays {
		t.Fatalf("self-signed certificate expires in %s, want > %s", left, proxy.CertWarnDays)
	}
	// A broken configured pair is unknown; listeners report the TLS failure.
	bad := &proxy.Config{}
	bad.Server.TLSCertFile = t.TempDir() + "/missing.pem"
	bad.Server.TLSKeyFile = t.TempDir() + "/missing.key"
	if _, ok := certExpiryFromConfig(bad); ok {
		t.Fatal("missing certificate pair reported a known expiry")
	}
}
