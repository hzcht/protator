package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func TestWebhookNotifierSendAndCooldown(t *testing.T) {
	type delivered struct {
		Kind     string `json:"kind"`
		Severity string `json:"severity"`
		Message  string `json:"message"`
		Time     string `json:"time"`
	}
	var mu sync.Mutex
	var got []delivered
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		var d delivered
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		got = append(got, d)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	n := newWebhookNotifier(&proxy.Config{Alerts: proxy.AlertsConfig{
		WebhookURL:      srv.URL,
		WebhookCooldown: proxy.Duration{Duration: time.Hour},
		WebhookTimeout:  proxy.Duration{Duration: time.Second},
	}})
	if n == nil {
		t.Fatal("newWebhookNotifier returned nil for a configured URL")
	}
	now := time.Now()
	n.now = func() time.Time { return now }
	sendsBefore := proxy.Stats.WebhookSends.Load()

	if !n.Send(alertEvent{Kind: "dial_failures", Severity: "critical", Text: "pool dying"}) {
		t.Fatal("first send was suppressed")
	}
	if n.Send(alertEvent{Kind: "dial_failures", Severity: "critical", Text: "pool dying again"}) {
		t.Fatal("same kind was sent inside the cooldown window")
	}
	now = now.Add(2 * time.Hour)
	if !n.Send(alertEvent{Kind: "dial_failures", Severity: "critical", Text: "still dying"}) {
		t.Fatal("send after cooldown was suppressed")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("delivered %d events, want 2", len(got))
	}
	if got[0].Kind != "dial_failures" || got[0].Severity != "critical" || got[0].Message != "pool dying" {
		t.Fatalf("unexpected payload: %+v", got[0])
	}
	if _, err := time.Parse(time.RFC3339, got[0].Time); err != nil {
		t.Fatalf("time %q is not RFC3339: %v", got[0].Time, err)
	}
	if delta := proxy.Stats.WebhookSends.Load() - sendsBefore; delta != 2 {
		t.Fatalf("webhook_sends delta = %d, want 2", delta)
	}
}

func TestWebhookNotifierDisabledAndFailures(t *testing.T) {
	if n := newWebhookNotifier(&proxy.Config{}); n != nil {
		t.Fatal("empty webhook_url must disable the notifier")
	} else if n.Send(alertEvent{Kind: "empty_queue"}) {
		t.Fatal("disabled notifier reported a send")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	n := newWebhookNotifier(&proxy.Config{Alerts: proxy.AlertsConfig{
		WebhookURL:      srv.URL,
		WebhookCooldown: proxy.Duration{Duration: time.Hour},
		WebhookTimeout:  proxy.Duration{Duration: time.Second},
	}})
	failsBefore := proxy.Stats.WebhookFailures.Load()
	if n.Send(alertEvent{Kind: "queue_shrink", Severity: "warning", Text: "shrunk"}) {
		t.Fatal("non-2xx response counted as a successful send")
	}
	if delta := proxy.Stats.WebhookFailures.Load() - failsBefore; delta != 1 {
		t.Fatalf("webhook_failures delta = %d, want 1", delta)
	}
}
