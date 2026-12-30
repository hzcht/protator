package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/hzcht/protator/proxy"
)

// alertEvent is one watchdog event. Kind is the cooldown key and the field
// receivers can route on; Text is a short human-readable explanation. Neither
// carries a proxy URL or credential — the alert endpoint is often a shared
// chat room.
type alertEvent struct {
	Kind     string
	Severity string
	Text     string
}

// webhookNotifier delivers watchdog events to an optional HTTP endpoint. The
// client has a timeout and the cooldown is per kind, so a downed chat service
// or a stuck condition cannot stall the stats loop or flood the endpoint.
type webhookNotifier struct {
	url      string
	client   *http.Client
	cooldown time.Duration
	now      func() time.Time

	mu   sync.Mutex
	last map[string]time.Time
}

func newWebhookNotifier(cfg *proxy.Config) *webhookNotifier {
	if cfg == nil || cfg.Alerts.WebhookURL == "" {
		return nil
	}
	return &webhookNotifier{
		url:      cfg.Alerts.WebhookURL,
		client:   &http.Client{Timeout: cfg.Alerts.WebhookTimeout.Duration},
		cooldown: cfg.Alerts.WebhookCooldown.Duration,
		now:      time.Now,
		last:     make(map[string]time.Time),
	}
}

// Send posts one event unless the same kind was sent (or attempted) inside
// the cooldown window. Failures are counted and logged without the URL, which
// commonly embeds a secret.
func (n *webhookNotifier) Send(event alertEvent) bool {
	if n == nil || n.url == "" {
		return false
	}
	now := n.now()
	n.mu.Lock()
	if last, ok := n.last[event.Kind]; ok && now.Sub(last) < n.cooldown {
		n.mu.Unlock()
		return false
	}
	n.last[event.Kind] = now
	n.mu.Unlock()

	payload, err := json.Marshal(map[string]string{
		"kind":     event.Kind,
		"severity": event.Severity,
		"message":  event.Text,
		"time":     now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		log.Printf("alert: encode %s: %v", event.Kind, err)
		proxy.Stats.WebhookFailures.Add(1)
		return false
	}
	req, err := http.NewRequest(http.MethodPost, n.url, bytes.NewReader(payload))
	if err != nil {
		log.Printf("alert: build %s request: %v", event.Kind, err)
		proxy.Stats.WebhookFailures.Add(1)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		log.Printf("alert: deliver %s: %v", event.Kind, err)
		proxy.Stats.WebhookFailures.Add(1)
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("alert: deliver %s: unexpected status %d", event.Kind, resp.StatusCode)
		proxy.Stats.WebhookFailures.Add(1)
		return false
	}
	proxy.Stats.WebhookSends.Add(1)
	return true
}

// alertf is the log-and-notify pairing every watchdog uses: the local log
// stays the source of truth, the webhook is an optional copy for humans away
// from the console.
func alertf(n *webhookNotifier, kind, severity, format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	log.Print(text)
	if n != nil {
		n.Send(alertEvent{Kind: kind, Severity: severity, Text: text})
	}
}
