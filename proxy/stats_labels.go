package proxy

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// LabeledCounter is a counter with a single string label. It takes a mutex on
// every update, so it is used only for per-front / per-stage breakdowns that
// are updated rarely relative to the serving path — never on the per-request
// dial/serve hot path. All flat atomic counters in Registry stay unchanged
// and remain the source of truth for the fast path.
type LabeledCounter struct {
	mu   sync.Mutex
	vals map[string]int64
}

// Add increments the counter for label by n.
func (c *LabeledCounter) Add(label string, n int64) {
	c.mu.Lock()
	if c.vals == nil {
		c.vals = make(map[string]int64)
	}
	c.vals[label] += n
	c.mu.Unlock()
}

// Get returns the current value for label.
func (c *LabeledCounter) Get(label string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.vals[label]
}

// Snapshot returns a copy of all label -> value pairs.
func (c *LabeledCounter) Snapshot() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int64, len(c.vals))
	for k, v := range c.vals {
		out[k] = v
	}
	return out
}

// prometheusEscape sanitizes a label value for the Prometheus text format:
// backslashes, quotes and newlines are escaped; control characters become \xNN.
func prometheusEscape(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			if c < 0x20 || c == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	return b.String()
}

// writeLabeledFamily renders one labeled counter family as Prometheus text:
//
//	# HELP name help
//	# TYPE name counter
//	name{label="value"} 123
//
// Keys are sorted so the output is stable between scrapes.
func writeLabeledFamily(w *strings.Builder, name, help, labelName string, vals map[string]int64) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, help, name)
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%s{%s=\"%s\"} %d\n", name, labelName, prometheusEscape(k), vals[k])
	}
}

// writeHistogram renders one DurationBands as a Prometheus histogram. The
// buckets are fixed (100ms, 500ms, 1s, 3s, 10s) plus +Inf; sum is not tracked
// separately so only _bucket and _count are emitted.
func writeHistogram(w *strings.Builder, name, help string, b *DurationBands) {
	bounds := []float64{0.1, 0.5, 1, 3, 10, +1e9}
	vals := []int64{b.LE100.Load(), b.LE500.Load(), b.LE1s.Load(), b.LE3s.Load(), b.LE10s.Load(), b.GT10s.Load()}
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", name, help, name)
	var cum int64
	for i, v := range vals {
		cum += v
		label := fmt.Sprintf("%g", bounds[i])
		if i == len(vals)-1 {
			label = "+Inf"
		}
		fmt.Fprintf(w, "%s_bucket{le=\"%s\"} %d\n", name, label, cum)
	}
	fmt.Fprintf(w, "%s_count %d\n", name, cum)
}

// PrometheusText renders the process-wide counters as Prometheus text format
// with labels for the front and failure-stage breakdowns. Gauges and rates are
// added by the caller (they need bucket/pool/worker state).
//
// The flat counter names match the JSON /api/metrics counters so existing
// dashboards keep working; labeled families are additive.
func (r *Registry) PrometheusText() string {
	var sb strings.Builder
	snap := r.Snapshot()

	// Flat counters (same names as JSON; _total suffix already present).
	keys := make([]string, 0, len(snap))
	for k := range snap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&sb, "# TYPE %s counter\n%s %d\n", k, k, snap[k])
	}

	// Labeled: client requests / sessions by front, derived from the existing
	// flat per-front counters (no new hot-path atomics).
	writeLabeledFamily(&sb, "protator_client_requests_total", "Client requests by forward front", "front", map[string]int64{
		"http":   r.HTTPRequests.Load(),
		"https":  r.ConnectRequests.Load(), // CONNECT served by the HTTPS/HTTP fronts
		"socks5": r.SOCKS5Sessions.Load(),
	})

	// Labeled: check failure stages.
	writeLabeledFamily(&sb, "protator_check_failures_total", "Check failures by stage", "stage", map[string]int64{
		"predial": r.CheckFailPredial.Load(),
		"ip":      r.CheckFailIP.Load(),
		"leak":    r.CheckFailLeak.Load(),
		"e2e":     r.CheckFailE2E.Load(),
		"content": r.CheckFailContent.Load(),
		"connect": r.CheckFailConnect.Load(),
		"budget":  r.CheckFailBudget.Load(),
	})

	// Labeled: dial failures by class.
	writeLabeledFamily(&sb, "protator_dial_failures_by_class_total", "Upstream dial failures by class", "class", map[string]int64{
		"timeout": r.DialTimeout.Load(),
		"refused": r.DialRefused.Load(),
		"tls":     r.DialTLS.Load(),
		"reset":   r.DialReset.Load(),
		"other":   r.DialOther.Load(),
	})

	// Histograms: serving latency bands.
	writeHistogram(&sb, "protator_serve_dial_seconds", "Time to establish the upstream connection", &r.ServeDial)
	writeHistogram(&sb, "protator_serve_ttfb_seconds", "Plain-HTTP request start to response headers", &r.ServeTTFB)

	return sb.String()
}
