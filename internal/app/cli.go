package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"protator/proxy"
)

// cliAction selects one of the operator subcommands that talk to a running
// instance over its admin API. "" means run the daemon as usual.
type cliAction string

const (
	cliNone    cliAction = ""
	cliStatus  cliAction = "status"
	cliSources cliAction = "sources"
	cliReload  cliAction = "reload"
)

// runCLI executes a one-shot admin action and returns the process exit code.
// It is a client of the running daemon's admin HTTP API; it never starts the
// pipeline. A failure prints a sanitized line to stderr and returns 1.
func runCLI(action cliAction, cfg *proxy.Config, adminURL, token string) int {
	base := resolveAdminBase(adminURL, cfg)
	if base == "" {
		fmt.Fprintln(os.Stderr, "cli: admin_listen is empty and -admin-url not set")
		return 1
	}
	if token == "" {
		token = cfg.Server.AdminToken
	}
	client := &http.Client{Timeout: 10 * time.Second}

	do := func(method, path string) ([]byte, error) {
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			return nil, err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return body, nil
	}

	switch action {
	case cliStatus:
		return cliStatusCmd(do)
	case cliSources:
		return cliSourcesCmd(do)
	case cliReload:
		return cliReloadCmd(do)
	default:
		fmt.Fprintf(os.Stderr, "cli: unknown action %q\n", action)
		return 1
	}
}

// resolveAdminBase turns admin_listen into an HTTP base URL. 0.0.0.0 / :: are
// rewritten to loopback: the local CLI talks to the local process.
func resolveAdminBase(adminURL string, cfg *proxy.Config) string {
	if adminURL != "" {
		return strings.TrimRight(adminURL, "/")
	}
	if cfg == nil || cfg.Server.AdminListen == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(cfg.Server.AdminListen)
	if err != nil {
		return "http://" + cfg.Server.AdminListen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func cliStatusCmd(do func(string, string) ([]byte, error)) int {
	healthBody, err := do(http.MethodGet, "/health")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cli: /health: %v\n", err)
		return 1
	}
	var h map[string]any
	if err := json.Unmarshal(healthBody, &h); err != nil {
		fmt.Fprintf(os.Stderr, "cli: decode /health: %v\n", err)
		return 1
	}
	// /ready returns 503 when proven tier is empty: read its body either way.
	readyCode := "ready"
	if body, err := do(http.MethodGet, "/ready"); err != nil {
		if strings.Contains(err.Error(), "HTTP 503") {
			readyCode = "not-ready (503)"
		} else {
			readyCode = "unknown (" + err.Error() + ")"
		}
	} else if len(body) >= 0 {
		readyCode = "ready"
	}
	fmt.Printf("version:   %v\n", h["version"])
	if c, ok := h["commit"]; ok {
		fmt.Printf("commit:    %v\n", c)
	}
	fmt.Printf("ready:     %s\n", readyCode)
	for _, key := range []string{"queue_live", "queue_hot", "queue_proven", "pool_candidates"} {
		if v, ok := h[key]; ok {
			fmt.Printf("%-10s %v\n", key+":", v)
		}
	}
	if beats, ok := h["beats"].(map[string]any); ok {
		for _, k := range sortedKeys(beats) {
			fmt.Printf("beat %-16s %v\n", k, beats[k])
		}
	}
	return 0
}

func cliSourcesCmd(do func(string, string) ([]byte, error)) int {
	body, err := do(http.MethodGet, "/api/sources")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cli: /api/sources: %v\n", err)
		return 1
	}
	var doc struct {
		Sources []struct {
			URL           string  `json:"url"`
			Fails         int     `json:"fails"`
			Cooling       bool    `json:"cooling"`
			Excluded      bool    `json:"excluded"`
			FailKind      string  `json:"fail_kind"`
			YieldPct      float64 `json:"yield_pct"`
			CoolUntil     string  `json:"cool_until"`
			ExcludedUntil string  `json:"excluded_until"`
			Live          int     `json:"alive"`
			Total         int64   `json:"total"`
		} `json:"sources"`
		LiveProxies int `json:"live_proxies"`
		Tracked     int `json:"tracked"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		fmt.Fprintf(os.Stderr, "cli: decode /api/sources: %v\n", err)
		return 1
	}
	sort.Slice(doc.Sources, func(i, j int) bool {
		return doc.Sources[i].URL < doc.Sources[j].URL
	})
	cooling, excluded, failing := 0, 0, 0
	fmt.Printf("tracked=%d live=%d\n", doc.Tracked, doc.LiveProxies)
	for _, s := range doc.Sources {
		if s.Cooling {
			cooling++
		}
		if s.Excluded {
			excluded++
		}
		if s.Fails > 0 {
			failing++
		}
		state := "ok"
		switch {
		case s.Excluded:
			state = "excluded until " + s.ExcludedUntil
		case s.Cooling:
			state = "cooling until " + s.CoolUntil + " (" + s.FailKind + ")"
		case s.Fails > 0:
			state = fmt.Sprintf("fails=%d (%s)", s.Fails, s.FailKind)
		}
		fmt.Printf("%-12s yield=%6.2f%% alive=%d total=%d  %s\n", state, s.YieldPct, s.Live, s.Total, sanitizeURLForDisplay(s.URL))
	}
	fmt.Printf("summary: cooling=%d excluded=%d failing=%d\n", cooling, excluded, failing)
	return 0
}

func cliReloadCmd(do func(string, string) ([]byte, error)) int {
	body, err := do(http.MethodPost, "/api/config/reload")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cli: /api/config/reload: %v\n", err)
		return 1
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return 0
}

// sanitizeURLForDisplay drops userinfo from a source URL so operator output
// never echoes embedded credentials.
func sanitizeURLForDisplay(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
