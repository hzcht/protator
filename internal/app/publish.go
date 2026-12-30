package app

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"protator/proxy"
)

var publishSchemas = []string{"http", "https", "socks4", "socks5"}

const (
	// publishMaxHold is how long the previous non-empty files may be kept
	// without a fresh selection before the list is marked stale and an alert
	// is raised.
	publishMaxHold = 6 * time.Hour
	// publishListRepo is the dedicated data repository shown in the generated
	// README links.
	publishListRepo = "hzcht/protator-proxies"
)

// publishState survives between hourly cycles in the loop; on startup the
// previous README timestamp is loaded so a restart does not reset the hold.
type publishState struct {
	lastSuccess time.Time
	alerted     bool
}

// startPublishLoop writes hourly local snapshot files for external
// publication. It only touches files under cfg.Publish.Dir; pushing is done
// by deploy/publish-proxies.sh.
func startPublishLoop(ctx context.Context, cfg *proxy.Config, bucket *proxy.Bucket, wg *sync.WaitGroup) {
	if !cfg.Publish.Enabled || cfg.Publish.Dir == "" {
		return
	}
	pc := cfg.Publish
	allowed := loadPublishSources(cfg.Collector.SitesFile, pc.ExcludeSources)
	interval := time.Duration(pc.IntervalMinutes) * time.Minute
	if interval <= 0 {
		interval = 60 * time.Minute
	}
	notifier := newWebhookNotifier(cfg)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer proxy.RecoverPanic("publish: loop")
		state := publishState{lastSuccess: readPublishUpdated(pc.Dir)}
		t := time.NewTicker(interval)
		defer t.Stop()
		publishOnce(pc, bucket, allowed, time.Now().UTC(), &state, notifier)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				publishOnce(pc, bucket, allowed, time.Now().UTC(), &state, notifier)
			}
		}
	}()
}

// loadPublishSources reads the public source list and drops the explicitly
// excluded URLs (for example subscription endpoints). Entries with an empty
// or non-listed source are never published, which keeps static:// files and
// manual imports out of the public list.
func loadPublishSources(path string, exclude []string) map[string]bool {
	out := make(map[string]bool)
	ex := make(map[string]bool, len(exclude))
	for _, s := range exclude {
		ex[strings.TrimSpace(s)] = true
	}
	if path == "" {
		return out
	}
	f, err := os.Open(path)
	if err != nil {
		log.Printf("publish: read sources %s: %v", path, err)
		return out
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "static://") || ex[line] {
			continue
		}
		out[line] = true
	}
	if err := sc.Err(); err != nil {
		log.Printf("publish: read sources %s: %v", path, err)
	}
	return out
}

func publishOnce(pc proxy.PublishConfig, bucket *proxy.Bucket, allowed map[string]bool, now time.Time, state *publishState, notifier *webhookNotifier) {
	selected := selectPublishable(bucket, pc.MaxPerSchema, allowed)
	counts := make(map[string]int, len(publishSchemas))
	total := 0
	for _, s := range publishSchemas {
		counts[s] = len(selected[s])
		total += len(selected[s])
	}
	if total == 0 {
		handlePublishHold(pc, now, state, notifier)
		return
	}
	files := make(map[string][]byte, len(publishSchemas)+3)
	var all strings.Builder
	for _, s := range publishSchemas {
		var b strings.Builder
		for _, p := range selected[s] {
			b.WriteString(publishAddr(p))
			b.WriteByte('\n')
		}
		files[s+".txt"] = []byte(b.String())
		all.WriteString(b.String())
	}
	files["all.txt"] = []byte(all.String())
	files["README.md"] = []byte(renderPublishReadme(now, counts, false))
	files["stats.json"] = renderPublishStats(now, counts, total, false)
	files["LICENSE"] = []byte(publishLicense)
	if err := writePublishFiles(pc.Dir, files); err != nil {
		log.Printf("publish: write %s: %v", pc.Dir, err)
		return
	}
	state.lastSuccess = now
	state.alerted = false
	log.Printf("publish: wrote %d proxies (http=%d https=%d socks4=%d socks5=%d) to %s",
		total, counts["http"], counts["https"], counts["socks4"], counts["socks5"], pc.Dir)
}

// handlePublishHold keeps the previous non-empty snapshot, but after
// publishMaxHold it rewrites README/stats with a stale marker and raises one
// publish_hold alert per episode so a silent outage cannot freeze the public
// list forever.
func handlePublishHold(pc proxy.PublishConfig, now time.Time, state *publishState, notifier *webhookNotifier) {
	last := state.lastSuccess
	if last.IsZero() {
		last = readPublishUpdated(pc.Dir)
	}
	age := now.Sub(last)
	if !last.IsZero() && age < publishMaxHold {
		log.Printf("publish: no eligible anonymous proxies; keeping previous files (%s old)", age.Truncate(time.Minute))
		return
	}
	if last.IsZero() {
		log.Printf("publish: no eligible anonymous proxies and no previous snapshot")
		return
	}
	counts, total := readPublishStats(pc.Dir)
	files := map[string][]byte{
		"README.md":  []byte(renderPublishReadme(last, counts, true)),
		"stats.json": renderPublishStats(last, counts, total, true),
	}
	if err := writePublishFiles(pc.Dir, files); err != nil {
		log.Printf("publish: write stale marker: %v", err)
		return
	}
	if !state.alerted {
		state.alerted = true
		if notifier != nil {
			notifier.Send(alertEvent{
				Kind:     "publish_hold",
				Severity: "warning",
				Text:     fmt.Sprintf("validated proxy publication has no fresh entries for %s (last success %s)", age.Truncate(time.Minute), last.Format(time.RFC3339)),
			})
		}
	}
	log.Printf("publish: HOLD %.1fh without fresh entries; marked stale in %s", age.Hours(), pc.Dir)
}

// publishEligible is the anonymous counterpart of stableEligible: only
// credential-free plain proxies from an allowed public source, with repeated
// successful checks and no strikes.
func publishEligible(p *proxy.Proxy, allowed map[string]bool) bool {
	if p == nil || !allowed[p.Source()] {
		return false
	}
	switch p.Schema {
	case "http", "https", "socks4", "socks5":
	default:
		return false
	}
	if p.GetProxyAuth() != "" || strings.Contains(p.Host, "@") {
		return false
	}
	if p.Host == "" || p.Port <= 0 || p.Port > 65535 {
		return false
	}
	if p.OKTotal() < stableMinProofs {
		return false
	}
	if p.CheckFails() != 0 || p.ConsecFails() != 0 || p.CheckIsSlow() || p.TLSHonestyRank() < 0 {
		return false
	}
	return true
}

func selectPublishable(bucket *proxy.Bucket, maxPerSchema int, allowed map[string]bool) map[string][]*proxy.Proxy {
	out := make(map[string][]*proxy.Proxy, len(publishSchemas))
	if bucket == nil {
		return out
	}
	for _, p := range bucket.LiveListUnranked(proxy.AliveChecked, stableWindow) {
		if publishEligible(p, allowed) {
			out[p.Schema] = append(out[p.Schema], p)
		}
	}
	for _, s := range publishSchemas {
		list := out[s]
		sort.Slice(list, func(i, j int) bool { return stableRank(list[i], list[j]) })
		if maxPerSchema > 0 && len(list) > maxPerSchema {
			list = list[:maxPerSchema]
		}
		out[s] = list
	}
	return out
}

func publishAddr(p *proxy.Proxy) string {
	host := strings.Trim(strings.TrimSpace(p.Host), "[]")
	return net.JoinHostPort(host, strconv.Itoa(p.Port))
}

func renderPublishReadme(now time.Time, counts map[string]int, stale bool) string {
	total := 0
	for _, s := range publishSchemas {
		total += counts[s]
	}
	raw := "https://raw.githubusercontent.com/" + publishListRepo + "/main/validated_proxies/"
	var b strings.Builder
	b.WriteString("# Free proxy list — validated anonymous HTTP, HTTPS, SOCKS4 and SOCKS5\n\n")
	if stale {
		b.WriteString("> **STALE:** no fresh proxies passed validation for more than 6 hours; the files below are the last known list.\n\n")
	} else {
		b.WriteString("> Updated hourly. Every entry passed anonymity and connectivity checks; no credentials are included.\n\n")
	}
	b.WriteString("Updated (UTC): " + now.Format(time.RFC3339) + "\n\n")
	b.WriteString("## Download\n\n")
	b.WriteString("- [all.txt](" + raw + "all.txt)\n")
	for _, s := range publishSchemas {
		b.WriteString("- [" + s + ".txt](" + raw + s + ".txt) — " + strconv.Itoa(counts[s]) + " proxies\n")
	}
	b.WriteString("\nOne `host:port` per line. `stats.json` carries counts and the stale flag.\n\n")
	b.WriteString("| Protocol | Proxies |\n| --- | ---: |\n")
	for _, s := range publishSchemas {
		fmt.Fprintf(&b, "| %s | %d |\n", s, counts[s])
	}
	fmt.Fprintf(&b, "| **Total** | **%d** |\n\n", total)
	b.WriteString("## Validation\n\n")
	b.WriteString("Entries come only from public sources listed in protator's `sites.txt` (never from local files or subscription imports) and contain no credentials. ")
	b.WriteString("Selection: proof of life within 30 minutes, at least 2 successful checks, zero check/serve failure streaks, not slow, not a forged TLS exit, ")
	b.WriteString("ranked by successful checks then latency, capped per protocol.\n\n")
	b.WriteString("Built by [protator](https://github.com/hzcht/protator), a self-hosted rotating proxy collector and forward proxy.\n\n")
	b.WriteString("## Responsible use, abuse and takedown\n\n")
	b.WriteString("Provided for testing, research and personal use only. Use of any proxy is at the user's own responsibility. ")
	b.WriteString("These are third-party hosts not operated by this project. To report abuse or request removal, open an issue at ")
	b.WriteString("https://github.com/" + publishListRepo + "/issues or contact the maintainer via https://github.com/hzcht.\n\n")
	b.WriteString("Data in this directory is dedicated to the public domain under CC0 1.0 (see `LICENSE`).\n")
	return b.String()
}

// publishStats is the stable machine-readable metadata (no sources or
// credentials) published next to the protocol files.
type publishStats struct {
	UpdatedAt string         `json:"updated_at"`
	Stale     bool           `json:"stale"`
	Total     int            `json:"total"`
	Protocols map[string]int `json:"protocols"`
}

func renderPublishStats(now time.Time, counts map[string]int, total int, stale bool) []byte {
	ps := publishStats{UpdatedAt: now.Format(time.RFC3339), Stale: stale, Total: total, Protocols: counts}
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return []byte("{}\n")
	}
	return append(b, '\n')
}

const publishLicense = `CC0 1.0 Universal (public domain dedication)

The proxy list data in this directory is dedicated to the public domain
under CC0 1.0 Universal:
https://creativecommons.org/publicdomain/zero/1.0/

No warranty is provided; entries are third-party hosts and validity can
change at any time.
`

func readPublishUpdated(dir string) time.Time {
	f, err := os.Open(filepath.Join(dir, "README.md"))
	if err != nil {
		return time.Time{}
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if ts, ok := strings.CutPrefix(sc.Text(), "Updated (UTC): "); ok {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(ts)); err == nil {
				return t
			}
			return time.Time{}
		}
	}
	return time.Time{}
}

func readPublishStats(dir string) (map[string]int, int) {
	counts := make(map[string]int, len(publishSchemas))
	raw, err := os.ReadFile(filepath.Join(dir, "stats.json"))
	if err != nil {
		return counts, 0
	}
	var ps publishStats
	if json.Unmarshal(raw, &ps) != nil {
		return counts, 0
	}
	for _, s := range publishSchemas {
		counts[s] = ps.Protocols[s]
	}
	if ps.Total == 0 {
		for _, n := range counts {
			ps.Total += n
		}
	}
	return counts, ps.Total
}

func writePublishFiles(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writePublishFile(filepath.Join(dir, name), files[name]); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func writePublishFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".publish-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
