package proxy

import (
	"bufio"
	"fmt"
	"log"
	neturl "net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	configembed "github.com/hzcht/protator/config"
)

// LoadSites reads a list file (one URL per line), skipping comments and blank
// lines, and returns unique entries in stable sorted order. Entries are
// normalized (missing scheme, github blob -> raw) before dedup so that
// duplicates written in different forms collapse.
func LoadSites(path string) ([]string, error) {
	var lines []string
	var err error
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) && normalizeDefaultPath(path) == embeddedSitesPath {
		lines = embeddedLines(configembed.DefaultSites)
	} else {
		lines, err = readLines(path)
	}
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		l = normalizeSiteURL(l)
		if _, ok := seen[l]; ok {
			continue
		}
		seen[l] = struct{}{}
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s does not contain any entries", path)
	}
	sort.Strings(out)
	return out, nil
}

var reGithubBlob = regexp.MustCompile(`^(https?://)github\.com/([^/]+/[^/]+)/blob/([^/]+)/(.+)$`)

// normalizeSiteURL repairs common source-URL defects:
//   - missing scheme ("example.com/x" -> "https://example.com/x")
//   - github blob pages ("github.com/o/r/blob/br/path" ->
//     "raw.githubusercontent.com/o/r/br/path"), which serve HTML instead of
//     the raw list.
//   - scheme and host case, which are case-insensitive per RFC 3986. Lowering
//     them is what makes Add dedupe and Remove match reliably; the path is
//     left alone because it is case-sensitive.
func normalizeSiteURL(u string) string {
	if !strings.Contains(u, "://") {
		u = "https://" + u
	}
	if m := reGithubBlob.FindStringSubmatch(u); m != nil {
		u = "https://raw.githubusercontent.com/" + m[2] + "/" + m[3] + "/" + m[4]
	}
	parsed, err := neturl.Parse(u)
	if err != nil {
		return u
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	return parsed.String()
}

// SiteList is the editable view of a sites file that the admin page edits.
// Comments are preserved (with the text they were written with) and the
// entries keep their file order, so an operator's annotations survive an edit
// made from the browser.
type SiteList struct {
	Path    string
	Entries []SiteEntry
}

// SiteEntry is one line of a sites file. Exactly one of Comment/URL is set.
type SiteEntry struct {
	Comment string // non-empty for a "#" line
	URL     string // non-empty for an entry line
}

// Add appends a URL (normalized) and reports whether it was new. Blank input
// and lines that are only a comment are rejected.
func (l *SiteList) Add(raw string) (bool, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return false, fmt.Errorf("empty URL")
	}
	if strings.HasPrefix(u, "#") {
		return false, fmt.Errorf("that is a comment, not a URL")
	}
	u = normalizeSiteURL(u)
	if !validSiteURL(u) {
		return false, fmt.Errorf("not an http(s) URL: %s", raw)
	}
	for i := range l.Entries {
		if l.Entries[i].URL == u {
			return false, nil
		}
	}
	l.Entries = append(l.Entries, SiteEntry{URL: u})
	return true, nil
}

// Remove drops a URL and reports whether it was present. The first match wins,
// so removing twice is a no-op the second time.
func (l *SiteList) Remove(raw string) bool {
	u := normalizeSiteURL(strings.TrimSpace(raw))
	for i := range l.Entries {
		if l.Entries[i].URL == u {
			l.Entries = append(l.Entries[:i], l.Entries[i+1:]...)
			return true
		}
	}
	return false
}

// URLs returns just the entry lines, in file order.
func (l *SiteList) URLs() []string {
	out := make([]string, 0, len(l.Entries))
	for _, e := range l.Entries {
		if e.URL != "" {
			out = append(out, e.URL)
		}
	}
	return out
}

// Render produces the file contents: every line in its original order,
// comments included.
func (l *SiteList) Render() []byte {
	var b strings.Builder
	b.Grow(len(l.Entries) * 96)
	for _, e := range l.Entries {
		if e.Comment != "" {
			b.WriteString(e.Comment)
		} else {
			b.WriteString(e.URL)
		}
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// LoadSiteList reads a sites file, keeping comments and order. A missing file
// is not an error: it yields an empty list, so a first-run add works.
func LoadSiteList(path string) (*SiteList, error) {
	l := &SiteList{Path: path}
	var lines []string
	var err error
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) && normalizeDefaultPath(path) == embeddedSitesPath {
		lines = embeddedLines(configembed.DefaultSites)
	} else {
		lines, err = readLines(path)
		if err != nil {
			if os.IsNotExist(err) {
				return l, nil
			}
			return nil, err
		}
	}
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			// Blank lines carry no information; the renderer re-derives them.
		case strings.HasPrefix(trimmed, "#"):
			l.Entries = append(l.Entries, SiteEntry{Comment: trimmed})
		default:
			l.Entries = append(l.Entries, SiteEntry{URL: normalizeSiteURL(trimmed)})
		}
	}
	return l, nil
}

// validSiteURL keeps the list to things the collector can actually fetch.
func validSiteURL(u string) bool {
	parsed, err := neturl.Parse(u)
	if err != nil {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	return parsed.Host != ""
}

// ReadQueue parses persisted proxy.lst lines into Proxies. Invalid lines are
// skipped.
func ReadQueue(path string) []*Proxy {
	return readQueueCapped(path, 0)
}

// ReadQueueLast is ReadQueue capped at the last maxLines lines (max <= 0
// means no cap). Used for append-only audit files that grow without bound.
func ReadQueueLast(path string, maxLines int) []*Proxy {
	return readQueueCapped(path, maxLines)
}

// queueLoadFailed latches a *read error* (not "file absent") per queue path:
// the first dirty save after such a load would overwrite the real file with
// whatever the (empty) in-memory queue holds — an AV lock or a transient I/O
// error turning into permanent data loss. Keyed by path because one global
// flag used to be cleared by a successful read of a DIFFERENT file (proxy.lst
// failed → good_proxies.last read fine → the save loop happily clobbered the
// unreadable queue). The latch is cleared only by a successful read of the
// same path (i.e. the next start).
var queueLoadFailed sync.Map // path -> *atomic.Bool

func setQueueLoadFailed(path string, failed bool) {
	v, _ := queueLoadFailed.LoadOrStore(path, new(atomic.Bool))
	v.(*atomic.Bool).Store(failed)
}

func queueLoadIsFailed(path string) bool {
	if v, ok := queueLoadFailed.Load(path); ok {
		return v.(*atomic.Bool).Load()
	}
	return false
}

func readQueueCapped(path string, maxLines int) []*Proxy {
	var lines []string
	var err error
	if maxLines > 0 {
		// Bind the whole read, not just the slice afterwards: the audit file
		// can hold half a million lines, and readLines materialized every one
		// of them (strings included) only for the tail to be kept.
		lines, err = readLinesTail(path, maxLines)
	} else {
		lines, err = readLines(path)
	}
	if err != nil {
		// Used to vanish silently: an unreadable/missing proxy.lst looked
		// exactly like an empty one, and an incident could not tell "cold
		// start" from "disk error, queue is empty again".
		if !os.IsNotExist(err) {
			log.Printf("queue: cannot read %s: %v (the queue file will NOT be overwritten until a successful load)", path, err)
			Stats.QueueLoadFailures.Add(1)
			setQueueLoadFailed(path, true)
		}
		return nil
	}
	setQueueLoadFailed(path, false)
	seen := make(map[string]struct{}, len(lines))
	out := make([]*Proxy, 0, len(lines))
	for _, l := range lines {
		urlPart, src, _ := strings.Cut(l, "\t")
		p, err := ParseProxyLine(urlPart)
		if err != nil {
			continue
		}
		if _, ok := seen[p.Key()]; ok {
			continue
		}
		seen[p.Key()] = struct{}{}
		if src = strings.TrimSpace(src); src != "" {
			p.SetSource(src)
			if strings.HasPrefix(src, "private://") {
				p.SetPrivate(true)
			}
		}
		out = append(out, p)
	}
	return out
}

// LoadRegexLines reads regexp.txt. Lines starting with '#' are comments.
func LoadRegexLines(path string) ([]string, error) {
	var lines []string
	var err error
	if _, statErr := os.Stat(path); os.IsNotExist(statErr) && normalizeDefaultPath(path) == embeddedRegexpPath {
		lines = embeddedLines(configembed.DefaultRegexp)
	} else {
		lines, err = readLines(path)
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	return out, nil
}

func cleanLine(s string) string {
	l := strings.TrimPrefix(strings.TrimRight(s, "\r"), "\ufeff")
	if strings.TrimSpace(l) == "" {
		return ""
	}
	return l
}

// readLinesTail is readLines capped at the last maxLines non-empty lines. It
// keeps a ring buffer the size of the cap instead of materializing the file:
// the audit trail can hold half a million lines, and only its tail is worth
// loading. maxLines <= 0 falls back to readLines.
func readLinesTail(path string, maxLines int) ([]string, error) {
	if maxLines <= 0 {
		return readLines(path)
	}
	f, err := os.Open(path) // #nosec G304 -- path comes from trusted config/data roots
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	ring := make([]string, maxLines)
	n, next := 0, 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		l := cleanLine(sc.Text())
		if l == "" {
			continue
		}
		ring[next] = l
		next = (next + 1) % maxLines
		if n < maxLines {
			n++
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, n)
	start := next - n
	if start < 0 {
		start += maxLines
	}
	for i := 0; i < n; i++ {
		out = append(out, ring[(start+i)%maxLines])
	}
	return out, nil
}

// countLines counts non-empty lines without retaining them (the audit file is
// the one input that can be large on disk but must not be large in memory).
func countLines(path string) int64 {
	f, err := os.Open(path) // #nosec G304 -- path comes from trusted config/data roots
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var n int64
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	if sc.Err() != nil {
		return 0
	}
	return n
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path) // #nosec G304 -- path comes from trusted config/data roots
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	// A 64 KB starting window, grown on demand. Every line read here is a
	// proxy address or a site URL; the 1 MB fixed buffer used to be allocated
	// up front on each of the four readers that open at startup, which is
	// memory spent for a line length that never occurs.
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		l := cleanLine(sc.Text())
		if l == "" {
			continue
		}
		lines = append(lines, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}

// fileExists reports whether path exists and is not a directory.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
