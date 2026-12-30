package proxy

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSites(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSiteListRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.txt")
	// Comment, blank lines and a CRLF tail, i.e. what a hand-edited file
	// looks like on Windows.
	writeSites(t, path, "# curated\r\nhttps://a.example/list.txt\r\n\r\nhttps://b.example/list.txt\r\n")

	l, err := LoadSiteList(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := l.URLs(); len(got) != 2 || got[0] != "https://a.example/list.txt" {
		t.Fatalf("URLs = %v", got)
	}
	added, err := l.Add("C.Example/New-List.TXT")
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if !added {
		t.Fatal("Add reported no change for a new entry")
	}
	// Scheme and host are lowercased (they are case-insensitive); the path is
	// not (it is case-sensitive).
	if got := l.URLs(); got[2] != "https://c.example/New-List.TXT" {
		t.Fatalf("Add did not normalize: %q", got[2])
	}
	// ... which is also what makes the dup check work: this is b.example.
	if again, err := l.Add("B.EXAMPLE/list.txt"); err != nil || again {
		t.Errorf("Add of an existing URL in different case: added=%v err=%v", again, err)
	}
	if l.Remove("HTTPS://B.EXAMPLE/list.txt") != true {
		t.Error("Remove should match case-insensitively after normalization")
	}
	if l.Remove("https://a.example/list.txt") != true {
		t.Error("Remove of a present entry returned false")
	}
	if l.Remove("https://a.example/list.txt") {
		t.Error("Remove of an absent entry returned true")
	}
}

// The admin editor saves over an existing file, twice in a row in practice, and
// keeps a .bak. That only works if the atomic replace really replaces on this
// platform.
func TestSaveSiteListReplacesAndBacksUp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sites.txt")
	writeSites(t, path, "# keep me\nhttps://a.example/1.txt\nhttps://b.example/2.txt\n")

	l, err := LoadSiteList(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Add("https://c.example/3.txt"); err != nil {
		t.Fatal(err)
	}
	if err := SaveSiteList(l); err != nil {
		t.Fatalf("first save: %v", err)
	}
	// Second save over the file the first one wrote: the replacement path.
	if l.Remove("https://a.example/1.txt") != true {
		t.Fatal("Remove returned false")
	}
	if err := SaveSiteList(l); err != nil {
		t.Fatalf("second save over an existing file: %v", err)
	}

	final, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(final)
	for _, want := range []string{"# keep me", "https://b.example/2.txt", "https://c.example/3.txt"} {
		if !strings.Contains(body, want) {
			t.Errorf("final file missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "a.example") {
		t.Errorf("removed entry still in the file:\n%s", body)
	}

	// The .bak must hold the revision as it was before the last save (which
	// still had a.example), and it must survive being overwritten.
	bak, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("no backup: %v", err)
	}
	if !strings.Contains(string(bak), "a.example") {
		t.Errorf("backup lost the entry the last save removed:\n%s", bak)
	}
	if !strings.Contains(string(bak), "c.example") {
		t.Errorf("backup is not the previous revision:\n%s", bak)
	}

	// And what the collector reads back must match the editor's own view.
	reread, err := LoadSiteList(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reread.URLs(); len(got) != 2 {
		t.Errorf("collector reads %v, want the two surviving entries", got)
	}
}

// A BOM is what every Windows editor offers to add, and it silently turns the
// first line of sites.txt into a URL.
func TestLoadSitesStripsBOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sites.txt")
	// BOM at the start of the file (what Windows editors write) plus a stray
	// one on a later line, which is what a copy-paste leaves behind.
	writeSites(t, path, "\ufeff# a comment\r\nhttps://a.example/1.txt\r\n\ufeffhttps://b.example/2.txt\r\n")

	got, err := LoadSites(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://a.example/1.txt", "https://b.example/2.txt"}
	if len(got) != len(want) {
		t.Fatalf("LoadSites = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}

	// The editor's view must agree, and saving it must drop the BOM for good.
	l, err := LoadSiteList(path)
	if err != nil {
		t.Fatal(err)
	}
	if l.Entries[0].Comment != "# a comment" {
		t.Errorf("first line is not a comment: %+v", l.Entries[0])
	}
	if _, err := l.Add("https://c.example/3.txt"); err != nil {
		t.Fatal(err)
	}
	if err := SaveSiteList(l); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(raw), "\ufeff") {
		t.Error("saved file still starts with a BOM")
	}
	if !strings.Contains(string(raw), "# a comment") {
		t.Errorf("comment lost: %s", raw)
	}
	again, err := LoadSites(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 3 {
		t.Errorf("collector reads %q, want 3 entries", again)
	}
}

func TestSiteListAddRejectsJunk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sites.txt")
	writeSites(t, path, "https://a.example/1.txt\n")
	l, err := LoadSiteList(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "   ", "# comment", "ftp://x/y", "not a url", "://missing-scheme",
		"file:///etc/passwd", "javascript:alert(1)",
	} {
		if _, err := l.Add(bad); err == nil {
			t.Errorf("Add(%q) was accepted", bad)
		}
	}
	if got := l.URLs(); len(got) != 1 {
		t.Errorf("a rejected add changed the list: %v", got)
	}
}

// The picker's proven tier is only as good as its window: if the window closes
// before the next revalidation pass, the picker has nothing to aim at and
// serves the unverified bulk. That misconfiguration is invisible at runtime, so
// fillDefaults has to say something.
func TestPickFreshWindowMustOutlastRevalidation(t *testing.T) {
	cfg := &Config{}
	cfg.Server.PickFreshWindow = Duration{time.Minute}
	cfg.Storage.RevalidateInterval = Duration{15 * time.Minute}
	logged := captureLog(t, func() { _ = cfg.fillDefaults() })
	if !strings.Contains(logged, "pick_fresh_window") {
		t.Errorf("no warning about pick_fresh_window (1m) < revalidate_interval (15m); log was:\n%s", logged)
	}

	// The default pairing must be consistent, or the warning would fire on
	// every normal start.
	def := &Config{}
	logged = captureLog(t, func() { _ = def.fillDefaults() })
	if strings.Contains(logged, "pick_fresh_window") {
		t.Errorf("the shipped defaults warn about themselves:\n%s", logged)
	}
	if got, reval := def.Server.PickFreshWindow.Duration, def.Storage.RevalidateInterval.Duration; got < reval {
		t.Errorf("default pick_fresh_window (%s) is shorter than revalidate_interval (%s)", got, reval)
	}
}

func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var sb strings.Builder
	flags := log.Flags()
	log.SetOutput(&sb)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
	}()
	fn()
	return sb.String()
}

func TestSaveSiteListNeedsPath(t *testing.T) {
	if err := SaveSiteList(&SiteList{Entries: []SiteEntry{{URL: "https://x/y"}}}); err == nil {
		t.Error("SaveSiteList without a path should fail")
	}
}

// URLLen must equal len(URL()) for every shape of proxy, including the VLESS
// variant: the queue save measures with it to choose the tail to keep, and an
// off-by-one would silently drop entries from the persisted queue.
func TestURLLenMatchesURL(t *testing.T) {
	proxies := []*Proxy{
		{Schema: "http", Host: "1.2.3.4", Port: 8080},
		{Schema: "", Host: "10.0.0.1", Port: 80},
		{Schema: "socks5", Host: "2001:db8::1", Port: 1080},
		{Schema: "vless", Host: "5.6.7.8", Port: 443},
	}
	for _, p := range proxies {
		if got, want := p.URLLen(), len(p.URL()); got != want {
			t.Errorf("URLLen(%s) = %d, want %d", p.URL(), got, want)
		}
	}
	v := &Proxy{Schema: "vless", Host: "5.6.7.8", Port: 443}
	v.SetVLESS("uuid-here", "", "example.com", "pk", "sid", "", false)
	if got, want := v.URLLen(), len(v.URL()); got != want {
		t.Errorf("vless URLLen = %d, want %d (url %q)", got, want, v.URL())
	}
}

// An oversized queue keeps its *newest* entries (the tail), and the file must
// stay under the budget. The reverse (keeping the head) re-seeds every restart
// with the stalest entries in the queue.
func TestSaveBucketAtomicKeepsNewestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.lst")
	var all []*Proxy
	for i := 0; i < 200; i++ {
		all = append(all, &Proxy{Schema: "http", Host: "10.1.2.3", Port: 8000 + i})
	}
	// Budget that fits roughly half of them.
	budget := int64(100 * 30)
	if err := SaveBucketAtomic(path, all, budget); err != nil {
		t.Fatal(err)
	}
	loaded := ReadQueue(path)
	if len(loaded) == 0 || len(loaded) >= len(all) {
		t.Fatalf("loaded %d entries, want a trim of %d", len(loaded), len(all))
	}
	if loaded[0].Port <= all[0].Port {
		t.Fatalf("the kept head is entry port %d, the oldest is %d: the wrong end was trimmed",
			loaded[0].Port, all[0].Port)
	}
	if last := loaded[len(loaded)-1]; last.Port != all[len(all)-1].Port {
		t.Fatalf("the newest entry (port %d) was dropped; kept tail ends at %d",
			all[len(all)-1].Port, last.Port)
	}
	if st, err := os.Stat(path); err == nil && st.Size() > budget {
		t.Fatalf("saved file is %d bytes over the %d budget", st.Size(), budget)
	}
}

// Credentials on a plain http/https/socks5 proxy must survive the queue save:
// SaveBucketAtomic writes AppendURL, and a save that drops the userinfo
// resurrects the proxy without its password on the next start.
func TestSaveBucketAtomicPreservesCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.lst")
	lines := []string{
		"http://user:pass@1.2.3.4:8080",
		"http://u%40er:p%3Ass@1.2.3.4:8080",
		"https://user:pass@1.2.3.4:8443",
		"socks5://user:pass@1.2.3.4:1080",
	}
	var all []*Proxy
	for _, line := range lines {
		p, err := ParseProxyLine(line)
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		all = append(all, p)
	}
	if err := SaveBucketAtomic(path, all, 1<<20); err != nil {
		t.Fatal(err)
	}
	loaded := ReadQueue(path)
	if len(loaded) != len(lines) {
		t.Fatalf("loaded %d entries, want %d", len(loaded), len(lines))
	}
	for i, p := range loaded {
		if got := p.URL(); got != lines[i] {
			t.Errorf("entry %d: save/reload changed the line: %q -> %q", i, lines[i], got)
		}
	}
}

// A budget smaller than a single entry keeps the newest entry anyway. The
// forced-keep clamp in the tail walk used to be undone by the per-line budget
// check in the render loop, which broke on the first oversized line and
// renamed an empty file into place — seeding an empty queue on the next start,
// exactly what the clamp's comment promised never to do.
// The queue file carries the "\t<source>" attribution suffix so a restart does
// not blank every seeded proxy's site origin (publication and per-source
// counters depend on it).
func TestSaveBucketAtomicPreservesSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.lst")
	pub := &Proxy{Schema: "http", Host: "1.2.3.4", Port: 8080}
	pub.SetSource("https://public.example/list.txt")
	priv := &Proxy{Schema: "http", Host: "2.2.2.2", Port: 1080}
	priv.SetSource("private://config/private.txt")
	plain := &Proxy{Schema: "http", Host: "3.3.3.3", Port: 3128}
	if err := SaveBucketAtomic(path, []*Proxy{pub, priv, plain}, 1<<20); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "https://public.example/list.txt") {
		t.Fatalf("source suffix missing from queue file: %q", raw)
	}
	loaded := ReadQueue(path)
	if len(loaded) != 3 {
		t.Fatalf("loaded %d, want 3", len(loaded))
	}
	byHost := make(map[string]*Proxy)
	for _, p := range loaded {
		byHost[p.Host] = p
	}
	if byHost["1.2.3.4"].Source() != "https://public.example/list.txt" {
		t.Fatalf("public source = %q", byHost["1.2.3.4"].Source())
	}
	if byHost["2.2.2.2"].Source() != "private://config/private.txt" || !byHost["2.2.2.2"].IsPrivate() {
		t.Fatalf("private entry lost source/class: %+v", byHost["2.2.2.2"])
	}
	if byHost["3.3.3.3"].Source() != "" {
		t.Fatalf("unattributed source = %q", byHost["3.3.3.3"].Source())
	}
}

func TestSaveBucketAtomicForcesNewestEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q.lst")
	all := []*Proxy{{Schema: "http", Host: "10.1.2.3", Port: 80}}
	// Budget 8 bytes < the 19-byte URL + newline: nothing fits, keep one.
	if err := SaveBucketAtomic(path, all, 8); err != nil {
		t.Fatal(err)
	}
	loaded := ReadQueue(path)
	if len(loaded) != 1 || loaded[0].Port != 80 {
		t.Fatalf("forced-keep must write the newest entry, got %d entries", len(loaded))
	}
}

// The load-failure latch is per path: a failed read of one queue file must
// block only THAT file's overwrite. One global flag used to be cleared by a
// successful read of a different file (proxy.lst failed → good_proxies.last
// read fine → the save loop clobbered the unreadable queue with an empty one).
func TestQueueLoadLatchIsPerPath(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.lst") // a directory: unreadable, not missing
	good := filepath.Join(dir, "good.lst")
	if err := os.Mkdir(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, []byte("http://10.1.2.3:8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ReadQueue(bad) // latches: unreadable, not absent
	if !queueLoadIsFailed(bad) {
		t.Fatal("an unreadable queue file must latch its path")
	}
	ReadQueue(good) // a successful read of a DIFFERENT path must not clear it
	if !queueLoadIsFailed(bad) {
		t.Fatal("a successful read of another file cleared the failed file's latch")
	}
	p := &Proxy{Schema: "http", Host: "10.9.9.9", Port: 80}
	if err := SaveBucketAtomic(bad, []*Proxy{p}, 1<<20); err == nil {
		t.Fatal("the failed file must refuse to be overwritten")
	}
	if err := SaveBucketAtomic(good, []*Proxy{p}, 1<<20); err != nil {
		t.Fatalf("the readable file must save normally: %v", err)
	}
}

// A crash between CreateTemp and rename leaves temp files behind (their
// cleanup defer never ran). SweepOrphanTMP removes exactly those patterns at
// startup and nothing else.
func TestSweepOrphanTMP(t *testing.T) {
	dir := t.TempDir()
	orphans := []string{
		filepath.Join(dir, ".sites-123456.tmp"),
		filepath.Join(dir, ".queue-999999.tmp"),
		filepath.Join(dir, ".debug-123456.tmp"),
		// Legacy shape of the debug-proxies temp from older installs.
		filepath.Join(dir, "debug_proxies.txt.tmp"),
		filepath.Join(dir, "debug_proxies.txt.tmp42424242"),
	}
	for _, f := range orphans {
		if err := os.WriteFile(f, []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Files that must survive: the real targets, a .bak, an unrelated .tmp.
	survivors := []string{
		filepath.Join(dir, "sites.txt"),
		filepath.Join(dir, "proxy.lst"),
		filepath.Join(dir, "sites.txt.bak"),
		filepath.Join(dir, "other.tmp"), // not one of our patterns
	}
	for _, f := range survivors {
		if err := os.WriteFile(f, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	SweepOrphanTMP(dir)

	for _, f := range orphans {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("orphan %s was not swept (err=%v)", filepath.Base(f), err)
		}
	}
	for _, f := range survivors {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("sweep removed a file it must not touch: %s (%v)", filepath.Base(f), err)
		}
	}
}

// readLinesTail must return exactly the newest maxLines lines, in order, and
// must not need the file to fit in memory to do it.
func TestReadLinesTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	var b strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&b, "line-%d\n", i)
	}
	writeSites(t, path, b.String())

	got, err := readLinesTail(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"line-8", "line-9", "line-10"}
	if len(got) != len(want) {
		t.Fatalf("tail = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("tail = %v, want %v", got, want)
		}
	}
	// Fewer lines than the cap must not pad or reorder.
	all, err := readLinesTail(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 10 || all[0] != "line-1" || all[9] != "line-10" {
		t.Fatalf("short file tail = %v", all)
	}
}

// The audit trail is append-only and grows with every validated proxy. At the
// configured cap it must rewrite itself down to the newest half atomically,
// so a 500k-line file from an older build cannot decide startup RSS.
func TestAppendGoodRotatesAtCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "good_proxies.last")
	for i := 1; i <= 4; i++ {
		AppendGood(path, fmt.Sprintf("http://10.9.0.%d:80", i), 0)
	}
	CloseGoodWriters()

	rotations := Stats.GoodRotations.Load()
	AppendGood(path, "http://10.9.0.5:80", 4)
	CloseGoodWriters()

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("after rotation the file has %d lines, want the newest 2: %v", len(lines), lines)
	}
	if lines[0] != "http://10.9.0.4:80" || lines[1] != "http://10.9.0.5:80" {
		t.Fatalf("rotation kept the wrong lines: %v", lines)
	}
	if got := Stats.GoodRotations.Load() - rotations; got != 1 {
		t.Fatalf("good_rotations delta = %d, want 1", got)
	}
}
