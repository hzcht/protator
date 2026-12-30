package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"protator/proxy"
)

const testPubSrc = "https://public.example/list.txt"

func eligibleAnon(schema, host string, port int, latency time.Duration) *proxy.Proxy {
	p := &proxy.Proxy{Schema: schema, Host: host, Port: port}
	p.SetSource(testPubSrc)
	p.MarkAlive(latency)
	p.MarkAlive(latency)
	return p
}

func allowedPub() map[string]bool { return map[string]bool{testPubSrc: true} }

func TestPublishFilterAndRanking(t *testing.T) {
	b := proxy.NewBucket(0)
	slow := eligibleAnon("http", "1.1.1.1", 8080, 900*time.Millisecond)
	slow.MarkCheckSlow(true)
	forged := eligibleAnon("http", "1.1.1.2", 8080, 10*time.Millisecond)
	forged.MarkTLSHonesty(false)
	withAuth := eligibleAnon("http", "1.1.1.3", 8080, 10*time.Millisecond)
	withAuth.SetProxyAuth("user:pass")
	vless := eligibleAnon("vless", "1.1.1.4", 443, 10*time.Millisecond)
	once := &proxy.Proxy{Schema: "socks5", Host: "1.1.1.5", Port: 1080}
	once.SetSource(testPubSrc)
	once.MarkAlive(20 * time.Millisecond)
	failed := eligibleAnon("socks5", "1.1.1.6", 1080, 20*time.Millisecond)
	failed.MarkCheckFail()
	static := eligibleAnon("http", "1.1.1.7", 8080, 10*time.Millisecond)
	static.SetSource("static://links.txt")
	unlisted := eligibleAnon("http", "1.1.1.8", 8080, 10*time.Millisecond)
	unlisted.SetSource("https://other.example/list.txt")
	goodFast := eligibleAnon("http", "2.2.2.2", 8080, 5*time.Millisecond)
	goodSlow := eligibleAnon("http", "2.2.2.1", 8080, 50*time.Millisecond)
	for _, p := range []*proxy.Proxy{slow, forged, withAuth, vless, once, failed, static, unlisted, goodFast, goodSlow} {
		b.Add(p)
	}

	got := selectPublishable(b, 1, allowedPub())
	httpList := got["http"]
	if len(httpList) != 1 || httpList[0] != goodFast {
		t.Fatalf("http selection = %v, want only fastest good %v", httpList, goodFast)
	}
	if len(got["socks5"]) != 0 {
		t.Fatalf("socks5 selection = %v, want empty", got["socks5"])
	}
	if len(got["vless"]) != 0 {
		t.Fatal("credentialed protocol leaked into publish selection")
	}

	// With a larger cap both good entries survive and fastest ranks first.
	all := selectPublishable(b, 10, allowedPub())
	if len(all["http"]) != 2 || all["http"][0] != goodFast {
		t.Fatalf("http selection without cap = %v, want [fastest, slower]", all["http"])
	}
}

func TestPublishSourceFilterAndCredentials(t *testing.T) {
	p := eligibleAnon("socks5", "3.3.3.3", 1080, time.Millisecond)
	p.SetProxyAuth("u:p")
	if publishEligible(p, allowedPub()) {
		t.Fatal("proxy with auth must not be publishable")
	}
	for _, src := range []string{"", "static://links.txt", "https://other.example/list.txt"} {
		q := eligibleAnon("http", "3.3.3.4", 8080, time.Millisecond)
		q.SetSource(src)
		if publishEligible(q, allowedPub()) {
			t.Fatalf("source %q must not be publishable", src)
		}
	}
	srcFile := filepath.Join(t.TempDir(), "sites.txt")
	content := "# comment\n" + testPubSrc + "\nstatic://local.txt\nhttps://sub.example/profile\nhttps://excluded.example/list.txt\n"
	if err := os.WriteFile(srcFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	allowed := loadPublishSources(srcFile, []string{"https://excluded.example/list.txt"})
	if !allowed[testPubSrc] || allowed["static://local.txt"] || allowed["https://excluded.example/list.txt"] {
		t.Fatalf("allowed sources = %v", allowed)
	}
}

func TestPublishWritesFilesAndKeepsPreviousOnEmpty(t *testing.T) {
	dir := t.TempDir()
	b := proxy.NewBucket(0)
	b.Add(eligibleAnon("http", "4.4.4.4", 8080, 10*time.Millisecond))
	b.Add(eligibleAnon("socks5", "5.5.5.5", 1080, 20*time.Millisecond))
	pc := proxy.PublishConfig{Dir: dir, MaxPerSchema: 200}
	state := publishState{}
	now := time.Now().UTC().Truncate(time.Second)
	publishOnce(pc, b, allowedPub(), now, &state, nil)

	httpData, err := os.ReadFile(filepath.Join(dir, "http.txt"))
	if err != nil || string(httpData) != "4.4.4.4:8080\n" {
		t.Fatalf("http.txt = %q, %v", httpData, err)
	}
	socksData, err := os.ReadFile(filepath.Join(dir, "socks5.txt"))
	if err != nil || string(socksData) != "5.5.5.5:1080\n" {
		t.Fatalf("socks5.txt = %q, %v", socksData, err)
	}
	allData, err := os.ReadFile(filepath.Join(dir, "all.txt"))
	if err != nil || string(allData) != "4.4.4.4:8080\n5.5.5.5:1080\n" {
		t.Fatalf("all.txt = %q, %v", allData, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "https.txt")); err != nil {
		t.Fatalf("https.txt missing: %v", err)
	}
	readme, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil {
		t.Fatalf("README.md missing: %v", err)
	}
	for _, want := range []string{"Updated (UTC): " + now.Format(time.RFC3339), "| http | 1 |", "| socks5 | 1 |", "no credentials", "CC0 1.0"} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("README missing %q:\n%s", want, readme)
		}
	}
	if readPublishUpdated(dir) != now {
		t.Fatalf("readPublishUpdated = %v, want %v", readPublishUpdated(dir), now)
	}

	// Empty selection inside the hold window leaves files untouched.
	publishOnce(pc, proxy.NewBucket(0), allowedPub(), now.Add(time.Hour), &state, nil)
	after, err := os.ReadFile(filepath.Join(dir, "http.txt"))
	if err != nil || string(after) != "4.4.4.4:8080\n" {
		t.Fatalf("hold inside window overwrote http.txt: %q, %v", after, err)
	}
	if strings.Contains(string(mustRead(t, filepath.Join(dir, "README.md"))), "STALE") {
		t.Fatal("hold inside window marked README stale")
	}

	// Past max hold the txt files stay, README/stats mark stale.
	publishOnce(pc, proxy.NewBucket(0), allowedPub(), now.Add(publishMaxHold+time.Minute), &state, nil)
	if !strings.Contains(string(mustRead(t, filepath.Join(dir, "README.md"))), "STALE") {
		t.Fatal("hold past max did not mark README stale")
	}
	if !strings.Contains(string(mustRead(t, filepath.Join(dir, "stats.json"))), `"stale": true`) {
		t.Fatal("hold past max did not mark stats stale")
	}
	if string(mustRead(t, filepath.Join(dir, "http.txt"))) != "4.4.4.4:8080\n" {
		t.Fatal("hold past max removed the previous protocol file")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPublishAddrIPv6(t *testing.T) {
	p := &proxy.Proxy{Schema: "http", Host: "[2001:db8::1]", Port: 8080}
	if got := publishAddr(p); got != "[2001:db8::1]:8080" {
		t.Fatalf("publishAddr = %q", got)
	}
}
