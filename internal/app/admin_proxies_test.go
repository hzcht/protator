package app

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func TestAdminProxiesScopesAndText(t *testing.T) {
	a, bucket, _ := newTestAdmin(t)
	quiet := &proxy.Proxy{Schema: "http", Host: "9.9.9.9", Port: 80}
	quiet.SetSource("https://a.example/list.txt")
	bucket.Add(quiet)
	served := &proxy.Proxy{Schema: "socks5", Host: "1.2.3.4", Port: 1080}
	served.SetSource("https://b.example/list.txt")
	served.MarkServeOK(50 * time.Millisecond)
	bucket.Add(served)

	_, all := doJSON(t, a, http.MethodGet, "/api/proxies?scope=all", "")
	if all["count"].(float64) != 2 {
		t.Errorf("scope=all count = %v, want 2", all["count"])
	}
	_, strict := doJSON(t, a, http.MethodGet, "/api/proxies?scope=served", "")
	if strict["count"].(float64) != 1 {
		t.Fatalf("scope=served count = %v, want 1", strict["count"])
	}
	rows := strict["proxies"].([]interface{})
	first := rows[0].(map[string]interface{})
	if first["url"] != "socks5://1.2.3.4:1080" {
		t.Errorf("url = %v", first["url"])
	}
	if first["source"] != "https://b.example/list.txt" {
		t.Errorf("source = %v, want the sites.txt entry", first["source"])
	}

	rec := a.call(http.MethodGet, "/api/proxies?scope=served&format=text", "").do(t)
	if got := rec.Body.String(); got != "socks5://1.2.3.4:1080\n" {
		t.Errorf("text download = %q", got)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "live-proxies.txt") {
		t.Errorf("Content-Disposition = %q", cd)
	}

	// An unknown scope must not silently widen the result set.
	rec = a.call(http.MethodGet, "/api/proxies?scope=bogus", "").do(t)
	if !strings.Contains(rec.Body.String(), `"scope":"checked"`) {
		t.Errorf("bogus scope not defaulted: %s", rec.Body.String())
	}
	// A proxy with no proof of life must not show up as alive.
	_, strict = doJSON(t, a, http.MethodGet, "/api/proxies?scope=served", "")
	if strict["count"].(float64) != 1 {
		t.Errorf("unproven proxy counted as served: %v", strict["count"])
	}
}

// A page that stops at the limit must still say how big the scope really is,
// otherwise "1000" reads as "all of them".
func TestAdminProxiesReportsScopeTotal(t *testing.T) {
	a, bucket, _ := newTestAdmin(t)
	for _, host := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		p := &proxy.Proxy{Schema: "http", Host: host, Port: 80}
		p.MarkAlive(10 * time.Millisecond)
		bucket.Add(p)
	}
	_, all := doJSON(t, a, http.MethodGet, "/api/proxies?scope=checked", "")
	if all["count"] != all["total"] {
		t.Errorf("small scope: count %v total %v", all["count"], all["total"])
	}
	_, page := doJSON(t, a, http.MethodGet, "/api/proxies?scope=checked&limit=2", "")
	if page["count"].(float64) != 2 || page["total"].(float64) != 3 {
		t.Errorf("limit=2: count %v total %v, want 2 and 3", page["count"], page["total"])
	}
	// An explicit limit of 0 means "no cap" and must not be confused with the
	// default cap.
	_, uncapped := doJSON(t, a, http.MethodGet, "/api/proxies?scope=checked&limit=0", "")
	if uncapped["count"].(float64) != 3 {
		t.Errorf("limit=0: count %v, want 3", uncapped["count"])
	}
	if status, _ := doJSON(t, a, http.MethodGet, "/api/proxies?limit=-5", ""); status != http.StatusBadRequest {
		t.Errorf("negative limit: status %d, want 400", status)
	}
}

// Bucket.Get resolves one identity per lookup. The revalidate action used to
// index a snapshot of the whole queue to answer a handful of lookups: a
// two-million-entry map and a million Key() calls per click.
func TestAdminRevalidateResolvesByLookup(t *testing.T) {
	a, bucket, _ := newTestAdmin(t)
	live, _ := proxy.ParseProxyLine("http://1.2.3.4:8080")
	bucket.Add(live)

	// The action path needs a checker handle; the re-check itself is off the
	// request goroutine and is not what this asserts.
	a.checker = &proxy.Checker{}
	a.debug = proxy.NewDebugProxies(filepath.Join(t.TempDir(), "dbg.txt"), 5)
	a.ctx = context.Background()

	body, err := json.Marshal(map[string][]string{
		"urls": {"http://1.2.3.4:8080", "http://9.9.9.9:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, out := doJSON(t, a, http.MethodPost, "/api/proxies/revalidate", string(body))
	if out["revalidated"].(float64) != 1 {
		t.Fatalf("revalidated = %v, want 1", out["revalidated"])
	}
	notFound := out["not_found"].([]interface{})
	if len(notFound) != 1 || notFound[0].(string) != "http://9.9.9.9:1" {
		t.Fatalf("not_found = %v, want the unresolvable URL", notFound)
	}
}

// Dropping removes queue entries immediately: the operator override for a
// burned exit or a poisoned entry that validates fine. Absent URLs are
// reported, not errors; an empty request is.
func TestAdminProxiesDrop(t *testing.T) {
	a, bucket, _ := newTestAdmin(t)
	live, _ := proxy.ParseProxyLine("http://1.2.3.4:8080")
	bucket.Add(live)

	body, err := json.Marshal(map[string][]string{
		"urls": {"http://1.2.3.4:8080", "http://9.9.9.9:1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, out := doJSON(t, a, http.MethodPost, "/api/proxies/drop", string(body))
	if status != 200 {
		t.Fatalf("drop: status %d body %v", status, out)
	}
	if out["dropped"].(float64) != 1 {
		t.Fatalf("dropped = %v, want 1", out["dropped"])
	}
	notFound := out["not_found"].([]interface{})
	if len(notFound) != 1 || notFound[0].(string) != "http://9.9.9.9:1" {
		t.Fatalf("not_found = %v, want the unresolvable URL", notFound)
	}
	if bucket.Get("http://1.2.3.4:8080") != nil {
		t.Fatal("dropped proxy is still in the queue")
	}
	// Dropping twice is a no-op the second time, not an error.
	if status, out := doJSON(t, a, http.MethodPost, "/api/proxies/drop", string(body)); status != 200 || out["dropped"].(float64) != 0 {
		t.Fatalf("second drop: status %d body %v", status, out)
	}
	if status, _ := doJSON(t, a, http.MethodPost, "/api/proxies/drop", `{"urls":[]}`); status != http.StatusBadRequest {
		t.Fatalf("empty drop: status %d, want 400", status)
	}
	rec := a.call(http.MethodGet, "/api/proxies/drop", `{}`).do(t)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET drop: status %d, want 405", rec.Code)
	}
}
