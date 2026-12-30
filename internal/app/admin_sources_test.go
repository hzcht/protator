package app

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/hzcht/protator/proxy"
)

// Two adds at once must not lose one of them: the editor is a read-modify-write
// on a single file.
func TestAdminSitesConcurrentEdits(t *testing.T) {
	a, _, path := newTestAdmin(t)
	const n = 8
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			url := fmt.Sprintf("https://src%d.example/list.txt", i)
			a.call(http.MethodPost, "/api/sites", fmt.Sprintf(`{"url":%q}`, url)).do(t)
		}(i)
	}
	wg.Wait()
	_, got := doJSON(t, a, http.MethodGet, "/api/sites", "")
	entries := got["entries"].([]interface{})
	if len(entries) != 2+n {
		t.Fatalf("concurrent adds lost entries: got %d, want %d: %v", len(entries), 2+n, entries)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		want := fmt.Sprintf("https://src%d.example/list.txt", i)
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s missing from the file:\n%s", want, raw)
		}
	}
}

func TestAdminSitesEditor(t *testing.T) {
	a, _, path := newTestAdmin(t)

	_, got := doJSON(t, a, http.MethodGet, "/api/sites", "")
	if len(got["entries"].([]interface{})) != 2 {
		t.Fatalf("initial entries: %v", got["entries"])
	}
	if got["comments"].(float64) != 1 {
		t.Errorf("comments = %v, want 1 (the curated-sources line)", got["comments"])
	}

	// Adding the same source twice must not duplicate the line, and must not
	// rewrite the file either.
	if status, res := doJSON(t, a, http.MethodPost, "/api/sites", `{"url":"https://a.example/list.txt"}`); status != 200 || res["changed"] != false {
		t.Errorf("duplicate add: status %d body %v", status, res)
	}
	_, got = doJSON(t, a, http.MethodGet, "/api/sites", "")
	if len(got["entries"].([]interface{})) != 2 {
		t.Fatalf("duplicate add changed the list: %v", got["entries"])
	}

	if status, _ := doJSON(t, a, http.MethodPost, "/api/sites", `{"url":"c.example/new.txt"}`); status != 200 {
		t.Fatalf("add with a missing scheme: status %d", status)
	}
	_, got = doJSON(t, a, http.MethodGet, "/api/sites", "")
	if len(got["entries"].([]interface{})) != 3 {
		t.Fatalf("after add: %v", got["entries"])
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "https://c.example/new.txt") {
		t.Errorf("normalized URL not written: %s", raw)
	}
	// The operator's comment must survive an edit.
	if !strings.Contains(string(raw), "# curated sources") {
		t.Errorf("comment lost on rewrite: %s", raw)
	}
	// A backup of the previous contents must exist.
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Errorf("no .bak written: %v", err)
	}
	// What the collector will read back has to match what the editor reports.
	reread, err := proxy.LoadSites(path)
	if err != nil {
		t.Fatalf("LoadSites after edit: %v", err)
	}
	if len(reread) != 3 {
		t.Errorf("collector would read %d entries, editor reported 3", len(reread))
	}

	if status, res := doJSON(t, a, http.MethodDelete, "/api/sites", `{"url":"https://a.example/list.txt"}`); status != 200 || res["changed"] != true {
		t.Errorf("delete: status %d body %v", status, res)
	}
	_, got = doJSON(t, a, http.MethodGet, "/api/sites", "")
	if len(got["entries"].([]interface{})) != 2 {
		t.Fatalf("after delete: %v", got["entries"])
	}
	// Deleting something absent is not an error, just no change.
	if status, res := doJSON(t, a, http.MethodDelete, "/api/sites", `{"url":"https://gone.example/x"}`); status != 200 || res["changed"] != false {
		t.Errorf("delete of an absent URL: status %d body %v", status, res)
	}
}

// Emptying the list would silently stop all collection, so the editor has to
// refuse even when the operator asks for it.
func TestAdminSitesRefusesToEmpty(t *testing.T) {
	a, _, path := newTestAdmin(t)
	if status, _ := doJSON(t, a, http.MethodDelete, "/api/sites", `{"url":"https://a.example/list.txt"}`); status != 200 {
		t.Fatalf("first delete: %d", status)
	}
	if status, _ := doJSON(t, a, http.MethodDelete, "/api/sites", `{"url":"https://b.example/list.txt"}`); status != http.StatusBadRequest {
		t.Fatalf("deleting the last entry: status %d, want 400", status)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "https://b.example/list.txt") {
		t.Errorf("the refused delete was written anyway: %s", raw)
	}
}

// A bulk paste (multiline box): new lines land, duplicates are reported not
// duplicated, junk lines are reported not saved, blank lines are ignored —
// and the file is rewritten once, not per line.
func TestAdminSitesBulkAdd(t *testing.T) {
	a, _, path := newTestAdmin(t)

	status, res := doJSON(t, a, http.MethodPost, "/api/sites",
		`{"urls":["https://n1.example/a.txt","https://a.example/list.txt","not a url","","   ","https://n2.example/b.txt"]}`)
	if status != 200 {
		t.Fatalf("bulk add: status %d body %v", status, res)
	}
	if res["changed"] != true {
		t.Errorf("bulk add: changed = %v, want true", res["changed"])
	}
	if res["added"].(float64) != 2 {
		t.Errorf("bulk add: added = %v, want 2", res["added"])
	}
	if res["duplicates"].(float64) != 1 {
		t.Errorf("bulk add: duplicates = %v, want 1 (a.example was already listed)", res["duplicates"])
	}
	invalid := res["invalid"].([]interface{})
	if len(invalid) != 1 {
		t.Fatalf("bulk add: invalid = %v, want the one junk line", res["invalid"])
	}
	if invalid[0].(map[string]interface{})["line"] != "not a url" {
		t.Errorf("bulk add: invalid line = %v, want the junk", invalid[0])
	}

	_, got := doJSON(t, a, http.MethodGet, "/api/sites", "")
	if len(got["entries"].([]interface{})) != 4 {
		t.Fatalf("after bulk add: %v", got["entries"])
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"https://n1.example/a.txt", "https://n2.example/b.txt"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s missing from the file:\n%s", want, raw)
		}
	}
	if strings.Contains(string(raw), "not a url") {
		t.Errorf("junk line was written:\n%s", raw)
	}

	// Duplicates-only bulk changes nothing and rewrites nothing: drop the .bak
	// the first bulk created, then a save would have to recreate it.
	_ = os.Remove(path + ".bak")
	if status, res := doJSON(t, a, http.MethodPost, "/api/sites",
		`{"urls":["https://a.example/list.txt"]}`); status != 200 || res["changed"] != false {
		t.Errorf("dup-only bulk: status %d body %v", status, res)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Errorf("dup-only bulk rewrote the file")
	}

	// Empty bulk is a 400 like the empty single add, not a silent no-op.
	for _, body := range []string{`{"urls":[]}`, `{"urls":["  ",""]}`, `{}`} {
		if status, _ := doJSON(t, a, http.MethodPost, "/api/sites", body); status != http.StatusBadRequest {
			t.Errorf("bulk %s: status %d, want 400", body, status)
		}
	}
}

func TestAdminSitesRejectsJunk(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	for _, body := range []string{
		`{"url":""}`,
		`{"url":"   "}`,
		`{"url":"# a comment"}`,
		`{"url":"ftp://example.com/list"}`,
		`{"url":"not a url at all"}`,
		`not json`,
	} {
		if status, _ := doJSON(t, a, http.MethodPost, "/api/sites", body); status != http.StatusBadRequest {
			t.Errorf("add %s: status %d, want 400", body, status)
		}
	}
	// The method allow-list must be advertised rather than silently accepted.
	rec := a.call(http.MethodPatch, "/api/sites", `{}`).do(t)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PATCH: status %d, want 405", rec.Code)
	}
}

// Alive and yield_pct must come from the bucket's live counters, not the
// registry's once-per-cycle snapshot: a source whose proxies validated minutes
// ago must already read as productive.
func TestAdminSourcesYieldUsesLiveCounts(t *testing.T) {
	a, bucket, _ := newTestAdmin(t)
	col, err := proxy.NewCollector(&proxy.Config{}, bucket)
	if err != nil {
		t.Fatal(err)
	}
	a.collector = col
	url := "https://a.example/list.txt"
	col.Stats().Record(url, true, 10, 4, "200 ok")
	for _, host := range []string{"7.7.7.1", "7.7.7.2"} {
		p := &proxy.Proxy{Schema: "http", Host: host, Port: 80}
		p.SetSource(url)
		bucket.Add(p)
	}
	rows := a.sources()
	if len(rows) != 1 {
		t.Fatalf("sources = %d rows, want 1", len(rows))
	}
	if rows[0].Alive != 2 {
		t.Errorf("alive = %d, want 2 from the live bucket", rows[0].Alive)
	}
	if rows[0].Yield != 50 {
		t.Errorf("yield_pct = %v, want 50 (2 of 4 emitted still queued)", rows[0].Yield)
	}
	_, body := doJSON(t, a, http.MethodGet, "/api/sources", "")
	if body["with_live_output"].(float64) != 1 {
		t.Errorf("with_live_output = %v, want 1", body["with_live_output"])
	}
}

func TestAdminSources(t *testing.T) {
	a, _, _ := newTestAdmin(t)
	// No collector wired in: the endpoint must still answer with an empty
	// table rather than panicking.
	rec := a.call(http.MethodGet, "/api/sources", "").do(t)
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"sources":[]`) {
		t.Errorf("body = %s", rec.Body.String())
	}
}
