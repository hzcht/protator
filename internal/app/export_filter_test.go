package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hzcht/protator/proxy"
)

func TestExportCountryASNFilters(t *testing.T) {
	de := &proxy.Proxy{Schema: "http", Host: "1.1.1.1", Port: 8080}
	de.SetGeoIP("DE", "AS64500 Hetzner")
	us := &proxy.Proxy{Schema: "socks5", Host: "2.2.2.2", Port: 1080}
	us.SetGeoIP("US", "AS64501 Other")
	svc := &exportService{listSize: 100}
	svc.snap.Store(&exportSnapshot{list: []*proxy.Proxy{de, us}})

	get := func(query string) []exportEntry {
		t.Helper()
		rec := httptest.NewRecorder()
		svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/?"+query, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("query %q status %d: %s", query, rec.Code, rec.Body.String())
		}
		var out []exportEntry
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("query %q json: %v", query, err)
		}
		return out
	}

	if got := get("country=de&format=json"); len(got) != 1 || got[0].Host != "1.1.1.1" {
		t.Fatalf("country=de = %+v", got)
	}
	if got := get("asn=AS64501&format=json"); len(got) != 1 || got[0].Host != "2.2.2.2" {
		t.Fatalf("asn=AS64501 = %+v", got)
	}
	if got := get("schema=socks5&country=DE&format=json"); len(got) != 0 {
		t.Fatalf("combined filter = %+v, want empty", got)
	}
	if got := get("country=FR&format=json"); len(got) != 0 {
		t.Fatalf("unknown country = %+v, want empty", got)
	}
}
