package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hzcht/protator/proxy"
)

func TestPrivateExcludedFromExportAndGate(t *testing.T) {
	b := proxy.NewBucket(10)
	pub := &proxy.Proxy{Schema: "http", Host: "1.1.1.1", Port: 8080}
	priv := &proxy.Proxy{Schema: "http", Host: "2.2.2.2", Port: 8080}
	priv.SetPrivate(true)
	for _, p := range []*proxy.Proxy{pub, priv} {
		p.MarkAlive(10 * time.Millisecond)
		p.MarkAlive(10 * time.Millisecond)
		b.Add(p)
	}
	svc := &exportService{bucket: b, listSize: 10, stableSize: 10}
	svc.rebuild()
	if len(svc.snap.Load().list) != 1 || svc.snap.Load().list[0].Host != "1.1.1.1" {
		t.Fatalf("export list leaked private: %+v", svc.snap.Load().list)
	}
	if len(svc.snap.Load().stable) != 0 {
		t.Fatalf("stable slice leaked private/non-tunnel: %+v", svc.snap.Load().stable)
	}
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/?format=json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("export status = %d", rec.Code)
	}
	if got := rec.Body.String(); got == "" || len(got) < 2 || got[1] == ']' {
		t.Fatalf("export body = %q", got)
	}
}
