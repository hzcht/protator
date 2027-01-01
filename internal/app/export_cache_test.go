package app

import (
	"compress/gzip"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExportCacheHeadersAndConditionalRequests(t *testing.T) {
	svc := &exportService{listSize: 100, refreshMinutes: 10}
	snap := exportTestSnapshot(t)
	snap.built = time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	svc.snap.Store(snap)

	first := httptest.NewRecorder()
	svc.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "/?format=json", nil))
	if first.Code != 200 {
		t.Fatalf("first status = %d", first.Code)
	}
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag")
	}
	if got := first.Header().Get("Last-Modified"); got != "Sat, 02 Jan 2027 03:04:05 GMT" {
		t.Fatalf("Last-Modified = %q", got)
	}
	if got := first.Header().Get("Profile-Update-Interval"); got != "1" {
		t.Fatalf("Profile-Update-Interval = %q", got)
	}
	wantTitle := "base64:" + base64.StdEncoding.EncodeToString([]byte("Protator"))
	if got := first.Header().Get("Profile-Title"); got != wantTitle {
		t.Fatalf("Profile-Title = %q", got)
	}
	if got := first.Header().Get("Content-Disposition"); !strings.Contains(got, "protator-json") {
		t.Fatalf("Content-Disposition = %q", got)
	}

	// If-None-Match with the current ETag answers 304 with no body.
	req := httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("If-None-Match", etag)
	notMod := httptest.NewRecorder()
	svc.ServeHTTP(notMod, req)
	if notMod.Code != http.StatusNotModified || notMod.Body.Len() != 0 {
		t.Fatalf("If-None-Match = %d %q", notMod.Code, notMod.Body.String())
	}

	// A non-matching ETag still serves the full body.
	req = httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("If-None-Match", `"stale"`)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.Len() == 0 {
		t.Fatalf("stale If-None-Match = %d len=%d", rec.Code, rec.Body.Len())
	}

	// If-Modified-Since at the snapshot second is not modified.
	req = httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("If-Modified-Since", "Sat, 02 Jan 2027 03:04:05 GMT")
	ims := httptest.NewRecorder()
	svc.ServeHTTP(ims, req)
	if ims.Code != http.StatusNotModified {
		t.Fatalf("If-Modified-Since = %d", ims.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("If-Modified-Since", "Sat, 02 Jan 2027 03:04:04 GMT")
	ims = httptest.NewRecorder()
	svc.ServeHTTP(ims, req)
	if ims.Code != 200 {
		t.Fatalf("older If-Modified-Since = %d", ims.Code)
	}
}

func TestExportHEADAndGzip(t *testing.T) {
	svc := &exportService{listSize: 100, refreshMinutes: 5}
	svc.snap.Store(exportTestSnapshot(t))

	head := httptest.NewRecorder()
	svc.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/?format=json", nil))
	if head.Code != 200 || head.Body.Len() != 0 {
		t.Fatalf("HEAD = %d bodylen=%d", head.Code, head.Body.Len())
	}
	if head.Header().Get("ETag") == "" || head.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("HEAD headers = %v", head.Header())
	}

	req := httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip response = %d encoding=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = zr.Close() }()
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), `"schema":"socks5"`) {
		t.Fatalf("gzip plain body = %q", plain)
	}
	etagGz := rec.Header().Get("ETag")
	if etagGz == "" {
		t.Fatal("missing gzip ETag")
	}
	req = httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("If-None-Match", etagGz)
	notMod := httptest.NewRecorder()
	svc.ServeHTTP(notMod, req)
	if notMod.Code != http.StatusNotModified {
		t.Fatalf("gzip revalidate = %d", notMod.Code)
	}

	// identity and gzip representations have distinct ETags
	ident := httptest.NewRecorder()
	svc.ServeHTTP(ident, httptest.NewRequest(http.MethodGet, "/?format=json", nil))
	if ident.Header().Get("ETag") == etagGz {
		t.Fatal("identity and gzip ETags must differ")
	}

	// q=0 refuses gzip
	req = httptest.NewRequest(http.MethodGet, "/?format=json", nil)
	req.Header.Set("Accept-Encoding", "gzip;q=0")
	rec = httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Encoding") != "" {
		t.Fatal("gzip served despite q=0")
	}
}

func TestExportPACHEAD(t *testing.T) {
	svc := &exportService{proxyListen: "127.0.0.1:8888"}
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/proxy.pac", nil))
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("PAC HEAD = %d len=%d", rec.Code, rec.Body.Len())
	}
}
