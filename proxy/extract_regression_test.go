package proxy

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// The fixture is a verbatim copy of one page of the live geonode API. Records
// list a dozen keys between "ip" and "port" and quote the port, so a pattern
// that assumes the two are adjacent extracts nothing.
func TestExtractGeonodeAPI(t *testing.T) {
	data, err := os.ReadFile("testdata/geonode.json")
	if err != nil {
		t.Skipf("fixture missing: %v", err)
	}
	cands := liveExtractor(t).Extract(data)
	if len(cands) < 20 {
		t.Fatalf("got %d candidates from the geonode API page, want at least 20", len(cands))
	}
	for _, c := range cands {
		if !validHost(c.Host) {
			t.Fatalf("invalid host %q", c.Host)
		}
		if c.Port < 1 || c.Port > 65535 {
			t.Fatalf("invalid port %d for %s", c.Port, c.Host)
		}
	}
	t.Logf("extracted %d candidates, e.g. %s:%d (%s)", len(cands),
		cands[0].Host, cands[0].Port, cands[0].Schema)
}

// Records must not be paired across object boundaries: the "ip" of one entry
// with the "port" of the next is a different proxy and must never be emitted.
func TestExtractGeonodeDoesNotCrossRecords(t *testing.T) {
	body := []byte(`{"data":[
	  {"_id":"a","ip":"1.2.3.4","country":"XX","port":"1111"},
	  {"_id":"b","ip":"5.6.7.8","country":"YY","port":"2222"}]}`)
	cands := liveExtractor(t).Extract(body)
	got := map[string]int{}
	for _, c := range cands {
		got[c.Host] = c.Port
	}
	want := map[string]int{"1.2.3.4": 1111, "5.6.7.8": 2222}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for h, p := range want {
		if got[h] != p {
			t.Errorf("%s: got port %d, want %d", h, got[h], p)
		}
	}
}

// free-proxy-list.net and its siblings keep the port in a span inside the
// address cell: <td class='fpl-ip'>1.2.3.4<span>:8080</span></td>. The
// universal bare pass cannot cross the markup, so the shipped pattern must
// read the row without pairing addresses across rows.
func TestExtractFPLEmbeddedPortSpan(t *testing.T) {
	body := []byte(`<table><tbody>
<tr><td class='fpl-ip'>1.2.3.4<span class='fpl-port'>:8080</span></td><td>HTTP</td><td>US</td></tr>
<tr><td class='fpl-ip'>5.6.7.8<span class='fpl-port'>:3128</span></td><td>HTTP</td><td>DE</td></tr>
</tbody></table>`)
	cands := liveExtractor(t).Extract(body)
	got := map[string]int{}
	for _, c := range cands {
		got[c.Host] = c.Port
	}
	want := map[string]int{"1.2.3.4": 8080, "5.6.7.8": 3128}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for h, p := range want {
		if got[h] != p {
			t.Errorf("%s: got port %d, want %d", h, got[h], p)
		}
	}
}

// README dumps publish markdown tables whose pipes are literal text; the
// gitee.com/csutjf/free-proxy-list page is one. The bare ip:port pass cannot
// cross a pipe, so this shape needs its own shipped pattern.
func TestExtractMarkdownPipeTable(t *testing.T) {
	body := []byte("|IP|Port|Protocol|\n|---|---|---|\n" +
		"&#x000A;|1.2.3.4|3128|https|low|France|&#x000A;|5.6.7.8|8080|https|high|Italy|")
	cands := liveExtractor(t).Extract(body)
	got := map[string]int{}
	for _, c := range cands {
		got[c.Host] = c.Port
	}
	want := map[string]int{"1.2.3.4": 3128, "5.6.7.8": 8080}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for h, p := range want {
		if got[h] != p {
			t.Errorf("%s: got port %d, want %d", h, got[h], p)
		}
	}
}

// Many publishers write the optional empty path before the query:
// vless://uuid@host:port/?... and trojan://pw@host:port/?... . It is a valid
// URI, and dropping the whole row would lose most of a subscription.
func TestExtractShareLinkWithEmptyPath(t *testing.T) {
	body := []byte("trojan://pw@1.2.3.4:443/?type=tcp&security=tls#t\n" +
		"vless://" + testVLESSUUID + "@5.6.7.8:8443/?encryption=none&security=tls&sni=example.com&type=tcp#v\n")
	cands := liveExtractor(t).Extract(body)
	if len(cands) != 2 {
		t.Fatalf("got %d candidates (%+v), want 2", len(cands), cands)
	}
	byHost := map[string]Candidate{}
	for _, c := range cands {
		byHost[c.Host] = c
	}
	if c := byHost["1.2.3.4"]; c.Schema != "trojan" || c.Port != 443 {
		t.Errorf("trojan with empty path: schema=%q port=%d", c.Schema, c.Port)
	}
	if c := byHost["5.6.7.8"]; c.Schema != "vless" || c.Port != 8443 || c.VLESSUUID != testVLESSUUID {
		t.Errorf("vless with empty path: schema=%q port=%d uuidMatch=%v", c.Schema, c.Port, c.VLESSUUID == testVLESSUUID)
	}
	for _, c := range cands {
		if c.Schema == "" {
			t.Errorf("share-link socket leaked as a bare candidate: schema empty, port %d", c.Port)
		}
	}
}

// A whole-body base64 blob is a real publishing format for proxy lists (it
// dodges content sniffing), so the extractor must decode it before giving up.
// The padded and unpadded variants both have to work.
func TestExtractBase64Body(t *testing.T) {
	plain := "1.2.3.4:8080" + "\n" + "5.6.7.8:3128" + "\n" + "9.9.9.9:1080" + "\n" + "10.1.2.3:80" + "\n"
	e, err := NewExtractor(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, body string }{
		{"padded", base64.StdEncoding.EncodeToString([]byte(plain))},
		{"unpadded", strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(plain)), "=")},
	} {
		cands := e.Extract([]byte(tc.body))
		if len(cands) != 4 {
			t.Errorf("%s: got %d candidates, want 4 (%+v)", tc.name, len(cands), cands)
		}
	}

	// A page that merely *looks* like base64 (plain text) must not be decoded:
	// the plain-text pass already owns it, and decoding would double the work.
	got := e.Extract([]byte(plain))
	if len(got) != 4 {
		t.Fatalf("plain body: got %d candidates, want 4", len(got))
	}
	// A real HTML page with base64-ish fragments stays untouched: the stray
	// markup means the plain-text pass owns it, and the shipped per-site
	// patterns still find the table row.
	html := "<html><body><table><tr><td>1.2.3.4</td><td>8080</td></tr></table></body></html>abcABC+/="
	e2 := liveExtractor(t)
	if got := e2.Extract([]byte(html)); len(got) != 1 {
		t.Fatalf("html body: got %d candidates, want 1", len(got))
	}
}
