package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The gate in extract() may only skip a pass that would have found nothing:
// a gate that drops a possible match loses a proxy with no log line to show
// for it. This walks every shipped pattern and every universal pass over bodies
// of each shape and asserts that whatever the gate skipped really was empty.
// The gate is allowed to be pessimistic (run a pass that finds nothing); it is
// never allowed to be wrong.
//
// The IPv4 and universal gates are evaluated on the same text extract() would
// see: the share-link blanking only ever removes text, so a quad (or a "://",
// or a "[") present before blanking is present after it only if it survived —
// checking the unblanked body is therefore the stricter direction.
func TestExtractGatesNeverDropMatches(t *testing.T) {
	e := liveExtractor(t)

	raw, err := os.ReadFile(filepath.Join("testdata", "proxynova.html"))
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string]string{
		"real page":   string(raw),
		"junk html":   "<html><head><style>.a{color:red}</style><script>var x=42;</script><body>Nothing here</body></html>",
		"bare list":   "1.2.3.4:8080\n5.6.7.8:3128\n10.0.0.1:1080\n",
		"table":       "<html><table><tr><td>1.2.3.4</td><td>8080</td></tr></table></html>",
		"spys":        "1.2.3.4<script>document.write(\"80\"+(a^b)+(c^d))</script><script>var a=1;var b=2;var c=3;var d=4;</script>",
		"share links": "trojan://secret@example.com:443?type=tcp#x\nvless://01234567-89ab-cdef-0123-456789abcdef@1.2.3.4:8443?security=tls\n",
		"ipv6 list":   "[2001:db8::1]:8080\n[::1]:9050\n",
		"scheme list": "socks5://1.2.3.4:1080\nhttp://5.6.7.8:8080\n",
		// New-gate audiences: '@' without a digit after it, and a scheme-less
		// URL form whose "://" cannot match the universal scheme pass.
		"emails only": "contact bob@example.com or alice@example.org for the list password\n",
		"ftp only":    "grab it from ftp://10.0.0.2:21/pub/list.txt\n",
		// ASCII-fold spellings the spys regex and its document.write gate
		// must agree on.
		"spys uppercase": `1.2.3.4<SCRIPT>DOCUMENT.WRITE("80"+(a^b)+(c^d))</SCRIPT>` +
			`<script>var a=1;var b=2;var c=3;var d=4;</script>`,
		// Unicode-folded "I" is not ASCII: neither the regex nor the gate
		// accepts it, so the gate never skips a real spys match.
		"spys unicode fold": "1.2.3.4<script>document.wr\u0130te(\"80\"+(a^b)+(c^d))</script>" +
			"<script>var a=1;var b=2;var c=3;var d=4;</script>",
	}

	for name, body := range bodies {
		text := decodeJSWrites(body)
		ipv4 := hasIPv4Token(text)

		// Share-link gates (evaluated before blanking).
		if !containsFoldASCII(text, "trojan://") {
			if got := reTrojanURL.FindAllStringIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: gate skipped trojan pass but it matches %q", name, text[got[0][0]:got[0][1]])
			}
		}
		if !containsFoldASCII(text, "vless://") {
			if got := reVLESSURL.FindAllStringIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: gate skipped vless pass but it matches %q", name, text[got[0][0]:got[0][1]])
			}
		}
		// Universal gates (evaluated after blanking; blanking only removes
		// text, so checking the unblanked body is the stricter direction).
		if !ipv4 {
			if got := reBareV4.FindAllStringSubmatchIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: IPv4 gate skipped reBareV4 but it matches %q", name, text[got[0][0]:got[0][1]])
			}
			var spys []Candidate
			extractSpys(text, func(c Candidate) bool { spys = append(spys, c); return true })
			if len(spys) > 0 {
				t.Errorf("%s: IPv4 gate skipped the spys pass but it yields %v", name, spys)
			}
		}
		if !hasAtDigit(text) {
			if got := reSchemeCredV4.FindAllStringSubmatchIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: '@'+digit gate skipped reSchemeCredV4 but it matches %q", name, text[got[0][0]:got[0][1]])
			}
			if got := reBareCredV4.FindAllStringSubmatchIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: '@'+digit gate skipped reBareCredV4 but it matches %q", name, text[got[0][0]:got[0][1]])
			}
		}
		if !hasAnySchemeToken(text) {
			if got := reSchemeV4.FindAllStringSubmatch(text, -1); len(got) > 0 {
				t.Errorf("%s: scheme-token gate skipped reSchemeV4 but it matches %q", name, got[0][0])
			}
		}
		if !strings.Contains(text, "://") && hasAnySchemeToken(text) {
			if got := reSchemeCredV4.FindAllStringSubmatchIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: \"://\" gate skipped reSchemeCredV4 but it matches %q", name, text[got[0][0]:got[0][1]])
			}
		}
		if !strings.Contains(text, "[") {
			if got := reBareV6.FindAllStringSubmatch(text, -1); len(got) > 0 {
				t.Errorf("%s: \"[\" gate skipped reBareV6 but it matches %q", name, got[0][0])
			}
		}
		if !strings.Contains(text, "://") {
			for _, sp := range shareLinkPasses {
				if got := sp.re.FindAllStringIndex(text, -1); len(got) > 0 {
					t.Errorf("%s: \"://\" gate skipped %s pass but it matches %q", name, sp.scheme, text[got[0][0]:got[0][1]])
				}
			}
		}
		if !containsFoldASCII(text, "document.write") {
			if got := reSpysWrite.FindAllStringSubmatchIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: document.write gate skipped the spys pass but it matches %q", name, text[got[0][0]:got[0][1]])
			}
		}

		// Every site pattern the gate skipped must really be empty.
		for i := range e.passes {
			if !e.skips(i, ipv4, text) {
				continue
			}
			p := &e.passes[i]
			if got := p.re.FindAllStringSubmatchIndex(text, -1); len(got) > 0 {
				t.Errorf("%s: gate skipped pattern %d (%s) but it matches at %d",
					name, i, p.re, got[0][0])
			}
		}
	}
}

// Scheme regexes and their pre-gates must implement the same grammar. URI
// schemes are ASCII-case-insensitive; Go's broader Unicode (?i) semantics
// (LONG S for 's', KELVIN SIGN for 'k') are deliberately not accepted.
func TestSchemeGatesMatchASCIIGrammar(t *testing.T) {
	for _, s := range []string{
		"SOCKS5://1.2.3.4:1080",
		"SocKs4A://1.2.3.4:1080",
		"HTTPS://1.2.3.4:443",
	} {
		if reSchemeV4.FindStringIndex(s) == nil || !hasAnySchemeToken(s) {
			t.Errorf("ASCII spelling rejected by regex or gate: %q", s)
		}
	}
	for _, s := range []string{
		"sock\u017F5://1.2.3.4:1080",
		"soc\u212As5://1.2.3.4:1080",
	} {
		if reSchemeV4.FindStringIndex(s) != nil || hasAnySchemeToken(s) {
			t.Errorf("non-ASCII scheme accepted by regex or gate: %q", s)
		}
	}
	upperVLESS := "VLESS://uuid@1.2.3.4:443"
	if reVLESSURL.FindStringIndex(upperVLESS) == nil ||
		!containsFoldASCII(upperVLESS, "vless://") {
		t.Error("uppercase VLESS rejected")
	}
	longSVLESS := "vle\u017Fs://uuid@1.2.3.4:443"
	if reVLESSURL.FindStringIndex(longSVLESS) != nil ||
		containsFoldASCII(longSVLESS, "vless://") {
		t.Error("non-ASCII VLESS scheme accepted")
	}
}

// TestExtractSpysASCIIFold pins the spys regex and its gate to the same
// ASCII-case grammar: every ASCII spelling works, a Unicode-folded "İ" does
// not (it is not JS "document.write", and the old (?i) accepted it while an
// ASCII gate could not).
func TestExtractSpysASCIIFold(t *testing.T) {
	body := func(tag, write string) string {
		return `1.2.3.4<` + tag + `>` + write + `("80"+(a^b)+(c^d))</` + tag + `>` +
			`<script>var a=1;var b=2;var c=3;var d=4;</script>`
	}
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"lower", body("script", "document.write"), 1},
		{"upper", body("SCRIPT", "DOCUMENT.WRITE"), 1},
		{"mixed", body("ScRiPt", "DocUment.WriTe"), 1},
		{"unicode fold", body("script", "document.wr\u0130te"), 0},
	} {
		var got []Candidate
		extractSpys(tc.body, func(c Candidate) bool {
			got = append(got, c)
			return true
		})
		if len(got) != tc.want {
			t.Errorf("%s: got %d candidates (%v), want %d", tc.name, len(got), got, tc.want)
		}
	}
}

// TestContainsFoldASCII checks the IndexByte-seeded search against a naive
// byte-by-byte reference, exhaustively over small ASCII strings and
// patterns, plus the non-ASCII fold cases the regex grammar rejects.
func TestContainsFoldASCII(t *testing.T) {
	ref := func(s, pat string) bool {
		if len(pat) == 0 {
			return true
		}
		for i := 0; i+len(pat) <= len(s); i++ {
			ok := true
			for j := 0; j < len(pat); j++ {
				c, p := s[i+j], pat[j]
				if c != p && c != asciiLowerByte(p) && c != asciiUpperByte(p) {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		return false
	}
	gen := func(alpha string, max int) []string {
		out := []string{""}
		level := []string{""}
		for n := 1; n <= max; n++ {
			var next []string
			for _, p := range level {
				for i := 0; i < len(alpha); i++ {
					next = append(next, p+string(alpha[i]))
				}
			}
			out = append(out, next...)
			level = next
		}
		return out
	}
	texts := gen("aAb.", 5)
	pats := gen("aA.", 3)
	for _, s := range texts {
		for _, pat := range pats {
			if got, want := containsFoldASCII(s, pat), ref(s, pat); got != want {
				t.Fatalf("containsFoldASCII(%q, %q) = %v, want %v", s, pat, got, want)
			}
		}
	}
	for _, tc := range []struct {
		s, pat string
		want   bool
	}{
		{"", "", true},
		{"", "a", false},
		{"abc", "", true},
		{"aBcD", "AbCd", true},
		{"xxx", "yyy", false},
		{"sock\u017F5://1.2.3.4:1", "socks5://", false},
		{"soc\u212As5://1.2.3.4:1", "socks5://", false},
		{"document.wr\u0130te", "document.write", false},
	} {
		if got := containsFoldASCII(tc.s, tc.pat); got != tc.want {
			t.Errorf("containsFoldASCII(%q, %q) = %v, want %v", tc.s, tc.pat, got, tc.want)
		}
	}
}

// TestPatternRequiredLiteralShapes pins the one-sided literal analysis: a
// literal in a required concat/capture/plus/repeat child is required, anything
// under an alternation, a min-0 repeat, or FoldCase proves nothing.
func TestPatternRequiredLiteralShapes(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"mid literal", `[?&]ip=([0-9]{1,3}(?:\.[0-9]{1,3}){3})[^0-9]{0,40}[?&]port=([0-9]{1,5})`, "port="},
		{"concat literal", `\s+proxy=(quad)`, "proxy="},
		{"capture", `(?:ab)(longlit)`, "longlit"},
		{"plus keeps literal", `(?:abc)+`, "abc"},
		{"repeat min 1", `(?:abcd){1,3}`, "abcd"},
		{"repeat min 0", `(?:abcd){0,3}`, ""},
		{"star", `(?:abcd)*`, ""},
		{"quest", `(?:abcd)?`, ""},
		{"alternation", `(?:abcd|efgh)`, ""},
		{"alternation with required sibling", `(?:ab|cd)port=([0-9]{1,5})`, "port="},
		{"fold case", `(?i)port=([0-9]{1,5})`, ""},
		{"short literal ignored", `x=([0-9]{1,5})`, ""},
		{"class only", `[a-z]+([0-9]{1,5})`, ""},
	}
	for _, tc := range cases {
		if got := patternRequiredLiteral(tc.src); got != tc.want {
			t.Errorf("%s: patternRequiredLiteral(%q) = %q, want %q", tc.name, tc.src, got, tc.want)
		}
	}
}

// TestExtractSplitSchemePatterns covers the two split patterns in
// config/regexp.txt: both scheme branches and the scheme-less form must still
// yield the same candidate as before the split.
func TestExtractSplitSchemePatterns(t *testing.T) {
	e := liveExtractor(t)
	body := "5.6.7.8:3128\n" +
		"socks5 1.2.3.4 1080\n" +
		"http 2.3.4.5 8080\n" +
		"3.4.5.6 9090\n" +
		"socks5=4.5.6.7:1080\n" +
		"https:5.6.7.8:8443\n"
	byHost := map[string]int{}
	for _, c := range e.Extract([]byte(body)) {
		byHost[c.Host] = c.Port
	}
	for host, port := range map[string]int{
		"1.2.3.4": 1080,
		"2.3.4.5": 8080,
		"3.4.5.6": 9090,
		"4.5.6.7": 1080,
		"5.6.7.8": 8443,
	} {
		if byHost[host] != port {
			t.Errorf("host %s -> port %d, want %d (all=%v)", host, byHost[host], port, byHost)
		}
	}
}
