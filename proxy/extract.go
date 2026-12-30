package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// extractorFingerprintVersion identifies the built-in extractor algorithm.
// Bump it whenever extraction behavior changes outside regexp.txt (new
// universal pattern, decoder, gating rule) so persisted source fingerprints
// are invalidated on the next start.
const extractorFingerprintVersion = 1

// extractorFingerprint hashes the algorithm version and the ordered regexp.txt
// pattern set. Collector state persists it: when regexp.txt or the extractor
// changes, stale body/candidate hashes and conditional-GET validators are
// cleared so sources are re-fetched and re-extracted once.
func extractorFingerprint(regexLines []string) string {
	h := sha256.New()
	// NOERR: hash.Hash writes never fail (Write satisfies io.Writer only for
	// interface symmetry); fmt.Fprintf returns that same nil error.
	_, _ = fmt.Fprintf(h, "protator-extractor-v%d\n", extractorFingerprintVersion)
	for _, line := range regexLines {
		_, _ = h.Write([]byte(line))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ipv4RE matches a single IPv4 octet (0-255). Building block of the universal
// patterns below; keep it minimal since every use is wrapped in \b / full-string
// context that already bounds the match.
const ipv4RE = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`

// URI schemes are ASCII by grammar. Spell case-insensitivity out with byte
// classes instead of (?i): Go's Unicode folding also accepts LONG S for "s"
// and KELVIN SIGN for "k", but the rest of the pipeline (scheme dispatch,
// URL serialization and fixed-prefix parsing) is intentionally ASCII.
const (
	proxySchemeRE     = `(?:[hH][tT][tT][pP][sS]?|[sS][oO][cC][kK][sS]5[hH]?|[sS][oO][cC][kK][sS]4[aA]?)`
	trojanSchemeRE    = `[tT][rR][oO][jJ][aA][nN]`
	vlessSchemeRE     = `[vV][lL][eE][sS][sS]`
	vmessSchemeRE     = `[vV][mM][eE][sS][sS]`
	ssSchemeRE        = `[sS][sS]`
	hy2SchemeRE       = `[hH][yY]2`
	hysteria2SchemeRE = `[hH][yY][sS][tT][eE][rR][iI][aA]2`
	tuicSchemeRE      = `[tT][uU][iI][cC]`

	// JS source literals that the spys pass matches case-insensitively. ASCII
	// classes for the same reason as the schemes: the document.write gate is
	// an ASCII-fold search and must not be narrower than the regex (or a
	// Unicode-folded spelling would match the regex while the gate skipped).
	scriptTagFoldRE     = `[sS][cC][rR][iI][pP][tT]`
	documentWriteFoldRE = `[dD][oO][cC][uU][mM][eE][nN][tT]\.[wW][rR][iI][tT][eE]`
)

// Universal patterns always applied by the extractor (in this order).
var (
	reSchemeV4 = regexp.MustCompile(`\b(` + proxySchemeRE + `)://(` + ipv4RE + `(?:\.` + ipv4RE + `){3}):([0-9]{1,5})\b`)
	reBareV4   = regexp.MustCompile(`\b(` + ipv4RE + `(?:\.` + ipv4RE + `){3}):([0-9]{1,5})\b`)
	reBareV6   = regexp.MustCompile(`\[([0-9a-fA-F:]{2,45})\]:([0-9]{1,5})\b`)

	// Credentialed universal shapes, same socket-detection rules as the two
	// above. The userinfo charset stops at "@", whitespace, markup and the
	// URL-significant bytes that must be percent-encoded in a token ("/?#[]"):
	// without that, an unsupported scheme's "ftp://" prefix would be swallowed
	// into the userinfo and the "after ://" guard could never fire.
	reSchemeCredV4 = regexp.MustCompile(`\b(` + proxySchemeRE + `)://([^@\s"'<>/?#\[\]]{1,255})@(` + ipv4RE + `(?:\.` + ipv4RE + `){3}):([0-9]{1,5})\b`)
	reBareCredV4   = regexp.MustCompile(`([^@\s"'<>/?#\[\]]{1,255})@(` + ipv4RE + `(?:\.` + ipv4RE + `){3}):([0-9]{1,5})\b`)

	// spys.one-style JS-obfuscated ports:
	//   1.2.3.4<script>document.write("..."+(varA^varB)+(varC^varD)...)</script>
	// with the variables defined in another script block on the same page
	// (plain ints or digit^var expressions). Each (a^b) term evaluates to
	// one port digit. The literals are spelled as ASCII case classes (like
	// the scheme patterns) instead of (?i), so the document.write gate in
	// extractSpys covers exactly the language the regex accepts.
	reSpysWrite  = regexp.MustCompile(`\b(` + ipv4RE + `(?:\.` + ipv4RE + `){3})\s*<` + scriptTagFoldRE + `[^>]*>\s*` + documentWriteFoldRE + `\(\s*"[^"]*"\s*((?:\+\s*\(\s*[A-Za-z][A-Za-z0-9]*\s*\^\s*[A-Za-z][A-Za-z0-9]*\s*\)){1,5})\s*\)`)
	reSpysTerm   = regexp.MustCompile(`\(\s*([A-Za-z][A-Za-z0-9]*)\s*\^\s*([A-Za-z][A-Za-z0-9]*)\s*\)`)
	reSpysAssign = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9]*)\s*=\s*([0-9]+|[A-Za-z][A-Za-z0-9]*\s*\^\s*[A-Za-z0-9]+|[0-9]+\s*\^\s*[A-Za-z][A-Za-z0-9]*)\s*;`)
	// Bounded gap: an unbounded (.*?) over an 8 MB adversarial body keeps a
	// fetch worker scanning for a closing tag that never comes (RE2 has no
	// catastrophic backtracking, but the linear scan per page is enough to
	// pin workers when a handful of pages cooperate). Real spys.as XOR
	// blocks are a few hundred bytes; 1000 is the RE2 per-repeat cap.
	reSpysScript = regexp.MustCompile(`(?s)<` + scriptTagFoldRE + `[^>]*>(.{0,1000})</` + scriptTagFoldRE + `>`)

	// trojan://password@host:port?params#remarks share links. One repeat,
	// capped at the RE2 per-repeat limit: real entries run 100–350 chars
	// (grpc serviceNames are the longest), so 1000 leaves wide margin.
	// No capture groups — parseTrojanURL splits the token itself, because
	// passwords may contain @ and hosts may be domains, neither of which a
	// 1–2 group ip+port shape can express.
	reTrojanURL = regexp.MustCompile(`\b` + trojanSchemeRE + `://[^\s"'<>]{1,1000}`)

	// vless://uuid@host:port?params#remarks share links. Same shape and
	// same bound as trojan; parseVLESSURL splits the token itself.
	reVLESSURL = regexp.MustCompile(`\b` + vlessSchemeRE + `://[^\s"'<>]{1,1000}`)

	// vmess://base64(json) share links.
	reVMessURL = regexp.MustCompile(`\b` + vmessSchemeRE + `://[^\s"'<>]{1,1000}`)

	// ss:// share links: SIP002 userinfo is base64, so the token has no
	// fixed shape; parseSSURL decodes and validates it. ssr:// (the old
	// ShadowsocksR scheme) does not match: the colon must follow "ss".
	reSSURL = regexp.MustCompile(`\b` + ssSchemeRE + `://[^\s"'<>]{1,1000}`)

	// Hysteria2 share links: hy2:// and hysteria2:// are both accepted.
	reHy2URL       = regexp.MustCompile(`\b` + hy2SchemeRE + `://[^\s"'<>]{1,1000}`)
	reHysteria2URL = regexp.MustCompile(`\b` + hysteria2SchemeRE + `://[^\s"'<>]{1,1000}`)
	reTUICURL      = regexp.MustCompile(`\b` + tuicSchemeRE + `://[^\s"'<>]{1,1000}`)
)

// shareLinkPasses are the share-link families extracted before the generic
// passes, in emission order. Each row carries the ASCII-folded gate literal
// (all of them contain "://"), the token regexp and its parser; the token is
// blanked after the pass whether or not the parser accepted it, because an
// unparsable share link is still a credential shape the anonymous passes must
// not read as a bare host:port.
var shareLinkPasses = []struct {
	scheme string
	re     *regexp.Regexp
	parse  func(string) (Candidate, bool)
}{
	{"trojan://", reTrojanURL, parseTrojanURL},
	{"vless://", reVLESSURL, parseVLESSURL},
	{"vmess://", reVMessURL, parseVMessURL},
	{"ss://", reSSURL, parseSSURL},
	{"hy2://", reHy2URL, parseHysteria2URL},
	{"hysteria2://", reHysteria2URL, parseHysteria2URL},
	{"tuic://", reTUICURL, parseTUICURL},
}

// sitePass is one compiled line of regexp.txt together with the facts
// NewExtractor derives from that same source at startup. One record per pass
// keeps the lockstep structural: the old parallel slices had to be appended
// in four places and indexed consistently by every reader.
type sitePass struct {
	re *regexp.Regexp
	// startsIPv4 is true when the source literally opens with the canonical
	// IPv4 group (startsWithIPv4Group), so it cannot match a body without a
	// dotted quad.
	startsIPv4 bool
	// needsIPv4 is true when the parse proves *every* match must consume the
	// canonical group (patternRequiresIPv4): a quad-less body can skip the
	// pass. True whenever startsIPv4 is true.
	needsIPv4 bool
	// hint is the per-token probe plan when the pass opens with the quad and
	// its tail is bounded (buildQuadHint, extract_anchor.go); nil keeps the
	// legacy full-body pass.
	hint *probeHint
	// literal is a required substring proven from the parse
	// (patternRequiredLiteral) when the regexp has no literal prefix for the
	// engine to jump to; a body without it skips the pass.
	literal string
}

// maxExtractCandidates bounds the unique candidates collected from one page
// inside Extractor. A hostile or generated 8 MB list can contain hundreds of
// thousands of unique tokens; without a bound the candidate slice alone was
// observed at ~271 MB (VmHWM 852 MB) and the collector only applies
// max_candidates_per_site after extraction returns. The first N unique
// candidates in document order are kept deterministically, so a repeated
// unchanged body still produces the same candidate-set fingerprint.
const maxExtractCandidates = 20_000

// Extractor pulls host:port candidates out of scraped page bodies using the
// universal patterns above plus the per-site patterns from regexp.txt.
type Extractor struct {
	// passes are the compiled regexp.txt patterns with their derived gates
	// and anchor plans. Every site pattern is a full pass over the body —
	// they were the dominant cost on the 130 KB fixture — so a pass whose own
	// source proves it cannot match is skipped. A gate may only ever be wrong
	// in the safe direction: a needless pass costs time, a missed one loses a
	// candidate with no log line (extract_gate.go,
	// TestExtractGatesNeverDropMatches).
	passes []sitePass

	// fp identifies the compiled pattern set + algorithm version; persisted by
	// SiteRegistry to invalidate source fingerprints when extraction changes.
	fp string
}

// fingerprint returns the extractor identity written to the source state.
func (e *Extractor) fingerprint() string {
	if e == nil {
		return ""
	}
	return e.fp
}

// NewExtractor compiles the extra regexes from regexp.txt.
func NewExtractor(regexLines []string) (*Extractor, error) {
	e := &Extractor{fp: extractorFingerprint(regexLines)}
	for _, line := range regexLines {
		re, err := regexp.Compile(line)
		if err != nil {
			return nil, fmt.Errorf("bad regex %q: %w", line, err)
		}
		starts := startsWithIPv4Group(line)
		literal := ""
		if prefix, _ := re.LiteralPrefix(); prefix == "" {
			literal = patternRequiredLiteral(line)
		}
		e.passes = append(e.passes, sitePass{
			re:         re,
			startsIPv4: starts,
			needsIPv4:  starts || patternRequiresIPv4(line),
			hint:       buildQuadHint(line),
			literal:    literal,
		})
	}
	return e, nil
}

// Extract returns unique candidates found in the page body.
//
// Two bodies are searched: the page as served, and — when the whole body is a
// base64 blob — its decoded form. Many list mirrors publish the plain text
// encoded (it dodges naive scrapers and GitHub's content-type sniffing), and
// without the second pass the entire source reads as one opaque token.
func (e *Extractor) Extract(body []byte) []Candidate {
	// Client-config subscriptions (Xray/sing-box JSON, Clash YAML) are parsed
	// structurally rather than by regex over their JSON/YAML text; a body that
	// is not a recognised profile falls through to the ordinary extractor.
	if cands, ok := ParseSubscription(body); ok {
		return ownCandidateStrings(mergeCandidates(nil, cands))
	}
	out := e.extract(decodeJSWrites(string(body)))
	if decoded := tryBase64Text(body); decoded != "" {
		out = mergeCandidates(out, e.extract(decodeJSWrites(decoded)))
	}
	return ownCandidateStrings(out)
}

// ownCandidateStrings detaches every extracted candidate from the page-body
// text whose slices those strings are: a learned source page can be up to 8MB,
// and a single live Proxy holding a substring would keep the entire body
// reachable for as long as it stays in the queue.
func ownCandidateStrings(cands []Candidate) []Candidate {
	for i := range cands {
		cands[i] = cands[i].ownStrings()
	}
	return cands
}

// mergeCandidates appends src to dst, skipping duplicates. An entry that only
// exists in dst without a schema is upgraded from src's if src knows one.
func mergeCandidates(dst, src []Candidate) []Candidate {
	index := make(map[string]int, len(dst))
	for i, c := range dst {
		index[c.key()] = i
	}
	for _, c := range src {
		dst = addCandidate(dst, index, c)
	}
	return dst
}

// addCandidate appends c unless its key is already present, upgrading a
// schema-less existing entry from c. Shared by mergeCandidates and emit so the
// dedup/upgrade contract lives in one place.
func addCandidate(dst []Candidate, index map[string]int, c Candidate) []Candidate {
	key := c.key()
	if i, ok := index[key]; ok {
		if dst[i].Schema == "" && c.Schema != "" {
			dst[i].Schema = c.Schema
		}
		return dst
	}
	index[key] = len(dst)
	return append(dst, c)
}

// extract runs the universal and per-site patterns over one text body and
// returns the candidates it found, in order of first appearance, capped at
// maxExtractCandidates unique candidates. emit returns false once the cap is
// reached so every pass can stop without materializing the rest of a huge
// page; when truncated, Extract's returned candidate set (and therefore its
// candidate-set fingerprint) covers the kept prefix, while BodyHash covers the
// full body.
// extractRun carries the mutable state shared by the extraction passes.
type extractRun struct {
	e     *Extractor
	text  string
	out   []Candidate
	index map[string]int // candidate key -> position in out
	buf   []byte         // lazily the blanked copy; nil when nothing was blanked
	dirty bool           // buf holds blanks not yet copied back into text
	stop  bool           // candidate cap reached; remaining passes are skipped
}

func newExtractRun(e *Extractor, text string) *extractRun {
	return &extractRun{e: e, text: text, index: make(map[string]int), out: make([]Candidate, 0, 64)}
}

// emit appends a candidate unless its key is already present; a schemeless
// duplicate is upgraded by a later schema. Reaching the cap sets stop.
func (r *extractRun) emit(c Candidate) {
	if len(r.out) >= maxExtractCandidates {
		r.stop = true
		return
	}
	r.out = addCandidate(r.out, r.index, c)
	if len(r.out) >= maxExtractCandidates {
		r.stop = true
	}
}

// blank overwrites [from,to) with spaces in the lazy blanked copy so later
// passes do not re-extract tokens already consumed by an earlier pass. Byte
// offsets stay valid because the length never changes.
func (r *extractRun) blank(from, to int) {
	if r.buf == nil {
		r.buf = []byte(r.text)
	}
	for i := from; i < to; i++ {
		r.buf[i] = ' '
	}
	r.dirty = true
}

// flush copies pending blanks back into text.
func (r *extractRun) flush() {
	if r.dirty {
		r.text = string(r.buf)
		r.dirty = false
	}
}

// sharePass runs stage 0: share links (trojan://, vless://, ss://, hy2://,
// hysteria2://, tuic://), before everything else. The matched tokens are
// blanked out of the text the remaining passes see: a bare 1.2.3.4:443 inside
// a share link is the same socket, and emitting it as an unknown-schema
// candidate burns a full multi-protocol check for an entry that can never
// validate without its credential. The credentialed entry already covers it.
func (r *extractRun) sharePass() {
	// Gate 0: every share-link pattern requires a literal "://" plus its own
	// ASCII-case-insensitive scheme, so the matching ASCII-folded literals
	// decide whether a pass can match at all. This runs before blanking —
	// blanking is what removes them from the text the later passes see.
	if !strings.Contains(r.text, "://") {
		return
	}
	for _, sp := range shareLinkPasses {
		if !containsFoldASCII(r.text, sp.scheme) {
			continue
		}
		for _, loc := range sp.re.FindAllStringIndex(r.text, maxExtractCandidates) {
			if c, ok := sp.parse(r.text[loc[0]:loc[1]]); ok {
				r.emit(c)
				if r.stop {
					return
				}
			}
			r.blank(loc[0], loc[1])
		}
	}
	r.flush()
}

// credPass runs stage 0b: credentialed forms scheme://user:pass@ip:port (URL
// form) and user:pass@ip:port (bare export form). The credential is part of
// the proxy's identity and the bare host:port inside the token is the same
// socket — emit the credentialed candidate, then blank the token so the
// anonymous passes below do not spend a validation on an unauthenticated view
// of it. socks4 has no auth in the protocol: its userinfo is dropped
// (matching ParseProxyLine) and the token still blanked.
//
// Gated on ipv4 like every pass whose canonical group is required: the
// userinfo runs before the quad in both patterns, so "@", a scheme token,
// and a dotted quad are all necessary conditions. The "@" condition is
// tightened to '@'-followed-by-a-digit (hasAtDigit): the quad starts right
// after the '@' and its first octet is a digit, so a page of email addresses
// never starts the engine (extract_gate.go). It reports whether blanking
// changed the text, so the caller re-runs the quad pre-scan.
func (r *extractRun) credPass(ipv4 bool) bool {
	if !ipv4 || !hasAtDigit(r.text) {
		return false
	}
	recheck := false
	if hasAnySchemeToken(r.text) {
		for _, m := range reSchemeCredV4.FindAllStringSubmatchIndex(r.text, maxExtractCandidates) {
			if len(m) != 10 {
				continue
			}
			port, ok := parsePort(r.text[m[8]:m[9]])
			if !ok {
				continue
			}
			schema := normScheme(r.text[m[2]:m[3]])
			userinfo := r.text[m[4]:m[5]]
			// Symmetric with the bare pass below: a userinfo without ':'
			// ("https://user@1.2.3.4:8080") is far more often a mention
			// than a Basic credential with an empty password. Keep the
			// socket with the scheme as evidence and drop the guess.
			var auth string
			if strings.Contains(userinfo, ":") && (schema == "http" || schema == "https" || schema == "socks5") {
				auth = userinfo
			}
			r.emit(Candidate{Host: r.text[m[6]:m[7]], Port: port, Schema: schema, ProxyAuth: auth})
			if r.stop {
				return false
			}
			r.blank(m[0], m[1])
		}
		if r.dirty {
			r.flush()
			recheck = true
		}
	}
	for _, m := range reBareCredV4.FindAllStringSubmatchIndex(r.text, maxExtractCandidates) {
		if len(m) != 8 {
			continue
		}
		userinfo := r.text[m[2]:m[3]]
		// Require the user:pass shape: "name@ip:port" in page text is far
		// more often an email or a mention than a proxy credential.
		if !strings.Contains(userinfo, ":") {
			continue
		}
		// The tail of an unsupported scheme (ftp://…) is guesswork, not a
		// proxied list entry.
		if m[0] >= 3 && r.text[m[0]-3:m[0]] == "://" {
			continue
		}
		port, ok := parsePort(r.text[m[6]:m[7]])
		if !ok {
			continue
		}
		r.emit(Candidate{Host: r.text[m[4]:m[5]], Port: port, ProxyAuth: userinfo})
		if r.stop {
			return false
		}
		r.blank(m[0], m[1])
	}
	if r.dirty {
		r.flush()
		recheck = true
	}
	return recheck
}

// schemePass runs stage 1: scheme://ip:port (explicit protocol). Every match
// contains a scheme token and a quad, so both gates must hold. An empty "://"
// without a scheme token cannot match (extract_gate.go).
func (r *extractRun) schemePass(ipv4 bool) {
	if !ipv4 || !hasAnySchemeToken(r.text) {
		return
	}
	for _, m := range reSchemeV4.FindAllStringSubmatch(r.text, maxExtractCandidates) {
		if len(m) != 4 {
			continue
		}
		port, ok := parsePort(m[3])
		if !ok {
			continue
		}
		r.emit(Candidate{Host: m[2], Port: port, Schema: normScheme(m[1])})
		if r.stop {
			return
		}
	}
}

// barePass runs stage 2: bare ip:port. Without a dotted quad in the body
// neither this pass nor the spys pass can produce anything. When the token
// list is available the pass is anchored at the quad offsets instead of a
// full-body scan; the hint's wordGuard re-checks the leading \b the window
// slice cannot see by itself.
func (r *extractRun) barePass(ipv4 bool, tokens []int) {
	if !ipv4 {
		return
	}
	text := r.text
	for _, m := range findAtQuadTokens(reBareV4, text, tokens, reBareV4Hint) {
		if len(m) != 6 {
			continue
		}
		host := text[m[2]:m[3]]
		if !validHost(host) {
			continue
		}
		// Reject partial IP matches: if the IP is followed by .digit in the original text,
		// it's a prefix of a longer dotted quad (e.g. 29.30.31.3 from 29.30.31.32).
		if m[3] < len(text) && text[m[3]] == '.' {
			if m[3]+1 < len(text) && text[m[3]+1] >= '0' && text[m[3]+1] <= '9' {
				continue
			}
		}
		port, ok := parsePort(text[m[4]:m[5]])
		if !ok {
			continue
		}
		r.emit(Candidate{Host: host, Port: port})
		if r.stop {
			return
		}
		// "…:8080:user:pass": keep the anonymous candidate (its creds may
		// be stale/junk) and add the credentialed one; two keys, two
		// checks, one of them can win.
		if auth, ok := credentialColumnAfter(text, m[5]); ok {
			r.emit(Candidate{Host: host, Port: port, ProxyAuth: auth})
			if r.stop {
				return
			}
		}
	}
}

// v6Pass runs stage 3: [ipv6]:port. Every match starts with "[".
func (r *extractRun) v6Pass() {
	if !strings.Contains(r.text, "[") {
		return
	}
	for _, m := range reBareV6.FindAllStringSubmatch(r.text, maxExtractCandidates) {
		if len(m) != 3 {
			continue
		}
		host := m[1]
		if net.ParseIP(host) == nil {
			continue
		}
		port, ok := parsePort(m[2])
		if !ok {
			continue
		}
		r.emit(Candidate{Host: host, Port: port})
		if r.stop {
			return
		}
	}
}

// spysPass runs stage 3b: spys.one-style JS-obfuscated ports (computed, no
// browser needed). reSpysWrite starts with the IPv4 group, so it needs a quad.
func (r *extractRun) spysPass(ipv4 bool) {
	if !ipv4 {
		return
	}
	extractSpys(r.text, func(c Candidate) bool {
		if r.stop {
			return false
		}
		r.emit(c)
		return !r.stop
	})
}

// sitePass runs stage 4: site-specific patterns from regexp.txt. Each one is
// a full pass over the body, so the ones whose own source proves them
// impossible to match are skipped. The gate is structural: a pattern whose
// parse *requires* the canonical IPv4 group (not only one that starts with
// it) is dead on a quad-less body (extract_gate.go). Patterns that merely
// start with a literal ("<td…") are NOT gated: Go's regexp already jumps from
// literal-prefix to literal-prefix internally, and measuring that gate said
// so.
//
// Patterns that open with the quad take the anchored fast path: match starts
// are probed at the token offsets (the one scan per body) inside a window
// their bounded tail cannot escape. Tails that cannot be bounded (or quads
// that sit mid-pattern — see extract_anchor.go) keep the legacy full-body
// pass. The leftmost-scan policy and the "no match lost/none invented"
// contract are pinned match-by-match by TestSiteAnchoredPathMatchesFindAll.
func (r *extractRun) sitePass(ipv4 bool, tokens []int) {
	text := r.text
	for i := range r.e.passes {
		if r.stop {
			return
		}
		p := &r.e.passes[i]
		if r.e.skips(i, ipv4, text) {
			continue
		}
		for _, m := range findAtQuadTokens(p.re, text, tokens, p.hint) {
			switch {
			case len(m) >= 6: // two groups: ip + port in either order
				g1 := text[m[2]:m[3]]
				g2 := text[m[4]:m[5]]
				var host, portStr string
				if looksLikeIP(g1) {
					host, portStr = g1, g2
				} else if looksLikeIP(g2) {
					host, portStr = g2, g1
				} else {
					continue
				}
				if !validHost(host) {
					continue
				}
				port, ok := parsePort(portStr)
				if !ok {
					continue
				}
				r.emit(Candidate{Host: host, Port: port, Schema: schemaNear(text, m[0], m[1])})
				if r.stop {
					return
				}
			case len(m) == 4: // one group: an IP with the port in surrounding text
				host := text[m[2]:m[3]]
				if !looksLikeIP(host) || !validHost(host) {
					continue
				}
				port, ok := portBefore(text[m[0]:m[2]])
				if !ok {
					continue
				}
				r.emit(Candidate{Host: host, Port: port, Schema: schemaNear(text, m[0], m[1])})
				if r.stop {
					return
				}
			}
		}
	}
}

func (e *Extractor) extract(text string) []Candidate {
	r := newExtractRun(e, text)
	// 0) share links before everything else; they blank their tokens.
	r.sharePass()
	if r.stop {
		return r.out
	}

	// Pre-scan before the credentialed pass: userinfo precedes the quad in
	// both cred patterns, so a dotted quad is a necessary condition there.
	// Blanking below may consume the page's last quad, so the passes that
	// follow re-run the scan on their own text (the cheap half of the gate is
	// one linear pass; see extract_gate.go).
	ipv4 := hasIPv4Token(r.text)

	// 0b) credentialed forms; it reports whether blanking changed the text.
	recheck := r.credPass(ipv4)
	if recheck {
		// One pre-scan decides for everything below that needs a dotted quad
		// (reBareV4, reSchemeV4, the spys pass and every pattern whose parse
		// requires the canonical IPv4 group). Computed after blanking:
		// blanking only ever removes text, so a quad seen before it might
		// already be gone. When 0b blanked nothing the text is unchanged and
		// the pre-0b scan still holds.
		ipv4 = hasIPv4Token(r.text)
	}

	// Token offsets for the anchored fast path. They serve every pass whose
	// pattern can start on a quad: reBareV4 and the site hints. A sparse
	// enough page keeps them cheap; a degenerate digit page (a token at
	// nearly every offset) throws them away, and each pass falls back to the
	// legacy full-body match.
	var tokens []int
	if ipv4 {
		tokens = appendIPv4Tokens(nil, r.text)
		if len(tokens) == 0 || int64(len(tokens)) > int64(len(r.text))/ipTokenSparsity {
			tokens = nil // degenerate digit page: the legacy pass is cheaper
		}
	}

	r.schemePass(ipv4)
	if r.stop {
		return r.out
	}
	r.barePass(ipv4, tokens)
	if r.stop {
		return r.out
	}
	r.v6Pass()
	if r.stop {
		return r.out
	}
	r.spysPass(ipv4)
	if r.stop {
		return r.out
	}
	r.sitePass(ipv4, tokens)
	return r.out
}

// credentialColumnAfter returns the "user:pass" token directly following a
// host:port match ("…:8080:user:pass", the shape spys-style exports publish).
//
// Conservative on purpose: the token must be one run of non-delimiter bytes,
// both fields non-empty, no URL-significant bytes, and at least one field
// must contain a letter. A clock ("…:8080:10:00:30") or a port list
// ("…:8080:3128") is therefore not read as auth — attaching that junk would
// double the validations for the same socket with a credential the source
// never provided.
func credentialColumnAfter(text string, pos int) (string, bool) {
	if pos >= len(text) || text[pos] != ':' {
		return "", false
	}
	end := pos + 1
	for end < len(text) && !credentialTokenDelim(text[end]) {
		end++
	}
	userinfo := text[pos+1 : end]
	user, pass, ok := strings.Cut(userinfo, ":")
	if !ok || user == "" || pass == "" || len(user) > 64 || len(pass) > 128 {
		return "", false
	}
	if strings.ContainsAny(userinfo, "/?#@[]") {
		return "", false
	}
	if !hasASCIICredentialLetter(user) && !hasASCIICredentialLetter(pass) {
		return "", false
	}
	return userinfo, true
}

// credentialTokenDelim are the bytes that end a list token: whitespace,
// markup and list separators. ':' is deliberately not one — it separates the
// userinfo fields.
func credentialTokenDelim(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '"', '\'', '<', '>', '`', '|', ',', ';', ')', ']', '}':
		return true
	}
	return false
}

func hasASCIICredentialLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// portBefore returns the last valid port number in the text preceding a match
// group (used by single-group patterns like "port-8080 ... 1.2.3.4").
func portBefore(s string) (int, bool) {
	end := len(s)
	for end > 0 {
		if s[end-1] < '0' || s[end-1] > '9' {
			end--
			continue
		}
		start := end
		for start > 0 && s[start-1] >= '0' && s[start-1] <= '9' {
			start--
		}
		if p, ok := parsePort(s[start:end]); ok {
			return p, true
		}
		end = start
	}
	return 0, false
}

// normScheme maps umbrella scheme names onto dialer names.
func normScheme(s string) string {
	switch strings.ToLower(s) {
	case "socks", "socks4a", "socks4":
		return "socks4"
	case "socks5h", "socks5":
		return "socks5"
	case "http":
		return "http"
	case "https":
		return "https"
	}
	return "http"
}

// validHost checks that host is a literal IPv4 address.
//
// This used to call net.ResolveIPAddr, which walks the resolver for anything
// that is not a literal — a hostname would come back non-nil and pass as a
// "valid host". What the extractor actually wants is a literal: every match is
// an IP:port pair served by a proxy list, so a hostname-shaped match is noise.
func validHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil
}

func looksLikeIP(s string) bool {
	return strings.Count(s, ".") == 3 && strings.Trim(s, "0123456789.") == ""
}

func parsePort(s string) (int, bool) {
	if len(s) < 1 || len(s) > 5 {
		return 0, false
	}
	var v int
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	if v < 1 || v > 65535 {
		return 0, false
	}
	return v, true
}

// schemaNear inspects a small window around a per-site pattern match for an
// explicit protocol token (poor man's context sniffing).
func schemaNear(text string, start, end int) string {
	lo := start - 80
	if lo < 0 {
		lo = 0
	}
	hi := end + 80
	if hi > len(text) {
		hi = len(text)
	}
	ctx := text[lo:hi]
	switch {
	case containsFoldASCII(ctx, "socks5"), containsFoldASCII(ctx, "socks 5"):
		return "socks5"
	case containsFoldASCII(ctx, "socks4"), containsFoldASCII(ctx, "socks 4"):
		return "socks4"
	case containsFoldASCII(ctx, "https"):
		return "https"
	}
	return ""
}
