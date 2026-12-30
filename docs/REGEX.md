# Extractor: input formats and pattern contract

`config/regexp.txt` holds one regex per line; each one is matched against
every fetched page body. Bare `ip:port` and share links are processed first:
universal patterns in `proxy/extract.go`, share links in
`proxy/extract_share.go`, spys in `proxy/extract_spys.go`, the skip gate in
`proxy/extract_gate.go`, and the anchored fast path in
`proxy/extract_anchor.go`.

| Shape | Notes |
|-------|-------|
| `scheme://ip:port` | http, https, socks4 and socks5; the scheme is kept |
| `scheme://user:pass@ip:port` | raw userinfo is kept for http, https and socks5; socks4 drops auth (the protocol has none); userinfo without `:` is treated as a mention — the socket is kept with its scheme, anonymous |
| `user:pass@ip:port` | bare export form; `name@ip:port` without a colon is ignored (an email or mention); best effort, see below |
| `ip:port:user:pass` | column exports: anonymous **and** credentialed candidates; the suffix needs a letter and bounded fields |
| bare `ip:port` | protocol unknown; probed later via `checker.probe_order` |
| `[ipv6]:port` | bracketed literal only; bare IPv6 is not parsed |
| spys.one JS ports | `document.write(":"+(a^b)+...)` decoded without a browser |
| whole-body base64 | padded or unpadded; see below |
| `trojan://` / `vless://` | `proxy/extract_share.go`; raw TCP or WebSocket (`type=ws` with `path`/`host`; grpc and xhttp are rejected); credentials are carried end to end; `host:port/?…` with an optional empty path is accepted, and a `#fragment` is dropped |
| `vmess://` | `proxy/vmess.go`; standard base64 JSON payload; raw TCP or WebSocket; `grpc`/`xhttp` rejected |
| `ss://` | `proxy/shadowsocks.go`; SIP002 and legacy forms; AEAD 2017 and 2022 over TCP only |
| `hy2://` / `hysteria2://` | `proxy/hysteria2.go`; UDP/QUIC with HTTP/3 authentication; `auth`, `sni`/`peer`, `insecure`; no-auth servers supported; Salamander, port hopping and `pinSHA256` are rejected |
| `tuic://uuid:password@ip:port` | `proxy/tuic.go`; TUIC v5 over UDP/QUIC; `version=5`, `sni`, `alpn`, `insecure`, `congestion_control`, `udp_relay_mode`, `zero_rtt`, `heartbeat`; UDP relay is not exposed |
| client-config subscriptions | `proxy/subscription.go`: Xray/V2Ray JSON (`outbounds[]`, single config or an array of per-device configs), sing-box JSON (`outbounds[]` with `type`), Clash JSON/YAML `proxies:` — VLESS (TLS/REALITY), Trojan, VMess, Shadowsocks, Hysteria2 and TUIC outbounds become the same candidates as share links; unsupported types, grpc/xhttp transports and Clash obfs are skipped (ws with path/host is supported for VLESS/Trojan). Recognised documents bypass regex extraction; other JSON falls through (a `"proxies":["ip:port", …]` list of plain strings is not a Clash profile and falls through to the extractor). `collector.static_links_file` may hold share links or any of these documents and is emitted as source `static://<path>` |

The bare credential form is best effort: its userinfo class has no leading
boundary and permits hyphens, so a token glued to prose
(`contact-user:pass@1.2.3.4:8080`) is read as a hyphenated username. A left
boundary would truncate legitimate hyphenated usernames. Prefer the scheme
form; validation rejects credentials that a proxy refuses.

URI schemes and the JS source literals the spys pass matches (`<script>`,
`document.write`) are ASCII-case-insensitive. Those regexes use explicit byte
classes (`[vV]`, `[sS]`, ...) and their pre-gates use the same ASCII folding.
Do not replace one side independently with Go's `(?i)`: Unicode simple folding
also admits LONG S and KELVIN SIGN, while URI scheme syntax, JS source and
downstream dispatch are ASCII.

Patterns in `regexp.txt` target shapes where the address and port are **not
adjacent** — tables, JSON records, path-style links. Groups are detected
automatically: the group that looks like an IP is the host and the other is
the port, in either order.

## Adding a pattern

1. Fetch the page and inspect the bytes around a row (DevTools → view source,
   not the rendered DOM).
2. Write the smallest regex that captures the address and port: either as two
   capture groups, or as one group with the port in the preceding text.
3. Add it to `regexp.txt` with a comment naming the site. The extractor
   compiles the file at startup and fails on a bad regex.
4. Run the regression tests; they load the real `config/regexp.txt`
   (`liveExtractor`): `go test ./proxy/ -run TestExtract`.

Pattern cost properties, pinned by tests:

- **Open with the quad when possible.** A pattern starting with the canonical
  group (`[0-9]{1,3}` ×4), or with `\b` then that group, is anchored at quad
  offsets instead of scanning the full body. Mid-shape quads stay on the
  full-body pass.
- **Use single-byte class separators instead of alternations.**
  `(?:^|,|\r?\n|;)` walks an alternation at every byte; `(?:\A|[,;\r\n])` is a
  single class. The class form is also additive (it tolerates a lone `\r`).
- **Split a leading alternation into one line per literal branch when each
  branch starts with a literal.** Go's regexp cannot extract a literal prefix
  from `(?:socks?5?|http|https)` and scans byte by byte; two lines
  (`socks?5?...`, `https?...`) let the engine jump to `sock`/`http`. `#33`
  (SOCKS/HTTP `host:port=`) and `#44` (3proxy `scheme ip port`) are split this
  way, cutting the time on a first fetch from 9.5/17.8 ms to <0.1/9.4 ms. Keep
  one scheme-less line when the original scheme was optional.

## Gates and the anchored fast path

Passes are derived from the pattern source at startup, never hardcoded:

- **Quad gates (`extract_gate.go`).** `startsWithIPv4Group` checks the pattern
  head; `needsIPv4` proves the pattern requires the canonical quad anywhere in
  its parse (concat requires all children; alternation requires every branch;
  quest/star/`{0,n}` prove nothing). On a body without a dotted quad (one byte
  scan via `hasIPv4Token`), all gated patterns are skipped. Every shipped
  pattern except the IPv6 table one is gated; junk-page cost dropped from
  165 ms to 2.6 ms.
- **Pass filters.** The spys pass runs only when a quad exists *and* the body
  contains ASCII-case `document.write`; `reBareV4` runs only with a quad; the
  share-link passes run only when the body contains `://` and their scheme
  literal; credentialed passes run only when `'@'` is followed by a digit (the
  quad follows `'@'`); scheme passes run only when the body contains
  ASCII-case `http` or `socks`. Each filter is one linear scan (fold search
  seeds candidates with `IndexByte`) and can only skip when it is safe to do
  so, because the regexes use the same ASCII grammar. `hasIPv4Token` skips a
  dotless body with one `IndexByte` before its byte walk.
- **Required-literal gate (`patternRequiredLiteral`).** For a pattern with no
  literal prefix, the parse tree proves the longest literal every match must
  contain (concat requires all children; alternation and min-0 repeats prove
  nothing; FoldCase literals are refused). A body without `port=` skips the
  JSON-style `ip=...port=` pattern (`#51`, ~6 ms on the fixture). The gate
  runs only when the engine has no prefix; the gate contract test asserts that
  skipped patterns match nothing.
- **Anchored fast path (`extract_anchor.go`).** Patterns that open with the
  quad are probed at quad offsets inside a parse-derived window bound: tail
  children advance by maximum match length, unbounded single-class repeats
  (`\s*`, `[^>]*`) by the first byte outside the class. The probe must match
  legacy `FindAll` exactly: same matches, spans and order.
  `TestSiteAnchoredPathMatchesFindAll` runs both over every fixture body,
  including dense-digit pages that disable anchoring by sparsity.
  Measured on `go-srv`: an IP-leading pattern ~9 → ~0.5 ms on a 130 KB page;
  whole extraction 241 → ~130 ms, ~105 ms after share-link/spys/dot
  pre-gates, ~81 ms after splitting `#33`/`#44` and the `#51` gate (min of
  runs, `-cpu=1`; junk page ~1.0 ms). Remaining cost is `#20` (~26 ms) and
  `#52` (~13 ms) on the full-body pass.

Extraction is bounded per page: `maxExtractCandidates` (20k) limits unique
candidates and match slices deterministically (the first N in document
order), so an 8 MB generated list cannot allocate hundreds of MB before
`max_candidates_per_site` samples it. The candidate-set fingerprint covers the
kept prefix; `BodyHash` covers the full body. The collector checks the stored
SHA-256 before `Extract`, so repeat fetches pay only the cost of the hash; a
changed body runs full extraction. The extractor fingerprint (algorithm
version + `regexp.txt` lines) in `data/sites.idx` invalidates stored
fingerprints and validators when either changes.

Restrictions pinned by tests:

- Only *leading* quads anchor. A mid-pattern quad needs a window over a
  variable-length head and cannot be proven equivalent to `FindAll`
  (overlapping matches can carry different quads); credentialed and spys
  shapes stay on the full-body pass.
- Keystones before the quad are limited to `\b` (emulated by a one-byte
  precheck the window slice cannot perform). `\A`, `^`, `$` depend on
  whole-string position, so those patterns get no anchor.
- A tail that cannot be bounded (star over more than one class, absurd repeat
  bounds) gets no anchor. `TestQuadHintsLeadOnly` pins which shipped shapes
  anchor.
- The cap applies to the plan's **total** window, not each step:
  `TestAnchoredPlanTotalIsBounded` pins both sides.
- The plan total is charged at build time; a class-run step (`\s*`, `[^>]*`)
  cannot be charged then because its length is data. The loop caps what it
  spends: each pattern gets one body's worth of window, then falls back to
  legacy `FindAll`. Without this, a page sparse in quads but short on `>`
  gives every token the rest of the body as its window (T·N engine scans
  instead of N). `TestFindAtQuadTokensBoundsTotalWindow` pins it.
- A case-folded literal in a site pattern is bounded at four UTF-8 bytes per
  rune: Go's `(?i)` can match a longer Unicode fold variant (`k` ↔ KELVIN
  SIGN, `s` ↔ LONG S), and budgeting source bytes would let a window end
  inside a valid match. `TestAnchoredWindowCoversFoldedLiterals` pins this.
- `FuzzAnchoredMatchesFindAll` compares every shipped anchored pattern and
  the universal bare pass against legacy `FindAll` on arbitrary bodies; its
  seed corpus runs in the normal suite.

## Constraints

- **`validHost` rejects hostnames.** List entries are IP:port pairs;
  hostname-shaped matches are noise.
- **A partial IP followed by `.digit` is rejected** (`29.30.31.3` out of
  `29.30.31.32`).
- **The base64 pass needs the whole body to be base64.** One stray byte leaves
  the body to the plain-text pass. The decoded payload must also look like a
  list (newlines + digits, or many colons).
- **`schemaNear` only looks 80 bytes around a match.** A protocol token
  further away is ignored rather than guessed.
- **A credentialed token is emitted once, then blanked from the text the
  anonymous passes see.** The bare `ip:port` inside
  `scheme://user:pass@ip:port` is the same socket; validating it anonymously
  would spend a check to earn a 407.
- **The `host:port:user:pass` suffix is conservative.** Both fields must be
  non-empty and bounded, at least one must contain an ASCII letter, and no
  `/?#@[]` byte may appear. A clock (`…:8080:10:00:30`) or a second port
  (`…:8080:3128`) is not read as auth. The anonymous candidate is emitted
  before the credentialed one.

## Not supported

- **Other credential permutations** (`user:pass:host:port`, CSV columns in
  another order): only `user:pass@host:port` and `host:port:user:pass` are
  supported for `http`/`https`/`socks5` (raw percent-encoded
  `ProxyMeta.proxyAuth`, Basic in CONNECT, RFC 1929 on SOCKS5 —
  `proxy/auth_test.go`). Socks4 has no auth in the protocol.
- **Rejected transports**: `type=grpc`/`xhttp` and `reality` for Trojan; for
  `ss://`: `rc4-md5`, stream ciphers, any non-empty `plugin=` query, and
  unknown methods. Rejection happens at extraction.

## Pattern shapes

| Shape | Example source family |
|-------|-----------------------|
| `<td>ip</td><td>port</td>` variants | geonode, free-proxy-list.net, advanced.name, proxynova |
| `<td>ip<span class='fpl-port'>:port</span></td>` (one cell) | free-proxy-list.net, sslproxies.org, socks-proxy.net, us-proxy.org |
| Markdown `\|ip\|port\|…` table rows | gitee.com README dumps (csutjf/free-proxy-list) |
| `"ip":"...","port":...` in one JSON record | geonode API, openproxy.space, proxylist.icu |
| `?ip=...&port=...` | proxysearcher-style APIs |
| `1.2.3.4,8080,US,anonymous` | CSV exports (proxifly, proxy-gatherer) |
| `1.2.3.4:8080:user:pass` | column exports / spys-style dumps with credentials |
| `server: ip` + `port: N` | Clash/QuanX/Surge subscription blocks |
| `data-proxy-ip` / `data-proxy-port` | newer panel themes |
| `ss://…@ip:port`, `vless://…@ip:port`, `trojan://…` | protocol subscription lists |
