# Security policy

Protator parses untrusted pages, subscription documents and proxy links, and it
can run a forward proxy reachable by other clients. Security reports are welcome.

## Reporting a vulnerability

Do not open a public issue for an undisclosed vulnerability. Report it privately
via GitHub Security Advisories on `github.com/hzcht/protator` (Security →
Report a vulnerability), or contact the maintainer at
https://github.com/hzcht. Include the affected version (`protator -version`),
a minimal reproduction and, when relevant, the config knobs involved. Never
include real proxy credentials, subscription URLs, admin tokens or webhook URLs.

Please allow up to 7 days for an initial response. Confirmed issues are fixed
on `master` and released in the next tagged version.

## Scope and expectations

- Keep the forward fronts, export listener and admin listener on loopback unless
  you set `server.proxy_auth`/`require_proxy_auth` and `server.admin_token`.
- The export endpoint returns live proxy credentials; keep it loopback or behind
  a firewall, and set `export.token` (plus optional `export.rate_limit_per_min`)
  whenever it is reachable by others.
- `collector.static_links_file`, `sites.txt` and subscription imports are
  untrusted input; reports with malicious payloads/corpus samples are useful.
- Publishing lists of validated proxies must only include credential-free
  anonymous entries from public sources; never publish subscription contents.

## Supported versions

Only the latest tagged release and `master` receive security fixes.
