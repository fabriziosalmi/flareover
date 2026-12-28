---
title: Coverage matrix
description: "Exactly what flareover carries over (AUTO, ASK, or MANUAL), generated from its own classifier, so the docs can never overstate coverage."
---

:::note[Generated from the code]
This matrix is produced by running flareover's **own classifier** over reference zones: the same code that enforces the [0% false-positive contract](/docs/the-contract/). It cannot claim coverage the engine does not deliver, and a test fails if it drifts from the code. For the exact verdicts on *your* zone, run `flareover assess your.snapshot.json`.
:::

Every element gets exactly one verdict. **AUTO** = a proven equivalent is generated. **ASK** = one bounded yes/no stands between it and AUTO. **MANUAL** = surfaced, never guessed.

## AUTO: a proven equivalent is generated

| Feature | Target | What flareover does |
|---|---|---|
| `dns` | `powerdns` | Unproxied record copied verbatim into the authoritative PowerDNS zone. |
| `ip-access` | `caddy-waf` | IP/CIDR allowlist → the client skips the WAF entirely (a `not remote_ip` matcher), as a Cloudflare allow rule skips every security check. |
| `ip-access` | `caddy-waf` | IP/CIDR block → caddy-waf ip_blacklist_file entry. |
| `ip-access` | `caddy-waf` | PARTIAL: ASN block → caddy-waf block_asns, looked up in the MaxMind GeoLite2 ASN database the edge must provide (without it caddy-waf answers 403 to every request). Cloudflare uses its own routing data, so a recently moved prefix can resolve to a different ASN. |
| `ip-access` | `caddy-waf` | PARTIAL: Country block → caddy-waf block_countries, looked up in the MaxMind GeoLite2 Country database the edge must provide (without it caddy-waf answers 403 to every request). Cloudflare uses its own geolocation, so an address near a border can resolve to a different country. |
| `proto` | `caddy` | HTTP/3 → Caddy serves HTTP/3 (enabled by default). |
| `ratelimit` | `caddy-waf` | Per-IP rate limit (20 req / 10s) on exactly that path → caddy-waf rate_limit, answering 429. Each edge node counts on its own. |
| `ratelimit` | `caddy-waf` | Per-IP rate limit (20 req / 60s) on exactly that path → caddy-waf rate_limit, answering 429. Each edge node counts on its own. |
| `redirect` | `caddy` | Always Use HTTPS → Caddy global HTTP→HTTPS redirect (built in). |
| `redirect` | `caddy` | Page Rule Always Use HTTPS → Caddy HTTP→HTTPS redirect for the matched pattern. |
| `redirect` | `caddy` | Single Redirect with a static target → Caddy redir to https://www.conformance.example (301, with the request query string), before the WAF as on Cloudflare. |
| `redirect` | `caddy` | Single Redirect with a static target → Caddy redir to https://www.example.com (301), before the WAF as on Cloudflare. |
| `tls` | `caddy` | HSTS → Strict-Transport-Security header (max-age=31536000, includeSubDomains=true, preload=false). |
| `tls` | `caddy` | Minimum TLS 1.2 → Caddy tls protocols floor. |
| `tls` | `caddy` | SSL Full → Caddy terminates TLS and forwards over HTTPS without verifying the origin cert. |
| `tls` | `certmate` | Wildcard edge cert → CertMate issues via DNS-01 through PowerDNS (Caddy's native ACME is HTTP-01 only and cannot do wildcards). |
| `transform` | `caddy` | Global header transform → Caddy header directive (add/set/remove request or response headers). |
| `transform` | `caddy` | Static URL rewrite → Caddy rewrite directive (matcher-guarded when path-scoped). |
| `ua-block` | `caddy-waf` | User-Agent block → caddy-waf rule matching HEADERS:User-Agent. |
| `waf-custom` | `caddy-waf` | PARTIAL: ASN block → caddy-waf block_asns, looked up in the MaxMind GeoLite2 ASN database the edge must provide (without it caddy-waf answers 403 to every request). Cloudflare uses its own routing data, so a recently moved prefix can resolve to a different ASN. |
| `waf-custom` | `caddy-waf` | PARTIAL: Country block → caddy-waf block_countries, looked up in the MaxMind GeoLite2 Country database the edge must provide (without it caddy-waf answers 403 to every request). Cloudflare uses its own geolocation, so an address near a border can resolve to a different country. |
| `waf-custom` | `caddy-waf` | http.user_agent eq → caddy-waf rule on HEADERS:User-Agent, case-sensitive, matching the whole value. |
| `waf-managed` | `caddy-waf` | PARTIAL: Cloudflare managed ruleset → caddy-waf OWASP CRS import. OWASP CRS is not byte-identical to Cloudflare's proprietary set; coverage is comparable, not equal. |

## ASK: one bounded yes/no, then AUTO

| Feature | Target | The decision |
|---|---|---|
| `dns` | `powerdns` | Proxied (orange-cloud) record hides the true origin behind Cloudflare; the new edge needs the real backend address. |
| `dnssec` | `powerdns` | DNSSEC is active. PowerDNS can sign the zone, but the DS record at the registrar must be replaced during cutover or resolution breaks. |
| `ip-access` | `caddy-waf` | Challenge modes have no faithful caddy-waf equivalent (there is no interactive challenge). Treating as a hard block changes behavior for legitimate users. |
| `tls` | `caddy` | SSL Flexible means Cloudflare→origin is plaintext HTTP. That is insecure and often reflects an origin with no TLS. Confirm the intended origin scheme. |
| `tls` | `caddy` | SSL Full (strict) verifies the origin certificate, but a Cloudflare Origin CA cert is trusted only by Cloudflare: a self-hosted Caddy edge cannot verify it. Reproduce the verified edge→origin link with a replacement origin cert, or accept an encrypted-but-unverified link (a downgrade from strict). |
| `ua-block` | `caddy-waf` | User-Agent challenge has no faithful caddy-waf equivalent (no interactive challenge); a hard block would change behavior for real users. |

## MANUAL: surfaced, never guessed

| Feature | Why it can't be mapped faithfully |
|---|---|
| `cache` | Cache rule is not reproduced. The new edge caches nothing: flareover generates no cache, because a zone-wide cache stores HTML and can serve one user's logged-in page to another. If the origin needs one, add it by hand, scoped to static paths (the Caddy build carries the souin module). |
| `cache` | Cloudflare caches proxied traffic at the edge (cache level: aggressive; by default static file extensions, never HTML). The new edge caches nothing: flareover generates no cache, because a zone-wide cache stores HTML and can serve one user's logged-in page to another. If the origin needs one, add it by hand, scoped to static paths (the Caddy build carries the souin module). |
| `cache` | Page Rule cache settings (cache_level, edge_cache_ttl, browser_cache_ttl) are not reproduced. The new edge caches nothing: flareover generates no cache, because a zone-wide cache stores HTML and can serve one user's logged-in page to another. If the origin needs one, add it by hand, scoped to static paths (the Caddy build carries the souin module). |
| `config-rule` | Config Rule (Caddy-mappable once a Config-Rule generator exists: automatic_https_rewrites; provider-only edge features with no supported equivalent yet: email_obfuscation). |
| `email` | Cloudflare Email Routing (3 rules) requires standing up mail-forwarding infrastructure; not deterministically mappable. |
| `r2` | R2 bucket: prepare generates nothing for it. Run `flareover storage --extract-r2` to classify the bucket and generate the bucket and data-copy scripts; application code that binds to R2 must be repointed by hand. |
| `redirect` | Page Rule pattern "*conformance.example/old/*" is not scoped to one proxied host of this zone; recreate it by hand. |
| `redirect` | Page Rule pattern "http://example.com/old/*" is limited to one scheme; the generated site serves both, so recreate it by hand. |
| `redirect` | Redirect target is built from request fields by a Cloudflare expression; flareover generates no redirect for it. Recreate it by hand as a Caddy redir with placeholders ({host}, {uri}, {path}, {query}). |
| `scrape-shield` | Provider-only edge feature: no supported equivalent yet; it is not carried over. Replicate it at the origin/app if you need it. |
| `snippet` | Snippet is arbitrary edge code (like a small Worker): no deterministic config mapping; port by hand. |
| `transform` | Automatic HTTPS Rewrites rewrites http:// asset links in response bodies; Caddy's default build has no equivalent (it would need a response-body replace plugin): reproduce it at the origin/app. |
| `waf-custom` | Cloudflare challenge on a compound/non-standard expression: caddy-waf cannot challenge, and the match can't be reproduced even as a hard block: handle by hand. |
| `waf-custom` | Custom firewall rule uses a compound or non-standard Cloudflare expression with no faithful caddy-waf translation: reproduce the intent by hand (compose caddy-waf conditions). |
| `worker` | Worker "api-router" is arbitrary edge code; it has no deterministic config mapping and must be ported by hand (e.g. to an app service or edge function). |

## Deliberately out of scope

Two things have **no faithful deterministic mapping** and are excluded on purpose, surfaced honestly, never faked:

- **Geographic traffic steering**: routing users to different origins by region (a paid load-balancing feature, distinct from country *blocking*, which **is** supported).
- **Edge caching**: flareover generates no cache. A zone-wide cache stores HTML and can serve one user's logged-in page to another, so every Cloudflare cache setting is MANUAL: add a cache by hand, scoped to static paths.

On rate limiting: caddy-waf has one `rate_limit` block per edge, so only per-IP rules that share one threshold and are zone-wide or on an exact path map. Each edge node counts on its own, as each Cloudflare data center does: Cloudflare has no global rate-limiting counter either.
