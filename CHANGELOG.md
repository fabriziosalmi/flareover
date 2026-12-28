# Changelog

Notable changes per release, written for somebody upgrading. The generated
release notes list every commit; this lists what you have to do about them.

flareover is pre-1.0: a minor version may change an exit code or raise the Go
floor, and this file says so when it does. Nothing changes the meaning of an
existing flag without a deprecation first.

## Unreleased

### Security

- Built with Go 1.26.12, which fixes GO-2026-7049, GO-2026-7051 and
  GO-2026-7052 in `net/http`; 1.26.11 had fixed GO-2026-6859.
- **`deploy/`: CertMate now enforces its API token.** The compose passed the
  token as `CERTMATE_BEARER_TOKEN`, a name CertMate never reads, so its API,
  settings included, answered without authentication on `127.0.0.1:8000` and
  on the internal network. It now passes `API_BEARER_TOKEN`, and the image is
  pinned by digest. If you run the `deploy/` stack, pull this change and
  recreate the container: `docker compose up -d certmate`. Your `.env` does not
  change.
- **The generated Caddyfile no longer caches.** Any cache signal (cache level
  aggressive, a cache Page Rule, a Cache Rule) turned on one souin cache for
  the whole zone. It stored HTML, and in the pinned build it served a page
  fetched with a session cookie or an `Authorization` header to anonymous
  visitors. Every cache setting is now MANUAL, and so is the edge cache itself
  for any zone with proxied hosts, since Cloudflare caches static files by
  default. If you deployed a Caddyfile with a `cache` directive, regenerate it
  or remove the directive. `prepare` now exits 10 for any zone with proxied
  hosts, because that MANUAL item is always there.

### The edge Caddy is built with caddy-waf v0.4.20

`deploy/Dockerfile.caddy` and the build line flareover prints pin caddy-waf
v0.4.20 instead of v0.4.19. For a generated edge this means: a country or ASN
rule whose GeoIP database is missing now stops Caddy from starting, where
v0.4.19 started and answered 403 to every request (the cloud-init already
checks the databases before it starts Caddy); WebSockets and server-sent
events work behind the WAF; and the WAF's GeoIP cache is bounded.

### Fixed: provision no longer publishes a zone without the hosts whose origin is unanswered

Measured on PowerDNS 4.9.17 with the Quick Start's `resolve --defaults`
lock, which leaves the origin questions open (they have no default):
`provision` exited 0 and published `example.com` with MX, NS, SOA and TXT
only, without the A of `example.com` or `www`. At NS cutover the site would
have stopped resolving. Now:

- `provision`, `present` and `execute` refuse with exit 11 while an ASK has
  no answer, before any request, and list the open questions. Measured:
  exit 11, zone not created; with every answer, exit 0 and both A records.
- `prepare` lists the open questions beside the MANUAL items (exit 10
  printed only the MANUAL list) and says that a host without an origin gets
  no site and no DNS record.
- The Quick Start, the Hetzner Terraform README and the keep-your-origin page
  ran `present` with a positional snapshot or without `--snapshot`: exit 2.
  They now pass `--snapshot` and `--decisions`.

If you script `provision`, answer every question first: `resolve` on a
terminal, or the answers added to the lock.

### Fixed: MIGRATION.md says what prepare's exit code says

Measured on the example fixture with every ASK answered: `prepare` exited
10 (MANUAL only), while MIGRATION.md said "6 need one decision" and listed
them as required, with their defaults instead of the answers. It counted
the 3 PARTIAL findings as "migrated 1:1", and its provision command lacked
`--nameservers`, without which provision now exits 2. MIGRATION.md now
counts PARTIAL apart, lists answered ASKs under "Decisions taken" with the
answer, lists under "Decisions required" only those whose default was used
(the same rule as the exit code), and prints a provision command with
`--edge-ip` and `--nameservers`.

### Fixed: every phase answers --help, and the help lists every flag

`flareover <phase> --help` printed "unknown flag" and exited 2 on every
phase (`doctor` said "--help needs a value"). `-h` and `--help` now print
the usage text and exit 0. The text lists every flag the phases parse: it
lacked the provision, present, execute, storage, resolve and egress flags,
and still offered the retired `--dns hetzner`. A test reads the parsers and
fails on a flag the help does not list.

### The edge runs Caddy under systemd

- The edge cloud-init started Caddy with `caddy start`, which nothing brings
  back: measured in a systemd container, the edge answered `308` before a
  restart and nothing after it. Caddy now runs from `caddy.service` as the
  `caddy` user with only `CAP_NET_BIND_SERVICE` and `CAP_DAC_READ_SEARCH`, and
  restarts on failure. `flareover-caddy-reload.timer` forces a daily reload,
  so a renewed certificate is served. Measured: active after the restart,
  `308`, a root-owned 0600 key read, and the renewed certificate's serial
  served after the reload unit (the old one until then). On an edge already
  running, copy the three units from a regenerated cloud-init to
  `/etc/systemd/system/`, stop the `caddy start` process (`caddy stop`), then
  run `systemctl daemon-reload && systemctl enable --now caddy.service flareover-caddy-reload.timer`.

### The edge cloud-init writes the WAF files and starts Caddy only when it can

- The cloud-init wrote only the Caddyfile and `wg0.conf`. On first boot
  `caddy validate` failed parsing the waf block, because `/etc/caddy/waf` did
  not exist, and Caddy never started. It now writes the generated
  `rules.json` and `ip_blacklist.txt` to `/etc/caddy/waf` and creates the
  `certs` and `geoip` folders. The last step starts Caddy only when the GeoIP
  databases the Caddyfile names are present (without them caddy-waf answers
  403 to every request, which `caddy validate` does not catch) and
  `caddy validate` passes, which needs the certificates. Otherwise it prints
  what to copy in and fails, so `cloud-init status` reports an error.
  Measured by applying the generated files and the last boot step in the
  Caddy v2.11.9 + caddy-waf v0.4.19 image: before, exit 1 on the waf folder;
  after, exit 1 naming the GeoIP databases, then the certificate; with both
  in place Caddy starts and answers `308` to `https://www.example.com/`.

### `resolve` exits 11 while a question is still open

- `resolve --defaults` exited 0 with the origins of the proxied hosts still
  unanswered, so `resolve && provision` went on to a refusal. It now writes
  the lock as before, lists every open question and exits 11, like
  `prepare`. Measured on the example snapshot: 4 resolved, 2 open, exit 11
  (was 0). A script that treats any non-zero exit from `resolve` as an error
  now stops there; answer the origins in the lock first.

### `prepare --validate` parses the Caddyfile instead of failing it

- With the caddy-waf build on `PATH`, `--validate` ran `caddy validate`, which
  failed every correct Caddyfile away from the edge: caddy-waf opens
  `/etc/caddy/waf/ip_blacklist.txt` while it parses, and caddy then loads the
  certificates. Without the module it ran `caddy fmt`, which exits 1 on the
  correct Caddyfile and on a broken one alike, so it also failed. Measured
  with Caddy v2.11.9: both builds gave exit 1 on the example. `--validate` now
  runs `caddy adapt` on a copy whose `/etc/caddy/` paths point into a
  temporary folder: with the caddy-waf build the example passes, and a
  Caddyfile with a missing brace fails. Without the module the check is
  reported as skipped. Certificates and GeoIP databases are not checked.

### A closed console pipe no longer kills a phase between two files

- `prepare ... 2>&1 | head` died of SIGPIPE after writing the Caddyfile: it
  exited 141 with 1 of 5 artifacts in `--out`, next to whatever an earlier
  run had left there. flareover now ignores SIGPIPE, so a phase whose reader
  goes away writes every file and exits with its verdict. Measured on the
  example snapshot: 5 of 5 files, exit 10.

### provision names the records the snapshot no longer has

- provision never deletes a record, so one removed at the source kept
  answering on the target with nothing to say so. On PowerDNS, provision now
  reads the live zone after writing it and lists every rrset the snapshot does
  not have, leaving them in place for you to remove. SOA, the DNSSEC types and
  `_acme-challenge` names are not listed. The other backends print that they
  cannot list their records. The exit code does not change. Measured on
  PowerDNS 4.9.17: with `www` removed from the snapshot, the second run listed
  `www.example.com. A`, which still answered, and exited 0.

### Docs: what provision does and does not do to a zone

- No provisioner deletes a record removed from the snapshot; the code
  comments that said PowerDNS and Scaleway "fully reconcile" the zone were
  wrong. Leaseweb replaces an rrset by deleting it first, so it is not
  idempotent for that moment.
- PowerDNS and Scaleway create a missing zone; the page said flareover never
  does.
- CertMate answers PowerDNS DNS-01 with its own hook through certbot's
  `manual` plugin, not with RFC 2136. `deploy-smoke.yml` checked for the RFC
  2136 plugin; it now checks the hook and the `manual` plugin (measured on
  the pinned v2.61.1 image: both present, and the check fails without the
  hook).

### Fixed: header transforms send the literal value, or are MANUAL

Measured in a new conformance case on the pinned Caddy: 3 of 7 rows diverged
from Cloudflare before this change, none after.

- Caddy expands placeholders in a header value at request time. A static
  value `{env.HOME}` was sent to every visitor as `/root`, the edge's
  environment variable; `{host}` as the request host. Values are now written
  with Caddy's escapes, so the literal is sent, as Cloudflare does.
- A header set from a Cloudflare expression (`ip.src`, a request field) was
  reported AUTO and written with an empty value: the origin got an empty
  `X-Client-IP` instead of the client address. It is MANUAL, with the whole
  rule, and so is a value with a backslash (the old rendering doubled it:
  `a\b` was sent as `a\\b`), an `add` on a request header (Cloudflare has
  set and remove only) and a name that is not an HTTP token.
- A static URL rewrite whose path or query holds a brace, a quote, a
  backslash or whitespace is MANUAL instead of written as a broken token.

If you deployed a Caddyfile with header transforms, regenerate it.

### Fixed: redirects answer what Cloudflare answers

Measured in a new conformance case on the pinned Caddy: 7 of 11 rows
diverged from Cloudflare before this change, none after.

- A Single Redirect with a static target sent the request path and query
  along (`https://new.example.net//a/b?x=1`). Cloudflare uses the target as a
  literal `Location`; the query string is added only with
  `preserve_query_string`, and the default status is 301, not 302.
- Single Redirects now run before the WAF (`order redir before waf`), as
  Cloudflare runs them before custom rules and rate limiting. Before, a
  request the WAF blocks got a 403 where Cloudflare redirects.
- A Single Redirect matching anything but `http.host eq "<host>"` (a path,
  a compound expression) was reported AUTO and generated nothing. It is
  MANUAL, and so is one on a host that is not proxied, a second one on the
  same host, and one whose target is not an absolute URL.
- A Page Rule forward without `$1` on `/*` appended the path; its
  destination is fixed. A trailing wildcard may include the query string
  and `$1` now carries it.
- A Page Rule pattern with a wildcard in the host (`*example.com/old/*`)
  was reported AUTO and generated nothing; one limited to a scheme
  (`http://...`) was generated for HTTPS as well. Both are MANUAL, and so is
  a forward that another Page Rule of the same or a higher priority may
  shadow: Cloudflare applies only the highest-priority match.
- A redirect target is checked before it reaches the Caddyfile. Caddy
  expands placeholders in it at request time: measured, a target holding
  `{env.NAME}` put that environment variable of the Caddy process in the
  `Location` header. Such a target is now MANUAL, and `Plan.Validate`
  refuses it in a hand-edited plan.

If you deployed a Caddyfile with redirects, regenerate it.

### Fixed: Always Use HTTPS off is a question, not a silent redirect

With Always Use HTTPS off, Cloudflare serves plain HTTP. flareover reported
nothing, and Caddy redirected every HTTP request to HTTPS (308) on its own,
because every generated site has a certificate. It is now an ASK,
`plain-http`:

- `redirect` (the default, as for the TLS floor) keeps the redirect, now
  stated.
- `serve` adds an `http://<host>` block with the same handlers, without
  `tls` (Caddy refuses it on a plain-HTTP listener) and without HSTS (RFC
  6797 7.2). A Page Rule `always_use_https` on a path keeps redirecting that
  path; one on the whole host keeps the host HTTPS-only.

Measured in the conformance suite on the pinned Caddy, two new cases: with
`serve`, `http://` 200, `http://.../admin/x` (Page Rule) 308, `https://` 200;
with `redirect`, `http://` 308, `https://` 200.

### Fixed: proxied hosts no longer lose IPv6 without a word

Behind Cloudflare a proxied host answers over IPv6 too (Cloudflare's IPv6
compatibility is on by default). flareover published only an A to the edge,
for proxied AAAA records as well, and said nothing. Now:

- `prepare` and `provision` take `--edge-ip6 <addr>`: each proxied host also
  gets an AAAA to the edge. Measured on PowerDNS 4.9.17: both hosts answer
  AAAA `2001:db8::10`, `check-zone` 0 errors.
- Without it, both print that the proxied hosts are published over IPv4
  only.
- `--edge-ip6` must be an IPv6 address: an IPv4, a zoned (`fe80::1%en0`) or
  an IPv4-mapped address is refused with exit 2.

### Fixed: record types flareover does not render are MANUAL, not copied

Every DNS type other than A, AAAA, CNAME, NS, MX, SRV, TXT and CAA was AUTO
and copied as Cloudflare's content, which no generator renders on purpose.
Measured on PowerDNS 4.9.17 with the old zone file: a PTR to
`host.types.test` was served as `host.types.test.types.test.` (no trailing
dot), and a URI line without its priority (Cloudflare keeps a URI priority in
a separate field) made `load-zone` refuse the whole zone. Those types (PTR,
URI, HTTPS, SVCB, LOC and any other) are now MANUAL and left out; the eight
mapped types are unchanged.

### Fixed: provision --dns powerdns refuses to create a zone without nameservers

Without `--nameservers`, `provision` created the PowerDNS zone with no apex NS
and the SOA `a.misconfigured.dns.server.invalid`, printed a check mark and
exited 0 (measured on PowerDNS 4.9.17: `check-zone` "No NS record at zone
apex"). It now exits 2 before anything is sent, as it does for an IP address
or a single-label name. With `ns1.example.net,ns2.example.net` the zone passes
`check-zone` with 0 errors.

### Fixed: a CNAME at the zone apex no longer takes over the apex

Cloudflare accepts a grey-clouded CNAME at the apex and flattens it into the
target's addresses. flareover classified it AUTO and copied it into the zone.
Measured on PowerDNS 4.9.17:

- zone file (`prepare`, then `pdnsutil load-zone`): loaded, `check-zone`
  reported "CNAME cname.test found, but other records with same label
  exist", and the server answered the apex MX, TXT, NS and A queries with
  the CNAME, so mail and SPF for the zone stopped resolving;
- API (`provision`): the zone was refused, HTTP 422 "Conflicts with another
  RRset".

It is now MANUAL with the target named, and left out of the zone. The same
zone now loads with 0 errors, answers MX and TXT with their own records, and
`provision` creates it.

### Fixed: --ca actalis asks only for certificates Actalis issues

Actalis issues no wildcard over ACME ("ACME cannot currently be purchased for
Wildcard DV SSL Certificates", guide.actalis.com/faq/SSL/ACME). CertMate
declares this (`supports_wildcard: false`) but does not refuse the request.
flareover still asked for `*.<zone>` plus the apex, and on the conformance
zone `prepare --ca actalis` exited 10 with a Caddyfile that loads
`certs/*.conformance.example/`, a certificate Actalis would not issue.

- A zone whose Cloudflare edge certificate is a wildcard now gets one
  certificate per host with `--ca actalis`, and no extra names (example
  zone: `example.com` and `www.example.com` instead of `*.example.com`).
  Let's Encrypt keeps the single wildcard.
- A zone with a proxied `*.<zone>` host cannot be served without a wildcard:
  `prepare` and `provision` refuse `--ca actalis` with exit 2 and the reason,
  before `provision` touches DNS.
- `--ca Actalis` passed flareover's check, and CertMate rejected it with a 400
  ("'Actalis' is not one of [...]"), after `provision` had built the DNS
  zone. The CA id is now lower-cased before use.

### Fixed: doctor says GO only when provision would get what it needs

Measured against CertMate v2.61.1 and secure-proxy-manager v3.45.4:

- **A wrong `CERTMATE_TOKEN` gave GO.** CertMate refused it with a 401 and
  doctor reported "healthy (token not supplied)". A rejected or missing token
  is now a FAIL.
- **The DNS-provider check could never pass.** It read the credentials from
  `/api/settings`, which returns every one of them as null, configured or not:
  with PowerDNS configured, doctor still warned "no DNS provider". It now asks
  `/api/dns/<provider>/accounts` for the provider provision will use
  (`--certmate-dns`, default `powerdns`, and `--certmate-account`), and a
  provider with no configured account is a FAIL.
- **The CA was never checked.** CertMate refuses to issue without a contact
  email (HTTP 400, "Email not configured"), and Actalis needs EAB credentials.
  doctor now checks both for the CA provision will use (`--ca`).
- **secure-proxy-manager reported "not ready" through its web UI**, because
  `/readyz` exists only on the backend and the UI answers it with the
  dashboard's HTML. doctor now asks `/api/ready`, which both answer, and needs
  `{"status":"ready"}`. With `SPM_TOKEN` set it also checks the token's scope:
  a read token makes `setup-egress.sh` stop on a 403 (measured), so it is a
  FAIL.

### Fixed: an answered ASK no longer holds up the exit code, and every answer is checked

- **`prepare` and `storage` exited 11 with every question answered**, and
  printed nothing about it: they counted the ASK findings in the report, not
  the ones `--decisions` leaves open. They now exit 11 only for an unanswered
  question, and list each one on stderr with its id and the default that was
  used. Measured on a zone with two ASKs: both answered, exit 11 before and 0
  now; one answered, exit 11 with `dnssec-ds-update` named.
- **The preview (`prepare` without `--out`) exited 0** whatever the report
  said. It now ends on the same codes as a written run (10 on the example
  fixture, which has MANUAL items).
- **An answer outside its options was read as the default.** The generators
  compare answers to the exact option strings, so `"dnssec-ds-update": "Yes"`
  meant no: `provision` left the zone unsigned and said nothing. `prepare`,
  `provision` and `storage` now refuse such an answer (exit 2) and name the
  allowed values, and an interactive `resolve` asks again instead of writing
  it to the lock (before, `Yes` and `1.5` were written as typed).
- **Two questions changed nothing.** `redirect-template:*` offered to
  "attempt a Caddy template" for a redirect whose target is built by an
  expression, and `r2-migrate:*` offered to copy an R2 bucket; no generator
  read either answer. With the exit code above, answering them would have
  given exit 0 for something that was never generated, so both are MANUAL
  now: the redirect is recreated by hand, the bucket goes through
  `flareover storage`. A `decisions.lock` that still carries these keys gets
  a warning that they match no question. A test now builds the plan once per
  option of every question kind and fails if the answers build the same plan
  everywhere.

### Fixed: the egress script enforces default-deny and can be re-run

Measured against secure-proxy-manager v3.45.4, the generated
`spm/setup-egress.sh` reported success and changed nothing at the proxy:

- **Default-deny was never applied.** secure-proxy-manager writes the setting
  to a marker file that Squid reads when it reconfigures, and the script never
  asked it to. After the script exited 0, `example.org` still went through the
  proxy (200). The script now calls `POST /api/maintenance/reload-config` last,
  and counts it as done only when the proxy confirms (`"status":"success"`).
  A `pending` answer fails the script.
- **A second run stopped.** An entry already in the allowlist is a 400, which
  `curl -f` turned into an exit. The script now reports an existing entry and
  carries on.
- **An `--egress-allow` entry could run shell commands.** Entries were pasted
  inside single quotes, so an entry with a quote broke out. `prepare` now
  accepts only an IP address, a CIDR or a domain name (exit 2 otherwise), and
  every value in the script is JSON-encoded, then shell-quoted.
- The allowlist is now added before default-deny, so a failure halfway never
  leaves default-deny with a partial list.

The new script, run twice against v3.45.4: both runs exit 0, the allowlisted
`example.com` answers 200 through the proxy, and `example.org` and `1.1.1.1`
answer 403. Regenerate it with `prepare` and run it again. `SPM_TOKEN` must be
an API token with write scope.

### Fixed: DNSSEC on PowerDNS is signed once and reports its failures

Measured on PowerDNS 4.9:

- **Every `provision` run added a signing key.** Two runs left two active CSKs,
  and `provision` asked you to publish six DS records. `provision` now reuses an
  active key and creates one only when the zone has none. Three runs gave the
  same single DS. It matches the DS computed from the DNSKEY PowerDNS serves.
- **SHA-1 DS records were listed.** Only SHA-256 DS records (digest type 2) are
  printed now. RFC 8624 says SHA-1 must not be published.
- **A signing failure was silent.** The error was dropped and `provision`
  exited 0. It now fails the DNS step and exits 1.

If you ran `provision` more than once on a signed zone, it now prints one DS per
key. Keep the key whose DS is at your registrar and remove the others. Read the
ID from the `ID` column:

```sh
docker compose exec powerdns pdnsutil list-keys <zone>
docker compose exec powerdns pdnsutil remove-zone-key <zone> <ID>
```

`remove-zone-key` exits 0 even for an ID that does not exist, so run
`list-keys` again to check.

### Fixed: issued certificates reach Caddy and stay current

No certificate CertMate issued was ever served:

- **The `deploy/` compose mounted the shared volume where CertMate never
  writes.** CertMate keeps certificates in `/app/certificates` and its settings
  in `/app/data`; the compose mounted `/etc/caddy/certs` and `/data`. The
  volume stayed empty, and CertMate's settings lived in the container layer and
  were lost on every recreate.
- **Caddy could not read the keys.** CertMate writes `privkey.pem` as its own
  user with mode 0600, and Caddy ran with `cap_drop: [ALL]` plus
  `NET_BIND_SERVICE` only. Measured: "Permission denied". Caddy now also has
  `DAC_READ_SEARCH`, which grants read access only.
- **A wildcard zone asked for one certificate and read another.** CertMate was
  asked for `*.<zone>` while every site read `/etc/caddy/certs/<host>/`. One
  rule now names the certificate for both. The Caddyfile reads `*.<zone>/` for
  the apex and single-label hosts, and a host two labels deep gets its own
  certificate, because a wildcard covers one label.
- **A renewed certificate was not served.** Caddy loads a certificate file
  once. Measured: after the files were replaced, Caddy kept the old serial
  until `caddy reload --force`. `deploy/flareover-caddy-reload.timer` forces
  that reload daily.
- **A regenerated Caddyfile was not seen.** The compose bind-mounted the
  Caddyfile as a single file. `prepare` replaces it by rename, and such a mount
  keeps showing the old file. The compose now mounts the directory at
  `/etc/caddy/flareover`. The README no longer claims Caddy live-reloads.
- **`provision --cert-out <dir>`** (new) downloads each certificate to
  `<dir>/<name>/`, the layout the Caddyfile reads, for an edge that does not
  share CertMate's volume.

Upgrading a running `deploy/` stack: before recreating CertMate, copy out what
it holds, because those paths were never on a volume:

```sh
docker compose cp certmate:/app/certificates ./certmate-certificates
docker compose cp certmate:/app/data ./certmate-data
```

Then pull and run `docker compose up -d`. Copy both back and give them back to
CertMate's user, because `docker compose cp` keeps your host user as the owner
and CertMate then cannot read them:

```sh
docker compose cp ./certmate-certificates/. certmate:/app/certificates
docker compose cp ./certmate-data/. certmate:/app/data
docker compose exec -T -u 0 certmate chown -R certmate:0 /app/certificates /app/data
```

Then regenerate the Caddyfile with `prepare` and install the reload timer. These
steps were run on a stack started from the previous compose.

### Fixed: TXT records keep their value on every DNS target

Cloudflare stores new TXT content in quotes (`"v=spf1 -all"`). flareover
quoted it again, so the record served `"\"v=spf1 -all\""`, with the quotes
inside the value. SPF, DKIM and DMARC records copied this way are not
recognised by mail servers. Measured on PowerDNS 4.9: `dig TXT` returned the
inner quotes before this change and the plain value after it. OVH and Leaseweb
received the quotes as part of the text.

TXT content is now parsed as Cloudflare's quoted strings, or taken as bare
text for older unquoted records. A text longer than 255 bytes is split into
several strings, as RFC 1035 requires. Bytes
outside printable ASCII are written as `\DDD`. If you migrated a zone with
TXT records, re-run `provision`. On PowerDNS this was measured to replace
the TXT rrsets in place.

### Fixed: the generated Caddyfile now runs in the Caddy it is written for

Until now no test ran the generated Caddyfile in a real Caddy. Run in the
pinned build (Caddy v2.11.9, caddy-waf v0.4.19, souin v1.7.10), it failed in
these ways. Regenerate with `prepare` and redeploy the Caddyfile and
`caddy-waf/`.

- **A zone with an IP allowlist produced a Caddyfile Caddy refuses to start**
  (`unrecognized directive: ip_whitelist_file`). Allowlisted addresses now skip
  the WAF entirely through a `not remote_ip` matcher, which is what a Cloudflare
  allow rule does ("excludes visitors from all security checks"). caddy-waf's
  own whitelist only skipped the IP, country and ASN filters.
  `caddy-waf/ip_whitelist.txt` is no longer generated.
- **A country or ASN block made the WAF answer 403 to every request.**
  caddy-waf takes the GeoLite2 database path as the first argument. flareover
  passed a relative `GeoLite2-Country.mmdb` and no path at all to `block_asns`,
  so the ASN was read as a path. caddy-waf logs "will be disabled" for a
  missing database, but then blocks every request on the failed lookup. The
  Caddyfile now names `/etc/caddy/geoip/GeoLite2-Country.mmdb` and
  `/etc/caddy/geoip/GeoLite2-ASN.mmdb`, and the `prepare` note says the edge
  must provide them. These blocks are now reported as PARTIAL, because MaxMind's
  geolocation is not Cloudflare's.
- **Custom firewall rules matched what Cloudflare does not.**
  - `eq` was a case-insensitive substring test. It is now an exact,
    case-sensitive match, and `contains` is case-sensitive.
  - The path field was matched against the URL including the query string. It
    is now matched against the path only.
  - Method, host, cookie and query rules were matched against every request
    header. They now use the caddy-waf target holding that value.
  - A field with no such target is reported MANUAL instead of being emitted.
  - User Agent Blocking rules match the whole user agent, as Cloudflare
    documents them.
- **Rate limits.**
  - caddy-waf accepts a single `rate_limit` block, so two rules stopped Caddy
    from starting.
  - A rule scoped by anything but a path limited nothing.
  - A `log` or challenge action became a block.
  - Rules now map only when they share one threshold and are zone-wide (`true`)
    or on an exact path. Anything else is MANUAL and says why.
  - The answer to the former "fall back to a per-IP limit" question changed
    nothing, so that question is gone.
- **The edge cloud-init (`prepare --edge-provider`, `terraform/hetzner/`)
  never had a Caddy.**
  - It built the module `github.com/darkweak/souin/caddy`, which does not
    exist, so `xcaddy build` failed on first boot.
  - It now downloads Go 1.27.5 for the machine's architecture and checks
    go.dev's sha256.
  - It builds the same pinned versions as `deploy/Dockerfile.caddy`, which is
    now pinned by digest.
- **A minimum TLS version of 1.0 or 1.1 produced a Caddyfile Caddy refuses to
  load.** Caddy serves only TLS 1.2 and 1.3. Cloudflare's default floor is 1.0,
  so most zones hit this. The setting is now a question, `min-tls-floor`, with
  the options 1.2 (the default) and 1.3. Clients that only speak TLS 1.0 or 1.1
  are refused on the new edge. 1.2 and 1.3 still carry over unchanged.
- **`prepare --blocklists` is deprecated and ignored.** The domain feed was
  wired to caddy-waf's `dns_blacklist_file`, which matches the request's Host
  header, so it blocked nothing inbound. The IP feed URL answers 404, so the
  generated `update-blocklists.sh` failed. The domain feed (about 100 MB) is
  also larger than secure-proxy-manager's import cap, so the egress import
  failed too. The flag still parses and prints a warning; `update-blocklists.sh`
  and the egress feed import are no longer generated. Remove the flag from your
  scripts, and remove the `update-blocklists.sh` timer if you installed one.
- **`--dns hetzner` is no longer supported.** Hetzner retired the DNS Console
  API the backend called: `dns.hetzner.com/api/v1` now answers 301 to the
  Hetzner console. DNS moved to the Hetzner Cloud API, which flareover does not
  map. `prepare` and `provision` refuse `--dns hetzner` (and its aliases) with
  exit 2 and that reason. Pick another `--dns` target. Hetzner Cloud servers as
  an edge are unaffected.

`test/conformance/run.sh` runs the generated config in that build and checks
each response against the Cloudflare semantics the case states. Clients send
from MaxMind test-data addresses, so country and ASN blocks are exercised. It
runs in CI on every change to the generator.

### Dependencies

- Docs site: svgo, which Astro uses, resolves css-select 7.0.0 and css-what
  8.1.0, and through them domutils 4.1.2, instead of css-select 6, css-what 7
  and domutils 3. No Astro release moves svgo off them yet (Astro 7.5.3 still
  takes svgo ^4.1.0, which asks for css-select ^6). This clears the npm audit
  that failed every docs deploy: six domutils advisories (two high) and three
  css-what advisories. The built site is byte-for-byte the same.

## v0.5.1 — 2026-10-31

### Security

- **Binaries are built with Go 1.26.10.** v0.5.0 was built with Go 1.26.9,
  which is affected by GO-2026-6809 (`crypto/x509` did not distrust
  compromised intermediate certificates); flareover reaches it through the
  object-store certificate generation. Upgrade to v0.5.1; nothing else
  changes for users.

### Dependencies

- goreleaser-action 7.3.0; docs site dependencies.

## v0.5.0 — 2026-10-18

### Breaking

- **Object storage migrates to Garage by default, and the generated scripts
  use the AWS CLI instead of `mc`.** MinIO is archived upstream (both
  `minio/minio` and `minio/mc`), the `mc` download answers 410 and
  `quay.io/minio/minio` answers 401, so neither the default destination nor the
  client the scripts depended on can be installed any more. That is also why
  the default changes without a deprecation period: the old one had already
  stopped working.
  - `flareover storage` without `--dest` now targets self-hosted Garage.
    `--dest minio` remains for an existing MinIO server; the managed EU presets
    (`scaleway`, `ovh`, `contabo`, `aruba`) are unchanged.
  - Every generated `provision.sh` needs the AWS CLI v2 (`aws`) instead of
    `mc`. On Garage it also needs the Garage CLI (`GARAGE_CLI`) and `GARAGE_KEY`.
    `--dest contabo` and `--dest aruba` now need `S3_REGION`: their signing
    region is not known here, so it is asked for rather than guessed.
  - On Garage, a versioned source bucket is reported **MANUAL** (Garage does not
    implement S3 versioning), so a snapshot with versioned buckets now exits
    with the MANUAL code on the default destination. Public read stays ASK and,
    on Garage, is served by the web endpoint rather than anonymous S3.
  - If you keep a MinIO server: add `--dest minio` and install `aws`.
- **The deploy stack runs Garage instead of MinIO.** In `.env`, replace
  `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` / `MINIO_IMAGE` with
  `GARAGE_RPC_SECRET` (`openssl rand -hex 32`) / `GARAGE_ADMIN_TOKEN` /
  `GARAGE_IMAGE`, run `./garage-init.sh` once after `docker compose up`, and
  back up the `garage-meta` and `garage-data` volumes instead of `minio-data`.
  Objects already in a `minio-data` volume are not moved for you: copy them
  across with rclone before removing the old volume.

### Changed

- **The toolchain is pinned to `go1.26.9`** (was `go1.26.8`). govulncheck
  reports nine reachable standard-library advisories in 1.26.8 (`crypto/tls`,
  `mime/multipart`, `net/http`; GO-2026-6608 to GO-2026-6617) and none in 1.26.9.
  Building from source picks the new toolchain up automatically; the Go floor
  is unchanged.

- **The release archive ships the hardened-deploy guide as
  `docs/hardened-deploy.md`**, not `docs/deploy-hardened.md`. The guide moved
  into the docs site ([Hardened Proxmox landing zone](https://www.flareover.com/docs/hardened-deploy/)),
  alongside the keep-your-origin walkthrough
  ([Keep your origin](https://www.flareover.com/docs/keep-your-origin/)), which
  was only on GitHub before. A script that reads the old path from an unpacked
  archive needs the new name.

## v0.4.0 — 2026-09-16

### Breaking

- **`extract` now exits `10` on a partial capture.** It previously exited `0`
  whether or not it had read everything, with the unreadable surfaces reported
  only on stderr — which a shell pipeline routinely discards. A chain like
  `flareover extract example.com > zone.json && flareover assess zone.json` now
  stops at the extraction rather than two commands later. The snapshot is still
  written and records each gap. If you want the old behaviour, branch on the
  code: `flareover extract … || [ $? -eq 10 ]`.
- **Go 1.26 is now the floor** (was 1.25), and the toolchain is pinned to
  `go1.26.8` in `go.mod`. This only affects building from source; released
  binaries are unaffected. The move was not cosmetic: `govulncheck` reported
  eighteen reachable standard-library advisories against the toolchain
  previously in use, and none against this one.
- **`--ca` is now validated** against the two values it has always documented
  (`letsencrypt`, `actalis`). A typo used to travel to CertMate as a certificate
  authority name and fail at issuance time; it now fails at parse time with
  exit 2.
- **`--edge-ip` is now validated** as an IPv4 address. A malformed value used to
  become the content of every de-proxied A record.

### Security

- The deploy stack's PowerDNS API **never started**: the compose set
  `PDNS_api_key` / `PDNS_webserver*`, names that image does not read, so
  `provision --pdns-url http://localhost:8081` met a closed port. Fixed, and a
  CI job now asserts the API answers and a zone can be created.
- `PDNS_webserver_allow_from` was `0.0.0.0/0`, held off the internet only by the
  port binding — every container on the internal network could reach the zone's
  control plane. It is now restricted to loopback plus the declared subnet.
- Every deploy service runs with `no-new-privileges` and `cap_drop: ALL`, with
  capabilities added back only where the image's entrypoint needs them.
- **The deploy stack could not pull MinIO at all**: `minio/minio` no longer
  resolves on Docker Hub. `MINIO_IMAGE` now points at `quay.io/minio/minio`,
  where MinIO actually publishes.
- Service images are pinned in `.env` instead of floating on `:latest`. PowerDNS
  moves to 4.9.17; 4.9.9 printed "Security Update Mandatory" on every start.
- `prepare` writes a `mesh/.gitignore` beside the generated WireGuard keys, and
  the docs that tell you to review `./out` in git now say in the same sentence
  that the mesh configs must not be committed.
- The guard no longer echoes your `--on-unhealthy` command into its event
  stream; it emits the program name and a length instead. A rollback hook often
  carries a token, and `--log-json` ships that to a collector.
- `provision` and `doctor` warn when `--pdns-url` or `--certmate-url` is plain
  `http` to a non-local host, because the API key crosses the network in
  cleartext.

### Fixed

- A snapshot written before `schema_version` 2 could not declare an extraction
  gap, so an unread Cloudflare Access surface was indistinguishable from a zone
  with no Access apps — and the plan builder reads that emptiness to decide a
  host needs no identity gate. Such a snapshot is now reported MANUAL.
- A Cloudflare rule scoped to a path containing whitespace rendered as
  `path /a b*`, which Caddy reads as **two** patterns — broader than the rule it
  came from, and classified AUTO. Such a scope now degrades to MANUAL.
- An Access app on a wildcard domain (`*.internal.example.com`) gated nothing,
  because the domain was stored verbatim as a map key.
- Header names reached the Caddyfile through a bare `%s` while their values were
  quoted; they are now validated as RFC 7230 tokens.
- `cost --vps` discarded its parse error, so `--vps 12,50` became 12 and
  `--vps twelve` silently compared against a stack costing nothing.
- A `decisions.lock` key matching no question in the snapshot behaved exactly
  like an unanswered question; it is now reported.
- Object-storage extraction recorded a failed read of a bucket's versioning,
  CORS, lifecycle or policy as the feature being **absent**. Those are now
  recorded as gaps and reported MANUAL. A bucket snapshot loaded from a file is
  also decoded strictly, version-checked and validated, as the zone snapshot
  already was.
- `429` and `5xx` from the Cloudflare API are retried with bounded backoff and
  then named as themselves; the extraction-gap remedy is chosen from the cause
  rather than telling you to widen a token for every failure.
- The Leaseweb provisioner reads an rrset before its delete-then-create
  replacement and restores it if the create fails.
- The guard resolves `bash` (then `sh`) with `LookPath` before it starts
  watching, instead of discovering it missing when the rollback fires.
- Port 53 collides with `systemd-resolved` on most Linux hosts; `DNS_BIND` lets
  the compose stack bind a specific address, and the collision is documented.

### Added

- `deploy/flareover-guard.service`: a supervised guard, with `Restart=always`.
- Backup and restore procedures for the deploy stack, with the volumes
  classified into what cannot be regenerated and what can.
- `govulncheck` in CI and in the release workflow; `make vuln` runs the same
  pinned version.
- `flareover version` reports the commit, whether the tree was dirty, and when.
- `extract` reports how long it took.
- The ten DNS endpoint-override environment variables, and the ceilings the tool
  imposes on itself, are documented in the DNS Targets page.

## v0.3.0

See the [release notes](https://github.com/fabriziosalmi/flareover/releases/tag/v0.3.0).

## v0.2.0

See the [release notes](https://github.com/fabriziosalmi/flareover/releases/tag/v0.2.0).
