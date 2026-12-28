---
title: "CLI Reference"
description: "Every flareover command, flag and exit code: extract, assess, resolve, prepare, provision, present, execute, guard, storage and more."
---

```
flareover <phase> [args]
flareover version
```

Every phase prints the usage text with `-h` or `--help` (exit `0`).

All credentials are read from **environment variables**, never passed on the command line. See [Security](/docs/security/) for the full list.

## Phases

### `zones`
List every zone the token can see (an account-scoped read-only token can migrate any or all of them). Needs `CLOUDFLARE_API_TOKEN`.

### `extract <domain|zone-id>`
Read a live zone (read-only API) into a snapshot JSON on stdout. Needs `CLOUDFLARE_API_TOKEN`.
```bash
flareover extract example.com > zone.snapshot.json
```

Set `CLOUDFLARE_ACCOUNT_ID` too: without it the account-scoped surfaces (R2
buckets and **Cloudflare Access apps**) are not read at all, and an unread
Access surface is what would let a login-protected host be generated as a
public one.

**Exit codes:** `0` = every surface read · `10` = **partial capture**: one or
more surfaces could not be read. The snapshot is still written and records each
gap, and every gap becomes a MANUAL item in `assess` — the non-zero code is so a
shell chain stops here rather than two commands later.

### `assess <snapshot.json>`
Classify a snapshot into an honest AUTO/ASK/MANUAL coverage report.

| Flag | Effect |
|------|--------|
| `--md` | Emit the report as Markdown (a migration-report fragment) |
| `--json` | Emit the raw findings as JSON |
| `--html` | Emit a self-contained, shareable HTML report |

**Exit codes:** `0` = all AUTO · `11` = has ASK items · `10` = has MANUAL items. (Useful as a CI gate.)

### `resolve <snapshot.json>`
Walk the ASK questions into a `decisions.lock`. Interactive on a TTY: an answer that is
not one of the listed options is asked again, never written. The lock is written even when
a question is left open (an origin has no default); `resolve` then lists the open ones and
exits `11`.

| Flag | Effect |
|------|--------|
| `--decisions <file>` | Write the lock to this file (default: stdout) |
| `--defaults` | Accept the safe default for every ASK |
| `--merge <file>` | Layer answers onto an existing lock |

### `cost <snapshot.json>`
Estimate managed-edge tier/add-on cost vs a flat EU sovereign stack.

| Flag | Effect |
|------|--------|
| `--vps <eur/mo>` | Override the assumed EU VPS monthly price |

### `prepare <snapshot.json>`
Generate the target-stack artifacts (Caddyfile, caddy-waf rules, PowerDNS zone, …) for the AUTO + answered-ASK surface, **plus a `MIGRATION.md`** report.

| Flag | Effect |
|------|--------|
| `--decisions <file>` | JSON map of ASK question id → answer (`decisions.lock`) |
| `--edge-ip <ip>` | Public IPv4 of the new Caddy edge (proxied records repoint here) |
| `--edge-ip6 <ip>` | Public IPv6 of the edge: every proxied host also gets an `AAAA` here. Without it the hosts are published over IPv4 only, and `prepare` says so |
| `--ca <name>` | Default cert CA: `letsencrypt` (default) \| `actalis` (EU CA: one certificate per host, no wildcard; a proxied `*.<zone>` host is refused with exit 2) |
| `--origin-ca <path>` | PEM CA that Caddy trusts to verify the origin when SSL was **Full (strict)** and you answered `origin-verify=verify` with a private replacement origin cert (→ `tls_trusted_ca_certs`). Omit if the replacement origin cert is publicly trusted. |
| `--stack <id>` | Target stack profile (default: `caddy`) |
| `--dns <id>` | Authoritative DNS target: see [DNS Targets](/docs/dns-targets/) |
| `--out <dir>` | Write artifacts under `<dir>` (default: stdout preview) |
| `--egress-deny` | Outbound shield (secure-proxy-manager): deny egress by default |
| `--egress-allow a,b` | Destinations the shield allows: IP addresses, CIDRs or domain names (no wildcard); anything else is exit `2` |
| `--egress-ssl-bump` | TLS inspection in the shield: installs a MITM CA on clients, a legal and privacy decision |
| `--validate` | Parse the generated Caddyfile with `caddy adapt` and lint the zone. Needs the caddy-waf build of Caddy on `PATH`; a stock Caddy cannot parse the `waf` directive, so the Caddyfile check is reported as skipped. Certificates and GeoIP databases are not loaded |
| `--mesh-edge [name=]<host:port>` | WireGuard tunnel to keep an existing origin unchanged; repeat for an HA edge front |
| `--edge-provider <key>` | Emit a cloud-init to boot each edge on that provider (requires `--mesh-edge`) |
| `--rotate-mesh-keys` | Mint **new** WireGuard keys instead of reusing the ones already under `<out>/mesh`. See below. |

**Mesh keys are reused, not regenerated.** On the first `prepare --mesh-edge …` a fresh
X25519 keypair is generated per peer. Every run after that reads the existing
`<out>/mesh/*.wg0.conf` back and keeps those keys, so re-running is byte-identical and
cannot invalidate a tunnel you have already deployed. `--rotate-mesh-keys` opts into new
key material: the old keys are replaced, and **both** ends of the mesh (every edge *and*
the origin) must be redeployed together or the tunnel stops authenticating.

**Exit codes:** `0` = nothing left open · `11` = an ASK has no answer in `--decisions`
(its default was used) · `10` = MANUAL items remain · `2` = an answer in `--decisions` is
not one of its question's options. An answered ASK is settled and does not hold the code
up. The artifacts are written in every case except `2`, and the preview (no `--out`)
ends on the same codes. `prepare` lists on stderr each MANUAL item, or each unanswered
question with its id and default, so you can see what is still open.

### `provision …`
Stand the target up via APIs (DNS zone + DNSSEC, CertMate DNS-01 certs).

| Flag | Effect |
|------|--------|
| `--snapshot <file>` / `--decisions <file>` | Inputs |
| `--edge-ip <ip>` | The edge IPv4 proxied records point at |
| `--edge-ip6 <ip>` | The edge IPv6: an `AAAA` beside each of those records |
| `--pdns-url <url>` | Self-hosted PowerDNS API (auth: `PDNS_API_KEY` env) |
| `--dns <id>` | Managed DNS target instead of PowerDNS: see [DNS Targets](/docs/dns-targets/) |
| `--nameservers a,b` | The zone's apex NS (and SOA primary), to publish at the registrar. Required with `--dns powerdns`: host names, not IP addresses |
| `--certmate-url <url>` | CertMate API (auth: `CERTMATE_TOKEN` env) |
| `--certmate-dns <provider>` | DNS provider CertMate solves DNS-01 against (pre-cutover, use the source) |
| `--ca <name>` | `letsencrypt` \| `actalis` (no wildcard, as for `prepare`; needs EAB on the CertMate CA account) |
| `--cert-out <dir>` | Also download each certificate to `<dir>/<name>/fullchain.pem` and `privkey.pem` (0600), the layout the Caddyfile reads, for an edge that does not share CertMate's volume |

provision creates and replaces records; it never deletes one. On PowerDNS it then reads the live zone and lists, as `name TYPE`, every rrset the snapshot does not have (a record removed at the source since the last run, or one added on the target by hand), and leaves them answering: remove them yourself. SOA, the DNSSEC types and `_acme-challenge` names are not listed. The managed backends cannot list their records yet, and provision says so. Neither case changes the exit code.

### `present …`
Parity gate: probe the live edge vs the staged edge (`--after-addr <host:port>`) and diff status / redirects / headers / body. **Exit `12`** on a HARD divergence.

| Flag | Effect |
|------|--------|
| `--snapshot <file>` / `--decisions <file>` | Inputs |
| `--after-addr <host:port>` | The staged edge (required) |
| `--before-scheme <s>` | Scheme for the live edge (default `https`) |
| `--after-scheme <s>` | Scheme for the staged edge (default `https`) |
| `--insecure-after` | Skip TLS verification of the staged edge (an internal CA) |

`execute` takes the same flags.

### `execute …`
Orchestrate the phases live up to the gated cutover. The DNS flip stays your explicit step. **Exit `12`** if the parity gate blocks the cutover.

| Flag | Effect |
|------|--------|
| `--accept-manual` | Proceed even though the report contains MANUAL items |

**MANUAL items stop this verb.** A MANUAL verdict means the generated stack does not
reproduce that control — a Zero-Trust Access policy, a Worker, a custom cipher suite.
`execute` prints the list and exits `10` rather than authorising a cutover while one is
outstanding. `--accept-manual` says you have read the list and are proceeding anyway.

### `storage <buckets.json>`
Migrate object storage (R2/S3) → self-hosted Garage (default), an existing MinIO, or managed EU S3. The generated `provision.sh` uses the AWS CLI v2 (plus the Garage CLI for Garage). See [Object Storage](/docs/object-storage/).

| Flag | Effect |
|------|--------|
| `--dest <id>` | `garage` (default) \| `minio` \| `scaleway` \| `ovh` \| `contabo` \| `aruba` |
| `--region <r>` | Provider region (EU-scoped) |
| `--minio-endpoint <url>` | S3 endpoint for any destination (required for `--dest aruba`; the self-hosted Garage or MinIO endpoint). The name is historical |
| `--minio-alias <name>` | rclone remote name for the destination |
| `--extract-r2` / `--extract-s3` | Extract buckets from R2 / S3 first |
| `--s3-endpoint <url>` / `--s3-region <r>` | The source S3 for `--extract-s3` (keys: `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` env) |

### `doctor …`
Read-only pre-flight: is every target reachable, authorized, and configured? GO/NO-GO before you provision (exit `0` only when ready).

| Flag | Effect |
|------|--------|
| `--pdns-url <url>` | Probe the PowerDNS API + auth (`PDNS_API_KEY` env) |
| `--certmate-url <url>` | Probe CertMate: health, the `CERTMATE_TOKEN` (env) is accepted, the DNS provider has a configured account, the CA has a contact email (and EAB for Actalis) |
| `--certmate-dns <provider>` | The DNS provider `provision --certmate-dns` will use (default `powerdns`) |
| `--certmate-account <id>` | The account `provision --certmate-account` will use (default: any configured one) |
| `--ca <ca>` | The CA `provision --ca` will use (default `letsencrypt`) |
| `--minio-endpoint <url>` | Probe object storage (S3) reachability, for any S3 endpoint |
| `--spm-url <url>` | Probe secure-proxy-manager `/api/ready` (web UI or API URL), and with `SPM_TOKEN` (env) that the token has the write scope `setup-egress.sh` needs |
| `--check-caddy` | Check the local Caddy build (caddy-waf + souin present) |

### `guard --url <url> …`
Failguards watchdog: health-watch + rollback/failover trigger.

| Flag | Effect |
|------|--------|
| `--on-unhealthy "<cmd>"` | Rollback / failover command to run once the threshold is reached |
| `--expect-status <code>` | HTTP status that counts as healthy (default `200`) |
| `--interval <dur>` | Poll interval (e.g. `30s`, `2m`; default `30s`) |
| `--fails <n>` | Consecutive failures before the trigger fires (default `3`) |
| `--once` | Run a single check and exit — the CI health gate |
| `--keep-watching` | Keep watching after the trigger fires, instead of exiting |
| `--log-json` | Emit one JSON record per event instead of human output |

**This is the only long-running verb, and the only one nobody is watching.** Three
things follow from that.

*Timestamps are RFC3339 and every line names the URL*, so a redirected guard log
can be correlated, and two guards watching two zones are distinguishable. `--log-json`
emits one object per event (`time`, `event`, `url`, `healthy`, `consecutive_fails`,
`threshold`, and `reason` when unhealthy) for shipping to a log system.

*The watch always emits a closing `watch-ended` record.* Without one, a guard that
died and a guard that is quietly healthy produce the same absent output.

*The trigger runs in its own process group.* A `Ctrl-C` aimed at the watchdog would
otherwise also hit a rollback already in flight — interrupting a DNS write halfway,
which is exactly what the failguard exists to prevent. Stopping the watch now lets
the rollback finish.

Malformed numeric flags are refused with exit `2` rather than silently falling back
to the default. A typo in `--expect-status` used to leave `200` in place, so the
guard reported a healthy `301` site as failing and ran the rollback against it.

### `providers`
List EU edge providers with their honest sovereignty tier (EU-owned vs US-operator/EU-region). Use a key with `prepare --edge-provider <key>`. See [Sovereignty Tiers](/docs/sovereignty-tiers/).

### `version`
Print the build version.

## Exit-code summary

| Code | Where | Meaning |
|------|-------|---------|
| `0` | all | Success / clean |
| `1` | all | Runtime error |
| `2` | all | Usage / bad arguments. From `prepare`, `provision` and `storage` also: an answer in `--decisions` that is not one of its question's options (`"Yes"` for `yes`/`no`). |
| `10` | `extract`, `assess`, `prepare`, `storage`, `execute` | MANUAL items present. From `extract` it means the capture is **partial**: one or more surfaces could not be read, and each becomes a MANUAL item downstream. `prepare` still writes its artifacts; `execute` refuses to proceed without `--accept-manual`. |
| `11` | `assess`, `resolve`, `prepare`, `storage`, `provision`, `present`, `execute` | ASK items without an answer (no MANUAL). `assess` takes no answers, so any ASK gives 11 there; `resolve` gives 11 when it wrote a lock that still leaves a question open; `prepare` and `storage` count only the questions `--decisions` leaves open, and list them. `provision`, `present` and `execute` refuse before doing anything while one is open: an unanswered origin is a host with no site and no DNS record. |
| `12` | `present`, `execute` | Parity divergence / cutover blocked |
| `20` | `guard` | The failguard fired: the rollback / failover trigger ran |
