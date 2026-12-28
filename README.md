<p align="center"><img src="docs/logo-mark.svg" alt="flareover" width="92" height="92"></p>

<h1 align="center">flareover</h1>

**Move your site off the orange cloud onto your own EU servers, without changing how it behaves.**

[![CI](https://github.com/fabriziosalmi/flareover/actions/workflows/ci.yml/badge.svg)](https://github.com/fabriziosalmi/flareover/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fabriziosalmi/flareover?sort=semver)](https://github.com/fabriziosalmi/flareover/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/fabriziosalmi/flareover)](go.mod)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-flareover.com-ff8a3d)](https://www.flareover.com/docs/)

<p align="center"><img src="docs/demo.svg" alt="flareover: assess, cost, providers, prepare (real output, honest numbers)" width="820"></p>

Leaving the big managed edge means rebuilding, by hand, everything the dashboard quietly does for
you: DNS, TLS certificates, redirects, firewall/WAF rules, caching, and hoping you didn't miss
something that silently breaks the site.

`flareover` does that rebuild for you. Point it at a Cloudflare zone; it reads every setting and
generates the equivalent configuration for an open-source, self-hosted stack (Caddy, PowerDNS,
CertMate, …) on EU infrastructure. Its one rule: **never emit config that silently changes behavior.**

- Where it can prove an exact equivalent, it applies it.
- Where a choice is genuinely ambiguous, it asks you one yes/no.
- Where nothing maps faithfully, it flags the item for you, and **never guesses**.

That last part is the whole point: a migration you can trust, because the tool is honest about exactly
what it can and can't carry over.

**Contents:** [The contract](#the-contract-no-silent-surprises) · [How it works](#how-it-works-five-phases) · [Target stack](#target-stack-eu-sovereign) · [Install](#install) · [Usage](#usage) · [Status](#status) · [Architecture](docs/architecture.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

📖 **Full documentation lives at [flareover.com/docs](https://www.flareover.com/docs/)**: [Quick Start](https://www.flareover.com/docs/quick-start/), [Coverage Matrix](https://www.flareover.com/docs/coverage-matrix/), [DNS Targets](https://www.flareover.com/docs/dns-targets/), and the [FAQ](https://www.flareover.com/docs/faq/).

## The contract: no silent surprises

Every setting on the source gets exactly one verdict:

| Verdict | Meaning |
|---------|---------|
| **AUTO** | There's a proven exact equivalent on the target → config is generated automatically. |
| **ASK** | A faithful mapping exists, but one detail is genuinely ambiguous → you answer one yes/no (saved in `decisions.lock`), then it's treated as AUTO. |
| **MANUAL** | Nothing maps faithfully (Workers code, ML bot-scoring, proprietary DDoS) → documented and left for you, never guessed. |

Behavior-changing configuration is emitted **only** for AUTO and answered-ASK items; everything else
is surfaced, never silently applied. Classification and artifact generation are a **pure function** of
`snapshot + decisions.lock`: run it twice, get byte-identical config (this is golden-tested), so the
result is reviewable in git before anything goes live. (Runtime state a *target* assigns later, e.g.
a lifecycle-rule id an object store assigns, is outside that function and noted where it differs.)

## How it works: five phases

```
assess → prepare → present → execute → guard
```

1. **Assessment** (`assess`): read-only extract of the source zone → provider-agnostic intent model
   (CF-IR) → classify every element AUTO/ASK/MANUAL. Output: an honest coverage report (+ cost).
2. **Preparation** (`prepare`): resolve ASK items; generate artifacts; auto-provision a **staged** target.
3. **Presentation** (`present`): parity gate: probe the live edge vs the staged edge and diff
   status/redirects/headers/body. HARD divergences block; SOFT ones are surfaced.
4. **Execution** (`execute`): gated cutover, orchestrated live up to the DNS flip. Requires explicit confirmation.
5. **Failguards** (`guard`): health monitoring, automatic rollback/failover, fail-closed egress,
   idempotent re-runs.

## Target stack (EU-sovereign)

| Concern | Tool |
|---------|------|
| Authoritative DNS | PowerDNS self-hosted, or managed via `--dns`: EU-owned **bunny.net** · **Scaleway** · **OVHcloud** · **Gandi** · **Leaseweb** · **Hetzner**, or **Route 53** · **Cloud DNS** · **Azure DNS** (AWS/Google/Microsoft: honestly tiered US-operator, *not* sovereign) |
| Reverse proxy / CDN / TLS | Caddy (native ACME, HTTP/3) |
| Edge cache | none generated: caching is MANUAL (the Caddy build carries souin, for a cache you configure by hand) |
| WAF | caddy-waf (OWASP/rate-limit/IP·ASN·country) |
| Certificates | CertMate: DNS-01; Let's Encrypt (wildcard) or **Actalis** (EU CA, one certificate per host, no wildcard) |
| Object storage (R2/S3 →) | Garage self-hosted (default; `--dest minio` for an existing MinIO, archived upstream), or managed EU S3: **Scaleway** (`storage --dest scaleway`) / **OVHcloud** (`--dest ovh`) / **Contabo** (`--dest contabo`, EU region `eu2`) / **Aruba** (`--dest aruba`, IT, endpoint from your account): buckets + versioning (not on Garage) + lifecycle + CORS via the AWS CLI; rclone data copy |
| Egress shield (optional) | secure-proxy-manager (default-deny + allowlist, fail-closed) |
| Sovereign origin link | WireGuard mesh (replaces the Cloudflare Tunnel; origin stays inbound-free) |
| Landing zone | one-command `deploy/` docker-compose, bare-metal / Proxmox, or any EU provider: `flareover providers` |

Every target is tagged with its jurisdiction so the migration provably stays EU-scoped. Edge providers
carry an honest **sovereignty tier**: EU-owned operators (Hetzner, OVH, Contabo, Aruba, Scaleway, Leaseweb)
are labelled sovereign; a hyperscaler's EU region (AWS/GCP/Azure in Milan) is offered too, but labelled for
what it is: EU *residency* under a US operator (CLOUD Act reach), **never** "sovereign". The engine
never touches your source provider or your registrar: the DS publish and the final NS move stay
explicit human steps.

> **Already behind a Cloudflare Tunnel?** The lowest-risk path is to keep your origin exactly where
> it is and just re-tunnel it: flareover stands up your own edge node(s) and a WireGuard tunnel, and
> the origin only swaps `cloudflared` for `wg-quick`. Add `--mesh-edge` (repeat it for an HA edge
> front). See [Keep your origin](https://www.flareover.com/docs/keep-your-origin/), and
> [`terraform/hetzner/`](terraform/hetzner/) for a Terraform module that boots the
> edge on Hetzner (EU-owned) straight from the generated cloud-init.

## Install

```bash
# macOS (Homebrew)
brew install fabriziosalmi/flareover/flareover

# Linux/macOS: verified installer (verifies the Sigstore signature when cosign is present,
# then the sha256, before installing)
curl -fsSL https://raw.githubusercontent.com/fabriziosalmi/flareover/main/install.sh | sh

# …or from source (single static binary, pure Go, zero external deps)
go install github.com/fabriziosalmi/flareover/cmd/flareover@latest
```

Building from source requires **Go 1.26+**. Release binaries (linux/macOS/windows · amd64/arm64) ship
with an SBOM and a `checksums.txt` **signed keyless via Sigstore/cosign** — the certificate identity is
the release workflow itself, so a signature proves the artifact came from this repository's CI. The
installer checks it automatically when `cosign` is on your PATH, and says so when it is not.
`flareover version` prints the tag, the commit it was built from, and whether that tree was clean.

## Usage

```bash
flareover <phase> [args]
```

| Phase | What it does |
|-------|--------------|
| `zones` | List every zone the read-only token can see. |
| `extract <domain\|zone-id>` | Read a live Cloudflare zone (read-only API) into a snapshot JSON. |
| `assess <snapshot.json>` | Classify into an AUTO/ASK/MANUAL coverage report (`--md`, `--json`, `--html`). |
| `resolve <snapshot.json>` | Walk the ASK questions into a `decisions.lock` (`--defaults`, `--merge`). |
| `cost <snapshot.json>` | Cloudflare tier/add-on cost vs a flat EU stack (`--vps <eur/mo>`). |
| `prepare <snapshot.json>` | Generate the artifacts (Caddyfile, caddy-waf rules, PowerDNS zone, egress, mesh) **plus a `MIGRATION.md` report**: a table of every Cloudflare element found and exactly what it became (1:1 AUTO / ASK / MANUAL). `--validate` parses the Caddyfile (with the caddy-waf build of Caddy on `PATH`) and lints the zone; `--edge-provider <key>` emits an edge cloud-init (and, for **Scaleway**/**OVHcloud**, a script that creates and boots the edge instance from it). |
| `doctor …` | Read-only pre-flight: every target reachable/authorized/configured? GO/NO-GO before you provision. |
| `providers` | List EU edge providers with their honest sovereignty tier (EU-owned vs US-operator/EU-region). |
| `provision …` | Stand the target up via APIs (`--pdns-url`, `--certmate-url`). |
| `present …` | Parity gate: live edge vs staged edge (`--after-addr`). |
| `execute …` | Orchestrate the phases live up to the gated cutover. |
| `storage …` | Migrate object storage → Garage (default), MinIO or managed EU S3, + rclone plan (`--extract-r2`, `--extract-s3`). |
| `guard --url …` | Failguards watchdog: health-watch + rollback/failover (`--on-unhealthy`, `--interval`, `--once`). |

```bash
# 1. Assess a zone snapshot into an honest coverage report
flareover assess zone.snapshot.json

# 2. Generate the target-stack artifacts for the AUTO + answered-ASK surface
flareover prepare zone.snapshot.json \
  --decisions decisions.lock --edge-ip 203.0.113.10 --ca actalis \
  --egress-deny --egress-allow api.example.com,10.0.0.0/8 \
  --mesh-edge 203.0.113.10:51820 --out ./out

# Secrets are read from the environment only, never passed on argv (so they
# can't leak via ps / /proc / shell history):
export PDNS_API_KEY=… CERTMATE_TOKEN=… SPM_TOKEN=…

# 2b. Prove the artifacts parse, and pre-flight the target before touching it
flareover prepare zone.snapshot.json --edge-ip 203.0.113.10 --out ./out --validate
flareover doctor --pdns-url http://pdns:8081 \
  --certmate-url http://certmate:8000 \
  --spm-url http://spm:5001 --check-caddy   # GO / NO-GO, exit 0 only when ready

# 3. Stand up the live target (PowerDNS zone + DNSSEC, CertMate wildcard via DNS-01)
flareover provision --snapshot zone.snapshot.json --decisions decisions.lock \
  --edge-ip 203.0.113.10 \
  --pdns-url http://pdns:8081 --nameservers ns1.example.eu,ns2.example.eu \
  --certmate-url http://certmate:8000 \
  --certmate-dns cloudflare   # pre-cutover: NS still at the source → solve DNS-01 there

# 4. Parity gate before you flip anything
flareover present --snapshot zone.snapshot.json --decisions decisions.lock --after-addr 203.0.113.10:443
```

`--decisions` is a JSON map of ASK question id → answer. Anything still unanswered is simply not
generated (and stays visible as ASK in `assess`), never guessed. The default stack profile is `caddy`.

## Status

**End-to-end and proven live.** All five phases are implemented, and every **core** target adapter has
been exercised against a **real running service**, not just mocks. Each one caught real bugs a mock
could not:

| Adapter | Live proof |
|---------|-----------|
| PowerDNS | zone + rrsets + DNSSEC provisioned on a live PowerDNS |
| CertMate | a real, publicly-trusted **wildcard certificate** issued via DNS-01 |
| Garage | generated `garage/provision.sh` (AWS CLI + Garage CLI) run against Garage v2.4.1 in the bundled `deploy/` stack: buckets globally aliased and granted, CORS and expiry read back, public read served on the web endpoint (200) while anonymous S3 stays 403, a second run changes nothing |
| WireGuard mesh | a real encrypted edge↔origin link, origin inbound-free |
| secure-proxy-manager | generated egress script run twice against secure-proxy-manager v3.45.4: both runs exit 0 and the proxy confirms the reload; through the proxy the allowlisted domain answers 200 and other destinations 403 |

The hand-rolled protocol code (AWS SigV4, PowerDNS rrsets, WireGuard X25519 keys, CertMate DNS-01) is
verified against the real endpoints.

**Garage** is the default object-storage destination since MinIO was archived upstream. Its verdicts
(no S3 versioning, buckets created with the Garage CLI, public read through the web endpoint) were
measured against Garage v2.4.1, and the `deploy/` smoke job runs `garage-init.sh` plus an S3 put/get
round trip on every change to `deploy/`.

**Honest tiering of the managed adapters.** The five above are *live-proven* (Tier A). The managed
DNS backends beyond PowerDNS, **Scaleway · OVH · Gandi · Leaseweb** (EU-owned) and **Route 53
· Cloud DNS · Azure** (US-operated), and the S3 destinations other than Garage (**MinIO** with the current AWS CLI scripts, **Scaleway ·
OVH · Contabo · Aruba**), plus the `terraform/hetzner/` edge module, are *Tier B*: verified against each vendor's
documented API and `httptest`/`terraform validate`, **not yet exercised against the live service**.
They are flagged as such and promoted to Tier A only after a real run (see
[`docs/live-proof.md`](docs/live-proof.md)); nothing claims a live proof it hasn't earned.

The free-tier WAF mainstays are mapped to caddy-waf. **Country and ASN blocking**
(`block_countries` / `block_asns`) is PARTIAL: it needs the MaxMind GeoLite2 databases on the edge,
and MaxMind's geolocation is not Cloudflare's. **Rate limiting** maps a per-IP limit that is zone-wide
or on an exact path to `rate_limit`. caddy-waf has one `rate_limit` block per edge, so rules with
different thresholds, other scopes or other keys are MANUAL. Each edge node counts on its own, as each
Cloudflare data center does ("Cloudflare does not support global rate limiting counters").
`test/conformance/` checks these verdicts request by request against the pinned Caddy build.

Deliberately **out of scope** because no faithful deterministic mapping exists: geographic traffic
*steering* (sending users to different origins by region: a paid load-balancing feature, distinct from
country blocking above) and edge caching, surfaced honestly, never faked. flareover generates no cache:
a zone-wide cache stores HTML, and in testing one served a logged-in page to anonymous visitors.

See [`deploy/`](deploy/) for the one-command docker-compose landing zone, and
[Hardened Proxmox landing zone](https://www.flareover.com/docs/hardened-deploy/) for the hardened bare-metal
blueprint and the gotchas learned the hard way.

## License

Copyright (C) 2026 Fabrizio Salmi. Licensed under [AGPL-3.0-only](LICENSE): you may use, study,
modify, and redistribute it, but network use counts as distribution, so derivative services must offer
their source under the same terms.
