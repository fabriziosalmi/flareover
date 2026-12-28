---
title: "Quick Start"
description: "Walk one Cloudflare zone from a read-only assessment to a gated cutover: extract, assess, resolve, prepare, provision, parity-check, cut over, guard."
---

This walks a single zone from **read-only assessment** all the way to a **gated cutover**. Every step before the DNS flip is non-destructive and produces artifacts you can review in `git` — in a private repository, since the output directory also carries generated key material.

> **You will need:** a running edge host (its public IP), and a target stack to point at. No box yet? The **[Deploy / Landing Zone](/docs/deploy/)** page stands one up with a single `docker compose up`.

## 1. Extract the zone (read-only)

```bash
export CLOUDFLARE_API_TOKEN=…            # a read-only token
flareover extract example.com > zone.snapshot.json
```

`extract` only reads. The snapshot is a faithful, provider-native capture of the zone: DNS records, TLS/SSL settings, WAF and rate-limit rules, page rules, transforms, redirects, object-storage buckets, and more.

Migrating a whole account? `flareover zones` lists every zone the token can see.

## 2. Assess: the honest coverage report

```bash
flareover assess zone.snapshot.json          # human-readable
flareover assess zone.snapshot.json --md      # Markdown (drop into a PR)
flareover assess zone.snapshot.json --json     # machine-readable findings
flareover assess zone.snapshot.json --html      # self-contained shareable report
```

Every setting gets exactly one verdict: **AUTO**, **ASK**, or **MANUAL** (see **[The Contract](/docs/the-contract/)**). `assess` is CI-friendly:

| Exit code | Meaning |
|-----------|---------|
| `0` | Everything is AUTO: a clean, fully-deterministic migration |
| `11` | There are **ASK** items to answer (no MANUAL) |
| `10` | There are **MANUAL** items to handle by hand |

:::caution[These codes are not only for `assess`]
`prepare` and `storage` return them too, and `execute` refuses to authorise a
cutover while MANUAL items are outstanding (exit `10`, unless you pass
`--accept-manual`). A shell chain like `flareover prepare … && deploy` will stop
where you might expect it to continue — that is deliberate: a MANUAL item is a
control the generated stack does not reproduce. Full table in the
[CLI Reference](/docs/cli-reference/).
:::

## 3. Resolve the ASK questions

```bash
flareover resolve zone.snapshot.json --defaults > decisions.lock
```

`resolve` walks each ASK question into a `decisions.lock`. On a terminal it is interactive; `--defaults` accepts the safe default for each, and `--merge <file>` layers onto an existing lock. Anything you leave unanswered simply is **not** generated, never guessed.

The real origin of each proxied host has no default, so `--defaults` leaves those questions open: `resolve` writes the lock, lists them and exits `11`. A host without an origin gets **no site and no DNS record**: it would stop resolving at cutover. `prepare` lists every open question, and `provision`, `present` and `execute` refuse to run (exit `11`) until each is answered:

```bash
# on a terminal: asks only the open questions and updates the lock in place
flareover resolve zone.snapshot.json --merge decisions.lock --decisions decisions.lock
```

Without a terminal, add each answer to the lock by hand: `"origin:www.example.com": "10.0.0.2:443"`.

## 4. Estimate the cost (optional)

```bash
flareover cost zone.snapshot.json --vps 12    # your EU VPS price, €/mo
```

Compares the managed-edge tier/add-on spend against a flat EU-sovereign stack.

## 5. Prepare: generate the target config

```bash
flareover prepare zone.snapshot.json \
  --decisions decisions.lock \
  --edge-ip 203.0.113.10 \
  --ca actalis \
  --out ./out --validate
```

This writes the deployable artifacts (Caddyfile, caddy-waf rules, PowerDNS zone, …) **plus a `MIGRATION.md`** report: a table of every element found and exactly what it became (AUTO, AUTO with a stated difference, answered or open ASK, MANUAL). `--validate` parses the generated Caddyfile with `caddy adapt` and lints the zone. The Caddyfile check needs the caddy-waf build of Caddy on `PATH`; without it, it is reported as skipped, not passed.

> Generation is a **pure function** of `snapshot + decisions.lock`: run it twice, get byte-identical config. Review `./out` in `git` before anything goes live — **except `<out>/mesh/*.wg0.conf`, which carry WireGuard private keys**. `prepare` writes a `.gitignore` beside them for exactly this reason; keep the rest of `./out` in a private repository anyway. (Those keys are the one thing not derived from the inputs: `--mesh-edge` generates them on the *first* run and reuses them afterwards, so re-running still diffs clean. See [The Contract](/docs/the-contract/).)

`prepare` exits `10` if the report still contains MANUAL items and prints them, and `11` if an ASK has no answer in `--decisions`, listing each open question with its id and default; an answered ASK does not count. The artifacts are written either way — they are the AUTO plus answered-ASK surface and they are correct — but the exit code tells you the migration is not complete.

## 6. Pre-flight: is the target ready?

```bash
export PDNS_API_KEY=… CERTMATE_TOKEN=…
flareover doctor \
  --pdns-url http://pdns:8081 \
  --certmate-url http://certmate:8000 \
  --check-caddy                 # GO / NO-GO: exit 0 only when every target is ready
```

## 7. Provision: stand the target up

```bash
flareover provision --snapshot zone.snapshot.json --decisions decisions.lock \
  --edge-ip 203.0.113.10 \
  --pdns-url http://pdns:8081 --nameservers ns1.example.eu,ns2.example.eu \
  --certmate-url http://certmate:8000 \
  --certmate-dns cloudflare      # pre-cutover: NS still at the source, so solve DNS-01 there
```

Swap `--pdns-url …` for `--dns <target>` to use a managed DNS backend instead of self-hosting (see **[DNS Targets](/docs/dns-targets/)**). Object storage is a separate step: `flareover storage buckets.json --out ./out` (see **[Object Storage](/docs/object-storage/)**).

## 8. Present: the parity gate

```bash
flareover present --snapshot zone.snapshot.json --decisions decisions.lock --after-addr 203.0.113.10:443
```

Probes the live edge vs the staged edge and diffs status codes, redirects, headers, and body. **HARD** divergences block the cutover (exit `12`); **SOFT** ones are surfaced for review.

## 9. Cut over, then guard

The final NS move at your registrar stays an explicit human step; flareover never touches your registrar. Afterwards:

```bash
flareover guard --url https://example.com --interval 30s \
  --on-unhealthy "…rollback command…"
```

`guard` health-watches the new edge and can trigger rollback/failover.

---

**Next:** [The Contract](/docs/the-contract/) · [CLI Reference](/docs/cli-reference/) · [Coverage Matrix](/docs/coverage-matrix/)
