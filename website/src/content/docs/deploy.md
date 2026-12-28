---
title: "Deploy / Landing Zone"
description: "Where to run the target: a one-command docker compose stack, a cloud-init edge on an EU provider, Terraform for Hetzner, or a WireGuard mesh that keeps your origin."
---

The most common friction in a migration is *"where do I run the target?"*. flareover ships a one-command landing zone so you don't have to assemble the stack by hand.

## One-command stack (`deploy/`)

The [`deploy/`](https://github.com/fabriziosalmi/flareover/tree/main/deploy) directory is a `docker compose` project that stands up the full target stack and consumes the `prepare --out` artifacts directly:

- **PowerDNS**: authoritative DNS (+ DNSSEC)
- **Caddy**: reverse proxy / TLS / HTTP/3, built with **caddy-waf** + **souin**
- **CertMate**: certificates via DNS-01 (Let's Encrypt, wildcard included; or Actalis, one certificate per host)
- **Garage**: S3-compatible object storage (replaces MinIO, which is archived upstream)

```bash
cd deploy
cp .env.example .env          # set PDNS_API_KEY, CERTMATE_TOKEN, GARAGE_RPC_SECRET, GARAGE_ADMIN_TOKEN
docker compose up -d --build  # --build compiles the custom Caddy once
./garage-init.sh              # once: Garage cluster layout + the `flareover` key
```

`GARAGE_RPC_SECRET` must be 32 bytes as hex (`openssl rand -hex 32`). A fresh
Garage node serves nothing until it has a cluster layout: until
`./garage-init.sh [capacity]` has run (default capacity `100G`), its `/health`
answers `503`. The script applies the layout, creates the key `flareover`
(override the name with `GARAGE_KEY`) with permission to create buckets, and
prints the exports the generated `garage/provision.sh` needs. It is safe to
re-run. The key's secret is read with
`docker compose exec -T garage /garage key info flareover --show-secret`.

:::caution[Port 53 is probably already taken]
Ubuntu, Debian and Fedora run `systemd-resolved`, whose stub listener holds
`127.0.0.53:53`, so publishing the stack's DNS on `0.0.0.0` fails to bind and
the container never starts. Set `DNS_BIND` in `.env` to the address that will
actually serve DNS, or free port 53 on the host — both are in
[Troubleshooting](/docs/troubleshooting/).
:::

Then point `provision` at it, loading the secrets from the environment (never the command line):

```bash
set -a; . ./.env; set +a
flareover provision --snapshot snap.json --decisions decisions.lock \
  --pdns-url http://localhost:8081 --nameservers ns1.example.eu,ns2.example.eu \
  --certmate-url http://localhost:8000

# object storage, if any (after exporting what garage-init.sh printed):
flareover storage buckets.json --minio-endpoint http://127.0.0.1:3900 --out ./out
bash ./out/garage/provision.sh
```

Garage's config is `deploy/garage.toml`: one node, `replication_factor = 1`,
S3 signing region `garage`. Buckets confirmed public are served by Garage's web
endpoint as `<bucket>.<web root domain>`; the shipped web root domain is
`.web.garage.localhost`, so change it to your own domain and route that domain
to port `3902` from Caddy. See [Object Storage](/docs/object-storage/).

The optional egress shield, [secure-proxy-manager](https://github.com/fabriziosalmi/secure-proxy-manager), is a stack of its own and is not part of this compose. `prepare --egress-deny` writes `spm/setup-egress.sh`, which configures it through its API; how to run it alongside this stack is in [`deploy/README.md`](https://github.com/fabriziosalmi/flareover/blob/main/deploy/README.md#egress-shield-secure-proxy-manager).

### Exposure

- **Caddy** (`80`/`443`) and **PowerDNS** (`53`, authoritative: it must be publicly reachable to serve the zone) are internet-facing.
- Every **admin/API** surface (PowerDNS `8081`, CertMate `8000`, Garage `3900` S3 API / `3902` web endpoint / `3903` admin) binds to `127.0.0.1`.
- The PowerDNS control API additionally refuses any source outside the compose
  network: the restriction is in the setting, not only in the port binding, so
  exposing `8081` later does not silently remove it.
- Every service runs with `no-new-privileges` and `cap_drop: ALL`, with
  capabilities added back only where the image's entrypoint needs them.

Put your own firewall in front regardless. See [Security](/docs/security/).

### Back it up

The eight volumes are not equal. The five in this table hold state that cannot be regenerated:

| Volume | Holds | If you lose it |
|--------|-------|----------------|
| `pdns-data` | the authoritative zone **and the DNSSEC signing keys** | the zone stops resolving, and the DS record at your registrar points at keys that no longer exist |
| `certmate-data` + `certs` | issued certificates and issuance state | re-issuance, and rate limits at the CA |
| `garage-meta` + `garage-data` | the migrated objects and the index that finds them (back up both, together) | possibly the only remaining copy, once the source bucket is gone |

`caddy-data` and `caddy-config` are disposable — re-running
`prepare` plus a restart rebuilds them. The commands, and what a *good* restore
looks like (the zone back **and its original DNSSEC key**), are in
[`deploy/README.md`](https://github.com/fabriziosalmi/flareover/blob/main/deploy/README.md).

### Pinned, and proven

Image versions are pinned in `.env` rather than floating on `:latest`: these
services hold the authoritative zone, the DNSSEC keys and the migrated objects,
so an upgrade should be a reviewed change and a rollback should be possible.

A CI job brings this stack up on every change to `deploy/` and asserts that the
PowerDNS API answers, that a zone can be created and signed, and that it
survives a backup/restore round trip with the same signing key. It also runs
`garage-init.sh`, waits for Garage's `/health` to answer `200`, and does an S3
put/get round trip with the key the script created.

## Boot an edge on a provider

`prepare --edge-provider <key>` emits a cloud-init that installs and configures a Caddy + WireGuard edge on a specific provider (see [Sovereignty Tiers](/docs/sovereignty-tiers/)). For **Scaleway** and **OVHcloud** it also emits a script that creates and boots the instance from that cloud-init.

```bash
flareover prepare snap.json --decisions decisions.lock \
  --edge-provider hetzner --mesh-edge 203.0.113.10:51820 --out ./out
#   → ./out/edge/cloud-init.yaml   (installs Caddy + WireGuard, writes the config)
```

The cloud-init writes the Caddyfile, the caddy-waf `rules.json` and `ip_blacklist.txt` under `/etc/caddy/waf`, and `wg0.conf`. Two inputs cannot travel in user-data: the certificates (CertMate issues them; `provision --cert-out <dir>` downloads them in the `/etc/caddy/certs/<name>/` layout the Caddyfile reads) and the MaxMind GeoIP databases under `/etc/caddy/geoip` when the Caddyfile blocks by country or ASN. Until both are in place the last boot step does not start Caddy: it prints what is missing and fails, so `cloud-init status` reports an error. Copy them in, then run `systemctl daemon-reload && systemctl enable --now caddy.service flareover-caddy-reload.timer`.

Caddy runs under systemd as the `caddy` user, with `CAP_NET_BIND_SERVICE` and `CAP_DAC_READ_SEARCH` (to read the 0600 private keys), comes back after a reboot or a crash, and `flareover-caddy-reload.timer` forces a daily `caddy reload --force` so a renewed certificate is served. If you replace the built binary with one that carries file capabilities (`getcap /usr/local/bin/caddy` prints any), the ambient capabilities are dropped and Caddy cannot read the certificates: run `setcap -r` on it.

> The cloud-init carries the mesh WireGuard **private key**, so treat `./out/` as a secret.

### Terraform (Hetzner)

[`terraform/hetzner/`](https://github.com/fabriziosalmi/flareover/tree/main/terraform/hetzner) is a module that boots the edge on Hetzner Cloud straight from the generated cloud-init (`hcloud_server` + firewall + SSH key; outputs the edge IP). Point `cloud_init_path` at `out/edge/cloud-init.yaml`, `terraform apply`, and feed the printed IP back into `prepare --edge-ip` / `present`.

## Keep your origin exactly where it is (WireGuard mesh)

The lowest-risk shape leaves your origin unchanged and just re-tunnels it: flareover stands up your own edge node(s) and a **WireGuard** tunnel, and the origin only swaps its managed tunnel daemon for `wg-quick`. Add `--mesh-edge` (repeat it for an HA edge front). The origin keeps **zero public inbound**. Full walkthrough: [Keep your origin](/docs/keep-your-origin/).

## Bare-metal / Proxmox

The `deploy/` compose file is the fast path; the [Hardened Proxmox landing zone](/docs/hardened-deploy/) covers the hardened bare-metal / Proxmox blueprint: isolated origin bridge, edge on the routable bridge, origin reachable only through the edge/tunnel.
