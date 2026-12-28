#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
# SPDX-License-Identifier: AGPL-3.0-only
#
# Conformance suite: run what `flareover prepare` generates in the real,
# pinned Caddy build (caddy-waf + souin) and check, request by request, that
# the edge answers what Cloudflare would have answered for the same zone.
#
# Golden tests prove the output is stable; only this proves it is right. Each
# case under cases/<name>/ has a snapshot.json, a decisions.json merged over
# `resolve --defaults`, and an expect.tsv whose rows state the Cloudflare
# semantics they encode.
#
# Clients come from public addresses: Docker networks use subnets of MaxMind's
# published GeoIP test data, so country and ASN blocks are exercised for real.
#
# Usage: test/conformance/run.sh [case ...]   (needs docker, openssl, go, curl)
# CONFORMANCE_KEEP=1 keeps the containers of the last case for inspection.
# CADDY_IMAGE overrides the image (default: built from deploy/Dockerfile.caddy).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
image=${CADDY_IMAGE:-flareover-conformance-caddy:local}

# Pinned inputs. MaxMind's test databases are fetched by commit and checked.
maxmind_commit=45a91564fdae1158c50be0570e85338c52a7a9e2
country_sha=187c0dc21096076823cef76eb135d85b53c1aa06cc32a83ca07864d7b9c98ead
asn_sha=a0f9e8614ad582ba1af3eeb18ead666f73ad6e4cbd5280f80d5d4d95bbe6c3f1
origin_image=python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
client_image=curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40

# Every client a row can name, and the network and address it sends from.
# (Functions rather than associative arrays: macOS ships bash 3.2.)
clients="neutral blocked allowed ratelimit cn asn"
edge_nets="flo-c-neutral flo-c-cn flo-c-asn"
client_net() {
	case $1 in
	neutral | blocked | allowed | ratelimit) echo flo-c-neutral ;;
	cn) echo flo-c-cn ;;
	asn) echo flo-c-asn ;;
	*) return 1 ;;
	esac
}
client_ip() {
	case $1 in
	neutral) echo 89.160.20.130 ;; blocked) echo 89.160.20.131 ;;
	allowed) echo 89.160.20.132 ;; ratelimit) echo 89.160.20.133 ;;
	cn) echo 111.235.160.10 ;; asn) echo 1.128.0.10 ;;
	esac
}
edge_ip() {
	case $1 in flo-c-neutral) echo 89.160.20.200 ;; flo-c-cn) echo 111.235.160.200 ;; flo-c-asn) echo 1.128.0.200 ;; esac
}
net_subnet() {
	case $1 in flo-c-neutral) echo 89.160.20.128/25 ;; flo-c-cn) echo 111.235.160.0/24 ;; flo-c-asn) echo 1.128.0.0/24 ;; esac
}

containers="flo-c-caddy flo-c-origin"
for c in $clients; do containers="$containers flo-c-client-$c"; done
networks="flo-c-origin-net $edge_nets"

say() { printf '%s\n' "$*"; }

# shellcheck disable=SC2086 # word splitting of the name lists is intended
remove_all() {
	docker rm -f $containers >/dev/null 2>&1 || true
	docker network rm $networks >/dev/null 2>&1 || true
}
# CONFORMANCE_KEEP=1 leaves the last case's containers running and its files in
# place, to read the edge's log (docker logs flo-c-caddy) after a failure.
cleanup() {
	if [ "${CONFORMANCE_KEEP:-}" = 1 ]; then
		say "kept: containers flo-c-*, files in $work"
		return
	fi
	remove_all
	rm -rf "$work"
}
trap cleanup EXIT
remove_all

if [ -z "${CADDY_IMAGE:-}" ]; then
	say "building $image from deploy/Dockerfile.caddy"
	docker build -q -t "$image" -f "$repo/deploy/Dockerfile.caddy" "$repo/deploy" >/dev/null
fi

say "building flareover"
(cd "$repo" && go build -o "$work/flareover" ./cmd/flareover)

mkdir -p "$work/geoip"
fetch() { # name sha
	# --retry: raw.githubusercontent.com answered 503 once on main (ef7e81c),
	# and the suite failed before any case ran. curl retries a 5xx, 408, 429
	# and timeouts, not a 404; the checksum below still decides.
	curl -fsSL --retry 4 --retry-delay 2 -o "$work/geoip/$1.tmp" "https://raw.githubusercontent.com/maxmind/MaxMind-DB/$maxmind_commit/test-data/$1-Test.mmdb"
	got=$( (sha256sum "$work/geoip/$1.tmp" 2>/dev/null || shasum -a 256 "$work/geoip/$1.tmp") | cut -d' ' -f1)
	[ "$got" = "$2" ] || { say "checksum mismatch for $1: $got"; exit 1; }
	mv "$work/geoip/$1.tmp" "$work/geoip/$1.mmdb"
}
fetch GeoLite2-Country "$country_sha"
fetch GeoLite2-ASN "$asn_sha"

docker network create flo-c-origin-net >/dev/null
for n in $edge_nets; do docker network create --subnet "$(net_subnet "$n")" "$n" >/dev/null; done
docker run -d --name flo-c-origin --network flo-c-origin-net --memory=128m \
	-v "$here/origin.py:/origin.py:ro" "$origin_image" python /origin.py >/dev/null
for c in $clients; do
	docker run -d --name "flo-c-client-$c" --network "$(client_net "$c")" --ip "$(client_ip "$c")" \
		--memory=64m --entrypoint sleep "$client_image" infinity >/dev/null
done

cases="$*"
if [ -z "$cases" ]; then
	for d in "$here"/cases/*/; do cases="$cases $(basename "$d")"; done
fi

failures=0
for case in $cases; do
	dir="$here/cases/$case"
	out="$work/$case"
	mkdir -p "$out/certs"
	say ""
	say "== case $case"

	"$work/flareover" resolve "$dir/snapshot.json" --defaults --merge "$dir/decisions.json" >"$out/decisions.lock"
	rc=0
	"$work/flareover" prepare "$dir/snapshot.json" --decisions "$out/decisions.lock" \
		--edge-ip 192.0.2.1 --out "$out/gen" >"$out/prepare.log" 2>&1 || rc=$?
	case $rc in 0 | 10 | 11) ;; *) say "prepare failed (exit $rc)"; cat "$out/prepare.log"; exit 1 ;; esac

	caddyfile="$out/gen/caddy/Caddyfile"
	host=$(awk '/^[^({ \t#*][^ ]* \{$/ {print $1; exit}' "$caddyfile")
	[ -n "$host" ] || { say "no site block in the generated Caddyfile"; exit 1; }
	grep -o '/etc/caddy/certs/[^/]*/' "$caddyfile" | sort -u | cut -d/ -f5 | while read -r h; do
		mkdir -p "$out/certs/$h"
		openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$h" \
			-keyout "$out/certs/$h/privkey.pem" -out "$out/certs/$h/fullchain.pem" >/dev/null 2>&1
	done
	mkdir -p "$out/gen/caddy-waf"
	mounts=(-v "$caddyfile:/etc/caddy/Caddyfile:ro" -v "$out/gen/caddy-waf:/etc/caddy/waf:ro"
		-v "$out/certs:/etc/caddy/certs:ro" -v "$work/geoip:/etc/caddy/geoip:ro")

	# Gate 1: Caddy must accept the config, and nothing may be silently switched
	# off (caddy-waf logs "will be disabled" for a missing database and then
	# answers 403 to every request).
	vrc=0
	docker run --rm --memory=512m "${mounts[@]}" -w /etc/caddy "$image" \
		caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >"$out/validate.log" 2>&1 || vrc=$?
	if [ $vrc -ne 0 ] || grep -qiE 'will be disabled|not found|unrecognized' "$out/validate.log"; then
		say "FAIL caddy validate (exit $vrc):"
		sed 's/\x1b\[[0-9;]*m//g' "$out/validate.log" | grep -iE 'error|warn' | head -5
		failures=$((failures + 1))
		continue
	fi
	say "ok   caddy validate"

	docker rm -f flo-c-caddy >/dev/null 2>&1 || true
	docker run -d --name flo-c-caddy --network flo-c-origin-net --memory=512m "${mounts[@]}" -w /etc/caddy \
		"$image" caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
	for n in $edge_nets; do docker network connect --ip "$(edge_ip "$n")" "$n" flo-c-caddy; done
	for _ in $(seq 1 50); do
		docker logs flo-c-caddy 2>&1 | grep -q 'serving initial configuration' && break
		sleep 0.2
	done

	while IFS=$'\t' read -r client method path ua extra repeat want why; do
		case "$client" in '' | '#'*) continue ;; esac
		net=$(client_net "$client") || { say "unknown client $client in $dir/expect.tsv"; exit 1; }
		# A path written "http:/..." is requested over plain HTTP on port 80;
		# one written "//name/..." is requested over HTTPS on that host.
		h=$host
		case "$path" in
		http:*) url="http://$h${path#http:}" port=80 ;;
		//*) h=${path#//} h=${h%%/*} url="https:$path" port=443 ;;
		*) url="https://$h$path" port=443 ;;
		esac
		# A status followed by name=value also checks that response header
		# (location=... for a redirect, echo-x-...=... for what the origin got).
		format='%{http_code}'
		case "$want" in *' '*=*)
			check=${want#* } want="${want%% *} ${check#*=}"
			format="%{http_code} %header{${check%%=*}}"
			;;
		esac
		args=(-sk -o /dev/null -w "$format" -X "$method" -A "$ua"
			--resolve "$h:$port:$(edge_ip "$net")" "$url")
		# The extra column is a request header, or curl options when it starts
		# with "--" (TLS version probes; status 000 means the handshake failed).
		case "$extra" in
		-) ;;
		--*) read -ra opts <<<"$extra" && args+=("${opts[@]}") ;;
		*) args+=(-H "$extra") ;;
		esac
		got=""
		for _ in $(seq 1 "$repeat"); do
			got=$(docker exec "flo-c-client-$client" curl "${args[@]}" || true)
		done
		if [ "$got" = "$want" ]; then
			printf 'ok   %-9s %-4s %-18s %-26s %-16s -> %s\n' "$client" "$method" "$path" "$ua" "$extra" "$got"
		else
			printf 'FAIL %-9s %-4s %-18s %-26s %-16s -> %s, expected %s: %s\n' "$client" "$method" "$path" "$ua" "$extra" "$got" "$want" "$why"
			failures=$((failures + 1))
		fi
	done <"$dir/expect.tsv"
done

say ""
if [ $failures -ne 0 ]; then
	say "conformance: $failures divergence(s) from Cloudflare"
	exit 1
fi
say "conformance: every row matches Cloudflare"
