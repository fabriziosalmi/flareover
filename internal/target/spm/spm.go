// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Package spm generates the egress-shield configuration for secure-proxy-manager:
// the outbound counterpart almost no migration touches. It turns the egress
// intent (default-deny, an allowlist of legitimate destinations, threat feeds,
// optional TLS inspection) into an API setup script. The 0% FP discipline holds
// on the way out too: SSL-bump installs a MITM CA on clients, so it is only
// emitted when explicitly confirmed, never by default.
package spm

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/fabriziosalmi/flareover/internal/ir"
	"github.com/fabriziosalmi/flareover/internal/target"
)

// Generate renders the egress setup script from the policy. It reads SPM_URL and
// SPM_TOKEN (a write-scope API token) from the environment at run time; it
// never embeds credentials.
//
// What secure-proxy-manager does, read in its source (v3.45.4) and run against
// it: POST /api/settings only writes the marker files Squid reads when it
// reconfigures, so nothing is enforced until POST /api/maintenance/reload-config,
// which can answer 200 with "status":"pending" when the proxy did not confirm.
// An entry already in the allowlist is a 400 "entry already in allowlist". So
// the script adds the allowlist first (default-deny never meets a partial
// list), treats an existing entry as done (re-runs converge), and reports
// success only on a confirmed reload. Every value is JSON-encoded and then
// shell-quoted, so an entry cannot break out of the script.
func Generate(e ir.EgressPolicy) []target.Artifact {
	var b strings.Builder
	b.WriteString(`#!/usr/bin/env bash
# flareover-generated egress shield for secure-proxy-manager.
# Needs SPM_URL and SPM_TOKEN (an API token with write scope). Safe to re-run.
set -euo pipefail
: "${SPM_URL:?set SPM_URL}" "${SPM_TOKEN:?set SPM_TOKEN}"
resp=$(mktemp)
trap 'rm -f "$resp"' EXIT

# api METHOD PATH [JSON]: prints the HTTP status; the body is left in $resp.
api() {
	local args=(-sS -o "$resp" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $SPM_TOKEN")
	if [ $# -ge 3 ]; then args+=(-H "Content-Type: application/json" --data "$3"); fi
	curl "${args[@]}" "$SPM_URL$2"
}
fail() { echo "setup-egress: $1: HTTP $2: $(cat "$resp")" >&2; exit 1; }
allow() {
	local code
	code=$(api POST /api/egress-allowlist "$1")
	if [ "$code" = 200 ]; then echo "allowed $2"; return; fi
	if [ "$code" = 400 ] && grep -q 'already in allowlist' "$resp"; then echo "allowed $2 (already present)"; return; fi
	fail "allow $2" "$code"
}
setting() {
	local code
	code=$(api POST /api/settings "$1")
	[ "$code" = 200 ] || fail "settings $1" "$code"
}

`)
	if len(e.Allow) > 0 {
		b.WriteString("# 1. The destinations the app legitimately calls, before default-deny.\n")
		for _, d := range e.Allow {
			body, _ := json.Marshal(map[string]string{"entry": d})
			fmt.Fprintf(&b, "allow %s %s\n", shellQuote(string(body)), shellQuote(d))
		}
		b.WriteString("\n")
	}

	note := "run with SPM_URL + SPM_TOKEN set; adds the allowlist, then fail-closed egress, then a confirmed proxy reload"
	if e.SSLBump {
		b.WriteString("# 2. TLS inspection (SSL-Bump): CONFIRMED. Installs a MITM CA on clients; a legal/privacy decision.\n")
		b.WriteString(`setting '{"ssl_bump_enabled":"true"}'` + "\n\n")
		note += "; SSL-bump ENABLED (MITM CA)"
	} else {
		b.WriteString("# 2. SSL-Bump NOT enabled (it MITMs client TLS; enable only with explicit consent).\n\n")
	}

	if e.DefaultDeny {
		// /api/settings is a BULK update: a flat {key:value} map, and only known
		// writable keys are honored. {"name":...,"value":...} would be silently
		// dropped (keys "name"/"value" aren't settings), leaving egress WIDE OPEN.
		b.WriteString("# 3. Default-deny egress: outbound is blocked unless allowed (fail-closed).\n")
		b.WriteString(`setting '{"egress_default_deny":"true"}'` + "\n\n")
	}

	b.WriteString(`# 4. Settings and lists take effect only when the proxy reconfigures.
code=$(api POST /api/maintenance/reload-config)
if [ "$code" != 200 ] || ! grep -q '"status":"success"' "$resp"; then
	fail "reload-config (the proxy did not confirm it applied the change)" "$code"
fi
echo "egress shield applied and confirmed by the proxy"
`)

	return []target.Artifact{{
		Path: "spm/setup-egress.sh", Content: []byte(b.String()), Mode: 0o755, Note: note,
	}}
}

// shellQuote single-quotes s for bash: inside single quotes nothing is special
// except the quote itself, which is closed, escaped and reopened.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ValidEgressEntry reports whether s is an entry secure-proxy-manager's
// allowlist accepts: an IP address, a CIDR, or a domain name (no wildcard).
// Anything else is refused at prepare time instead of reaching the script.
func ValidEgressEntry(s string) error {
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return nil
	}
	if strings.HasPrefix(s, "*.") {
		return fmt.Errorf("%q: secure-proxy-manager refuses wildcard entries; name the domain", s)
	}
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(s), "."), ".")
	if len(s) > 253 || len(labels) < 2 {
		return fmt.Errorf("%q is not an IP address, a CIDR or a domain name", s)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("%q is not an IP address, a CIDR or a domain name", s)
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("%q is not an IP address, a CIDR or a domain name", s)
			}
		}
	}
	return nil
}
