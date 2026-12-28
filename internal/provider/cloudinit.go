// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package provider

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/fabriziosalmi/flareover/internal/target/caddy"
)

// EdgeCloudInit renders a provider-agnostic cloud-init that brings up a flareover
// edge node from already-generated artifacts: it writes the Caddyfile, the
// caddy-waf files and the edge's WireGuard config, builds the pinned Caddy,
// opens the firewall, brings the mesh up, and starts Caddy once its
// certificates and GeoIP databases are in place. cloud-init is understood
// identically by Hetzner, OVH, Contabo, Aruba, AWS, GCP and Azure, so one file
// works everywhere: the provider only decides *where* (and the sovereignty tier
// stamped in the header).
//
// wafFiles are the generated caddy-waf files by name (rules.json,
// ip_blacklist.txt), written under /etc/caddy/waf where the Caddyfile reads
// them. Measured on caddy-waf v0.4.19: without that folder `caddy validate`
// fails while it parses, so the edge never started.
//
// Certificates and the GeoIP databases cannot travel in user-data (CertMate
// issues the first, MaxMind licenses the second), so Caddy starts only once
// they are in place: a missing GeoIP database makes caddy-waf answer 403 to
// every request, which `caddy validate` does not catch.
//
// The WireGuard config carries a private key; cloud-init user_data is the
// standard channel for instance secrets, but treat it as sensitive.
func EdgeCloudInit(p Provider, caddyfile, wgConf []byte, wafFiles map[string][]byte) []byte {
	var b strings.Builder
	b.WriteString("#cloud-config\n")
	fmt.Fprintf(&b, "# flareover edge node: %s\n", p.Name)
	fmt.Fprintf(&b, "# residency: %s | operator: %s | exposure: %s\n", p.Residency, p.Operator, p.Exposure)
	if !p.Sovereign() {
		b.WriteString("# NOTE: EU data residency, but a US operator: NOT sovereign (US CLOUD Act reach).\n")
	}
	b.WriteString("# Contains a WireGuard private key: treat this user-data as a secret.\n\n")

	b.WriteString("package_update: true\n")
	b.WriteString("packages:\n")
	for _, pkg := range []string{"wireguard-tools", "ufw", "curl", "git", "ca-certificates"} {
		fmt.Fprintf(&b, "  - %s\n", pkg)
	}

	b.WriteString("\nwrite_files:\n")
	b.WriteString("  - path: /etc/caddy/Caddyfile\n")
	b.WriteString("    permissions: '0644'\n")
	b.WriteString("    content: |\n")
	b.WriteString(indent(caddyfile, 6))
	names := make([]string, 0, len(wafFiles))
	for n := range wafFiles {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "  - path: /etc/caddy/waf/%s\n", path.Base(n))
		b.WriteString("    permissions: '0644'\n")
		b.WriteString("    content: |\n")
		b.WriteString(indent(wafFiles[n], 6))
	}
	b.WriteString("  - path: /etc/wireguard/wg0.conf\n")
	b.WriteString("    permissions: '0600'\n")
	b.WriteString("    content: |\n")
	b.WriteString(indent(wgConf, 6))

	b.WriteString("\nruncmd:\n")
	b.WriteString("  # Fail-closed firewall: only HTTP/HTTPS in, plus the WireGuard port for the mesh.\n")
	b.WriteString("  - ufw --force reset\n")
	b.WriteString("  - ufw default deny incoming\n")
	b.WriteString("  - ufw default allow outgoing\n")
	b.WriteString("  - ufw allow 22/tcp\n")
	b.WriteString("  - ufw allow 80/tcp\n")
	b.WriteString("  - ufw allow 443/tcp\n")
	b.WriteString("  - ufw allow 51820/udp\n")
	b.WriteString("  - ufw --force enable\n")
	b.WriteString("  # Bring the mesh up (the origin dials in and holds it with keepalive).\n")
	b.WriteString("  - systemctl enable --now wg-quick@wg0\n")
	b.WriteString("  # Build the custom Caddy the generated Caddyfile assumes (caddy-waf + souin).\n")
	b.WriteString("  # First boot takes a few minutes; swap in a prebuilt binary to skip this.\n")
	b.WriteString(indent([]byte(caddyBuildScript()), 2))
	b.WriteString("  - useradd --system --home /var/lib/caddy --create-home --shell /usr/sbin/nologin caddy || true\n")
	b.WriteString("  - mkdir -p /etc/caddy/waf /etc/caddy/geoip\n")
	b.WriteString("  - install -d -m 0700 /etc/caddy/certs\n")
	b.WriteString("  # Caddy starts only with what user-data cannot carry in place; otherwise this\n")
	b.WriteString("  # step fails (cloud-init status: error) and says what to copy in.\n")
	b.WriteString(indent([]byte(caddyStartScript(caddyfile)), 2))
	return []byte(b.String())
}

// caddyStartScript is the last runcmd entry: it checks the GeoIP databases the
// Caddyfile names, then runs `caddy validate`, which loads the certificates,
// and starts Caddy only when both pass.
func caddyStartScript(caddyfile []byte) string {
	var dbs []string
	for _, db := range []string{caddy.GeoCountryDB, caddy.GeoASNDB} {
		if strings.Contains(string(caddyfile), db) {
			dbs = append(dbs, db)
		}
	}
	var b strings.Builder
	b.WriteString("- |\n")
	b.WriteString("  missing=\"\"\n")
	for _, db := range dbs {
		fmt.Fprintf(&b, "  [ -s %s ] || missing=\"$missing %s\"\n", db, db)
	}
	b.WriteString("  if [ -n \"$missing\" ]; then\n")
	b.WriteString("    echo \"flareover: Caddy not started: caddy-waf answers 403 to every request without the GeoIP database(s):$missing\" >&2\n")
	b.WriteString("    exit 1\n")
	b.WriteString("  fi\n")
	b.WriteString("  if ! /usr/local/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile; then\n")
	b.WriteString("    echo \"flareover: Caddy not started: copy the certificates the Caddyfile names into /etc/caddy/certs (provision --cert-out writes that layout), then run: caddy start --config /etc/caddy/Caddyfile --adapter caddyfile\" >&2\n")
	b.WriteString("    exit 1\n")
	b.WriteString("  fi\n")
	b.WriteString("  /usr/local/bin/caddy start --config /etc/caddy/Caddyfile --adapter caddyfile\n")
	return b.String()
}

// indent prefixes every line of b with n spaces (for a YAML block scalar) and
// guarantees a trailing newline.
func indent(b []byte, n int) string {
	pad := strings.Repeat(" ", n)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	for i, l := range lines {
		if l == "" {
			lines[i] = ""
		} else {
			lines[i] = pad + l
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// caddyBuildScript is the runcmd entry that builds the pinned Caddy: the Go
// toolchain for the machine's architecture, checked against go.dev's sha256,
// then xcaddy and the modules at the versions in caddy/build.go. It stops at
// the first failure, so a broken build never reaches `caddy start`.
func caddyBuildScript() string {
	return fmt.Sprintf(`- |
  set -eu
  export HOME=/root GOTOOLCHAIN=local PATH=/usr/local/go/bin:$PATH
  arch=$(dpkg --print-architecture)
  case "$arch" in
    amd64) sum=%s ;;
    arm64) sum=%s ;;
    *) echo "flareover: no pinned Go toolchain for $arch" >&2; exit 1 ;;
  esac
  curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go%s.linux-$arch.tar.gz"
  echo "$sum  /tmp/go.tgz" | sha256sum -c -
  tar -C /usr/local -xzf /tmp/go.tgz
  GOBIN=/usr/local/bin go install github.com/caddyserver/xcaddy/cmd/xcaddy@%s
  xcaddy build %s --output /usr/local/bin/caddy
`, caddy.GoSHA256Amd64, caddy.GoSHA256Arm64, caddy.GoVersion, caddy.XcaddyVersion, caddy.XcaddyBuildArgs())
}
