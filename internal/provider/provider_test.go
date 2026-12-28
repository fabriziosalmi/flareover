// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package provider

import (
	"strings"
	"testing"
)

func TestSovereigntyTiering(t *testing.T) {
	// The core promise: no US hyperscaler is ever labelled sovereign.
	for _, p := range ResidencyOnly() {
		if p.Sovereign() {
			t.Errorf("%s must not be sovereign", p.Key)
		}
		if !strings.Contains(p.Exposure, "US") {
			t.Errorf("%s exposure must name the US-jurisdiction reach: %q", p.Key, p.Exposure)
		}
	}
	for _, p := range Sovereign() {
		if p.Operator != EUOwned {
			t.Errorf("%s in the sovereign set is not EU-owned", p.Key)
		}
	}
	// Both known hyperscaler regions are present and correctly tiered.
	for _, key := range []string{"aws-milano", "gcp-milano"} {
		p, ok := Lookup(key)
		if !ok || p.Sovereign() {
			t.Errorf("%s should be a known, non-sovereign provider", key)
		}
	}
	// And the EU-owned ones are sovereign.
	for _, key := range []string{"hetzner", "ovh", "contabo", "aruba"} {
		p, ok := Lookup(key)
		if !ok || !p.Sovereign() {
			t.Errorf("%s should be a known, sovereign provider", key)
		}
	}
}

// TestScalewayInstanceScript pins the create script to the verified scw CLI
// surface and the env-only, never-silent-spend discipline.
func TestScalewayInstanceScript(t *testing.T) {
	s := string(ScalewayInstanceScript("scaleway", "cloud-init-scaleway.yaml"))
	for _, want := range []string{
		"#!/usr/bin/env sh",
		"set -eu",
		"scw instance server create",
		`cloud-init=@"$CLOUD_INIT"`,            // the @ prefix loads the file (verified)
		"cloud-init-scaleway.yaml",             // references the generated cloud-init
		"SCW_SECRET_KEY",                       // env-only auth
		`NAME="flareover-edge-scaleway"`,       // deterministic name
		`ZONE="${SCW_DEFAULT_ZONE:-fr-par-1}"`, // EU zone default
	} {
		if !strings.Contains(s, want) {
			t.Errorf("create script missing %q", want)
		}
	}
	// A paid server must be flagged, never silent; creds never on argv.
	if !strings.Contains(s, "PAID") {
		t.Error("script must flag that it provisions a paid server")
	}
	if strings.Contains(s, "--secret-key") || strings.Contains(s, "secret-key=") {
		t.Error("secret key must stay in the env, never on argv")
	}
}

// TestOVHInstanceScript pins the OVH create script to the OpenStack CLI surface
// and the openrc (env) auth / never-silent-spend discipline.
func TestOVHInstanceScript(t *testing.T) {
	s := string(OVHInstanceScript("ovh", "cloud-init-ovh.yaml"))
	for _, want := range []string{
		"#!/usr/bin/env sh",
		"openstack server create",
		`--user-data "$CLOUD_INIT"`,
		`--network "$NETWORK"`,
		"Ext-Net",             // OVH public network default
		"cloud-init-ovh.yaml", // references the generated cloud-init
		"OS_AUTH_URL",         // openrc (env) auth
		`NAME="flareover-edge-ovh"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("OVH create script missing %q", want)
		}
	}
	if !strings.Contains(s, "PAID") {
		t.Error("script must flag that it provisions a paid server")
	}
}

func TestLookupUnknown(t *testing.T) {
	if _, ok := Lookup("digitalocean"); ok {
		t.Error("unknown provider must not resolve")
	}
	if _, ok := Lookup("HETZNER"); !ok {
		t.Error("lookup should be case-insensitive")
	}
}

func TestEdgeCloudInitEmbedsArtifactsAndFlagsSovereignty(t *testing.T) {
	caddy := []byte("example.com {\n\treverse_proxy 10.99.0.254:80\n}\n")
	wg := []byte("[Interface]\nPrivateKey = SECRET\nListenPort = 51820\n")

	aws, _ := Lookup("aws-milano")
	out := string(EdgeCloudInit(aws, caddy, wg, nil))
	if !strings.HasPrefix(out, "#cloud-config") {
		t.Error("must be a valid cloud-config document")
	}
	// Artifacts are embedded, indented under their block scalars.
	if !strings.Contains(out, "      example.com {") || !strings.Contains(out, "      PrivateKey = SECRET") {
		t.Error("cloud-init must embed the Caddyfile and wg config, indented")
	}
	// A hyperscaler edge is explicitly flagged non-sovereign.
	if !strings.Contains(out, "NOT sovereign") {
		t.Error("a US-operator edge must be flagged NOT sovereign in the cloud-init")
	}
	// Fail-closed firewall + mesh + caddy present.
	for _, want := range []string{"ufw default deny incoming", "51820/udp", "wg-quick@wg0", "caddy"} {
		if !strings.Contains(out, want) {
			t.Errorf("cloud-init missing %q", want)
		}
	}

	// A sovereign edge does NOT carry the non-sovereign warning.
	hetz, _ := Lookup("hetzner")
	if strings.Contains(string(EdgeCloudInit(hetz, caddy, wg, nil)), "NOT sovereign") {
		t.Error("a sovereign edge must not be flagged non-sovereign")
	}
}

// Measured before: the cloud-init wrote only the Caddyfile and wg0.conf, so
// on first boot `caddy validate` failed parsing the waf block (no
// /etc/caddy/waf) and Caddy never started. It now writes the caddy-waf files
// where the Caddyfile reads them, creates the folders, and starts Caddy only
// once the GeoIP databases it names and the certificates are in place.
func TestEdgeCloudInitWritesTheWAFFilesAndGatesTheStart(t *testing.T) {
	geo := "example.com {\n\twaf {\n\t\tblock_countries /etc/caddy/geoip/GeoLite2-Country.mmdb CN\n\t}\n}\n"
	wg := []byte("[Interface]\nPrivateKey = SECRET\n")
	hetz, _ := Lookup("hetzner")
	waf := map[string][]byte{"rules.json": []byte(`[{"id":"r1"}]`), "ip_blacklist.txt": []byte("192.0.2.9\n")}
	out := string(EdgeCloudInit(hetz, []byte(geo), wg, waf))

	for _, want := range []string{
		"  - path: /etc/caddy/waf/ip_blacklist.txt\n    permissions: '0644'\n    content: |\n      192.0.2.9\n",
		"  - path: /etc/caddy/waf/rules.json\n    permissions: '0644'\n    content: |\n      [{\"id\":\"r1\"}]\n",
		"  - mkdir -p /etc/caddy/waf /etc/caddy/geoip\n",
		"  - install -d -m 0700 /etc/caddy/certs\n",
		"[ -s /etc/caddy/geoip/GeoLite2-Country.mmdb ] || missing=",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("cloud-init lacks %q:\n%s", want, out)
		}
	}
	// Sorted, so a re-run is byte-identical.
	if strings.Index(out, "waf/ip_blacklist.txt") > strings.Index(out, "waf/rules.json") {
		t.Error("caddy-waf files are not written in sorted order")
	}
	if out != string(EdgeCloudInit(hetz, []byte(geo), wg, waf)) {
		t.Error("two renders of the same input differ")
	}
	// Only the databases the Caddyfile names are required.
	if strings.Contains(out, "GeoLite2-ASN.mmdb") {
		t.Error("the ASN database is required although the Caddyfile does not name it")
	}
	// The GeoIP check and validate come before start, and each failure exits.
	gate, validate, start := strings.Index(out, `if [ -n "$missing" ]`), strings.Index(out, "if ! /usr/local/bin/caddy validate"), strings.LastIndex(out, "\n    "+enableCmd+"\n")
	if gate < 0 || validate < 0 || start < 0 || !(gate < validate && validate < start) {
		t.Fatalf("start is not gated: geoip %d, validate %d, start %d", gate, validate, start)
	}
	if strings.Count(out[gate:start], "exit 1") != 2 {
		t.Error("a failed check must exit 1 so cloud-init reports the error")
	}
	if strings.Contains(out, "caddy start") {
		t.Error("caddy start does not survive a reboot; Caddy must run under systemd")
	}
}

// Measured in a systemd container (Debian trixie, Caddy v2.11.9): the old
// `caddy start` answered 308 before a restart and nothing after it. The unit
// came back after the restart, ran as caddy with only NET_BIND_SERVICE and
// DAC_READ_SEARCH, read a root-owned 0600 key, and after the reload unit
// served the renewed certificate's serial.
func TestEdgeCloudInitRunsCaddyUnderSystemd(t *testing.T) {
	hetz, _ := Lookup("hetzner")
	out := string(EdgeCloudInit(hetz, []byte("example.com {\n}\n"), []byte("[Interface]\n"), nil))
	for _, want := range []string{
		"  - path: /etc/systemd/system/caddy.service\n",
		"  - path: /etc/systemd/system/flareover-caddy-reload.service\n",
		"  - path: /etc/systemd/system/flareover-caddy-reload.timer\n",
		"      User=caddy\n",
		"      ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile --adapter caddyfile\n",
		"      ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --force\n",
		"      AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH\n",
		"      CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH\n",
		"      Restart=on-failure\n",
		"      WantedBy=multi-user.target\n",
		"      ExecStart=/bin/systemctl reload caddy.service\n",
		"      OnCalendar=daily\n",
		"      WantedBy=timers.target\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("cloud-init lacks %q", want)
		}
	}
	// The user exists before the units are enabled.
	if u, e := strings.Index(out, "useradd --system"), strings.LastIndex(out, enableCmd); u < 0 || e < u {
		t.Errorf("useradd at %d, enable at %d: the caddy user must exist first", u, e)
	}
	if !strings.Contains(enableCmd, "enable --now caddy.service flareover-caddy-reload.timer") {
		t.Errorf("enableCmd = %q", enableCmd)
	}
}
