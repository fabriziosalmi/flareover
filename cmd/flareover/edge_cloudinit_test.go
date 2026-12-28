// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// prepare hands the generated caddy-waf files to the edge cloud-init, so the
// edge reads the same rules.json and ip_blacklist.txt that prepare wrote.
func TestEdgeCloudInitCarriesTheGeneratedWAFFiles(t *testing.T) {
	out := t.TempDir()
	silence(t)
	cmdPrepare([]string{fixture(t, "example.snapshot.json"), "--decisions", fixture(t, "example.decisions.json"),
		"--edge-ip", "192.0.2.1", "--mesh-edge", "203.0.113.10:51820", "--edge-provider", "hetzner", "--out", out})
	ci, err := os.ReadFile(filepath.Join(out, "edge", "cloud-init.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rules.json", "ip_blacklist.txt"} {
		b, err := os.ReadFile(filepath.Join(out, "caddy-waf", name))
		if err != nil {
			t.Fatal(err)
		}
		first := strings.SplitN(strings.TrimSpace(string(b)), "\n", 2)[0]
		want := "  - path: /etc/caddy/waf/" + name + "\n    permissions: '0644'\n    content: |\n      " + first
		if !strings.Contains(string(ci), want) {
			t.Errorf("cloud-init does not write the generated %s to /etc/caddy/waf", name)
		}
	}
}
