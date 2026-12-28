// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package classify

import (
	"strings"
	"testing"

	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/report"
	"github.com/fabriziosalmi/flareover/internal/target/caddy"
)

// TestMinTLSFloor pins the TLS floor end to end. Caddy's `protocols` accepts
// only tls1.2 and tls1.3, so a Cloudflare floor of 1.0 or 1.1 (1.0 is the
// Cloudflare default) must be asked, never emitted verbatim: a `protocols
// tls1.0` line makes the whole Caddyfile fail to load.
func TestMinTLSFloor(t *testing.T) {
	cases := []struct {
		cfMin, answer string
		verdict       report.Verdict
		want          string // protocols value in the Caddyfile, "" for none
	}{
		{"1.0", "", report.Ask, "tls1.2"},
		{"1.0", "1.2", report.Ask, "tls1.2"},
		{"1.1", "1.3", report.Ask, "tls1.3"},
		{"1.2", "", report.Auto, "tls1.2"},
		{"1.3", "", report.Auto, "tls1.3"},
		{"", "", "", ""},
		{"9.9", "", report.Manual, ""},
	}
	for _, c := range cases {
		snap := cf.Snapshot{
			Zone:       cf.Zone{Name: "example.com"},
			DNSRecords: []cf.DNSRecord{{Type: "A", Name: "www.example.com", Content: "192.0.2.10", Proxied: true}},
			Settings:   cf.ZoneSettings{SSL: "full", MinTLSVersion: c.cfMin},
		}
		f := find(Classify(snap), "tls", "min-tls-version")
		switch {
		case c.verdict == "" && f != nil:
			t.Errorf("min %q: unexpected finding %+v", c.cfMin, f)
		case c.verdict != "" && (f == nil || f.Verdict != c.verdict):
			t.Errorf("min %q: finding %+v, want verdict %v", c.cfMin, f, c.verdict)
		case c.verdict == report.Ask && (f.Question == nil || f.Question.ID != "min-tls-floor" || f.Question.Default != "1.2"):
			t.Errorf("min %q: question %+v, want min-tls-floor defaulting to 1.2", c.cfMin, f.Question)
		}

		dec := map[string]string{"origin:www.example.com": "192.0.2.10:443"}
		if c.answer != "" {
			dec["min-tls-floor"] = c.answer
		}
		p, err := plan.Build(snap, plan.Options{Decisions: dec})
		if err != nil {
			t.Fatal(err)
		}
		arts, err := caddy.Generator{}.Generate(p)
		if err != nil {
			t.Fatal(err)
		}
		var cfile string
		for _, a := range arts {
			if strings.HasSuffix(a.Path, "Caddyfile") {
				cfile = string(a.Content)
			}
		}
		if strings.Contains(cfile, "tls1.0") || strings.Contains(cfile, "tls1.1") {
			t.Errorf("min %q: Caddyfile names a protocol Caddy rejects:\n%s", c.cfMin, cfile)
		}
		got := strings.Contains(cfile, "protocols "+c.want)
		if c.want == "" {
			got = !strings.Contains(cfile, "protocols")
		}
		if !got {
			t.Errorf("min %q answer %q: want protocols %q in:\n%s", c.cfMin, c.answer, c.want, cfile)
		}
	}
}

// TestNoCacheGenerated pins decision D1: every Cloudflare cache signal is
// MANUAL and the Caddyfile carries no cache directive. A zone-wide souin cache
// was measured serving a page fetched with a session cookie to anonymous
// visitors, so caching is only ever configured by hand.
func TestNoCacheGenerated(t *testing.T) {
	snap := cf.Snapshot{
		Zone:       cf.Zone{Name: "example.com"},
		DNSRecords: []cf.DNSRecord{{Type: "A", Name: "www.example.com", Content: "192.0.2.10", Proxied: true}},
		Settings:   cf.ZoneSettings{SSL: "full", CacheLevel: "aggressive", BrowserCacheTTL: 7200},
		PageRules: []cf.PageRule{{Target: "www.example.com/static/*", Status: "active",
			Actions: map[string]any{"cache_level": "cache_everything", "edge_cache_ttl": float64(3600)}}},
		Rulesets: []cf.Ruleset{{Phase: "http_request_cache_settings",
			Rules: []cf.Rule{{Description: "cache api", Expression: `true`, Action: "set_cache_settings", Enabled: true}}}},
	}
	for _, f := range Classify(snap).Findings {
		if f.Kind == "cache" && f.Verdict != report.Manual {
			t.Errorf("cache finding %s is %v, want MANUAL", f.Name, f.Verdict)
		}
	}
	for _, n := range []string{"edge-cache", "www.example.com/static/*", "cache api"} {
		if find(Classify(snap), "cache", n) == nil {
			t.Errorf("no cache finding %q", n)
		}
	}
	p, err := plan.Build(snap, plan.Options{Decisions: map[string]string{"origin:www.example.com": "192.0.2.10:443"}})
	if err != nil {
		t.Fatal(err)
	}
	arts, err := caddy.Generator{}.Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range arts {
		if strings.HasSuffix(a.Path, "Caddyfile") && strings.Contains(string(a.Content), "cache") {
			t.Errorf("Caddyfile carries a cache directive:\n%s", a.Content)
		}
	}
}
