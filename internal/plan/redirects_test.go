// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package plan_test

import (
	"strings"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/classify"
	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/report"
	"github.com/fabriziosalmi/flareover/internal/stack"
)

func redirectZone() cf.Snapshot {
	s := cf.Snapshot{}
	s.Zone.Name = "r.test"
	s.Settings.SSL = "full"
	on := cf.OnOff(true)
	s.Settings.AlwaysUseHTTPS = &on
	for _, h := range []string{"www.r.test", "old.r.test"} {
		s.DNSRecords = append(s.DNSRecords, cf.DNSRecord{Type: "A", Name: h, Content: "192.0.2.1", Proxied: true})
	}
	s.DNSRecords = append(s.DNSRecords, cf.DNSRecord{Type: "A", Name: "grey.r.test", Content: "192.0.2.1"})
	return s
}

func singleRedirect(expr, target string, fv map[string]any) cf.Rule {
	if fv == nil {
		fv = map[string]any{}
	}
	fv["target_url"] = map[string]any{"value": target}
	return cf.Rule{Description: "sr " + expr, Expression: expr, Action: "redirect", Enabled: true,
		ActionParams: map[string]any{"from_value": fv}}
}

func forward(target, url string, status float64, prio int) cf.PageRule {
	return cf.PageRule{Target: target, Status: "active", Priority: prio,
		Actions: map[string]any{"forwarding_url": map[string]any{"url": url, "status_code": status}}}
}

// redirectOutcome builds the zone and returns the redirect findings and the
// Caddyfile's redir lines.
func redirectOutcome(t *testing.T, s cf.Snapshot) ([]report.Finding, []string) {
	t.Helper()
	var finds []report.Finding
	for _, f := range classify.Classify(s).Findings {
		if f.Kind == "redirect" && !strings.Contains(f.Rationale, "Always Use HTTPS") {
			finds = append(finds, f)
		}
	}
	dec := map[string]string{"origin:www.r.test": "192.0.2.1:443", "origin:old.r.test": "192.0.2.1:443"}
	p, err := plan.Build(s, plan.Options{Decisions: dec})
	if err != nil {
		t.Fatal(err)
	}
	prof, _ := stack.Profile("caddy")
	arts, err := prof.Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, a := range arts {
		if a.Path != "caddy/Caddyfile" {
			continue
		}
		for _, l := range strings.Split(string(a.Content), "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "redir ") || strings.Contains(l, "path_regexp") {
				lines = append(lines, l)
			}
		}
	}
	return finds, lines
}

// A redirect is reported AUTO exactly when the Caddyfile carries it, and it
// carries Cloudflare's semantics: a literal Location, the query only when
// asked for, status 301 by default.
func TestRedirectsReportedAutoAreGenerated(t *testing.T) {
	dr := func(rules ...cf.Rule) []cf.Ruleset {
		return []cf.Ruleset{{ID: "d", Phase: "http_request_dynamic_redirect", Rules: rules}}
	}
	cases := []struct {
		name   string
		rules  []cf.Rule
		prs    []cf.PageRule
		auto   int
		manual int
		lines  []string
	}{
		{name: "host move, default status",
			rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "https://new.example.net/", nil)},
			auto:  1, lines: []string{"redir https://new.example.net/ 301"}},
		{name: "preserve_query_string",
			rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "https://new.example.net/l", map[string]any{"status_code": float64(302), "preserve_query_string": true})},
			auto:  1, lines: []string{"redir https://new.example.net/l{?query} 302"}},
		{name: "path expression", rules: []cf.Rule{singleRedirect(`http.request.uri.path eq "/old"`, "https://www.r.test/new", nil)}, manual: 1},
		{name: "grey-clouded host", rules: []cf.Rule{singleRedirect(`http.host eq "grey.r.test"`, "https://new.example.net/", nil)}, manual: 1},
		{name: "placeholder in target", rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "https://new.example.net/{env.SECRET}", nil)}, manual: 1},
		{name: "relative target", rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "/new", nil)}, manual: 1},
		{name: "dollar digit in target", rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "https://new.example.net/$1", nil)}, manual: 1},
		{name: "status not a redirect", rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "https://new.example.net/", map[string]any{"status_code": float64(200)})}, manual: 1},
		{name: "query in target with preserve",
			rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "https://new.example.net/?a=1", map[string]any{"preserve_query_string": true})}, manual: 1},
		{name: "second rule on the same host",
			rules: []cf.Rule{singleRedirect(`http.host eq "old.r.test"`, "https://a.example.net/", nil), singleRedirect(`http.host eq "old.r.test"`, "https://b.example.net/", nil)},
			auto:  1, manual: 1, lines: []string{"redir https://a.example.net/ 301"}},

		{name: "page rule with a trailing $1 carries the query",
			prs:  []cf.PageRule{forward("www.r.test/old/*", "https://www.r.test/new/$1", 301, 1)},
			auto: 1, lines: []string{"@rd0 path_regexp rd0 ^/old/(.*)$", "redir @rd0 https://www.r.test/new/{re.rd0.1}{?query} 301"}},
		{name: "page rule catch-all without $1 is fixed",
			prs:  []cf.PageRule{forward("www.r.test/*", "https://elsewhere.example.net/", 301, 1)},
			auto: 1, lines: []string{"redir https://elsewhere.example.net/ 301"}},
		{name: "page rule catch-all with $1",
			prs:  []cf.PageRule{forward("www.r.test/*", "https://n.example.net/$1", 302, 1)},
			auto: 1, lines: []string{"@rd0 path_regexp rd0 ^/(.*)$", "redir @rd0 https://n.example.net/{re.rd0.1}{?query} 302"}},
		{name: "page rule with a wildcard host", prs: []cf.PageRule{forward("*r.test/old/*", "https://www.r.test/$2", 301, 1)}, manual: 1},
		{name: "page rule limited to a scheme", prs: []cf.PageRule{forward("http://www.r.test/old/*", "https://www.r.test/$1", 301, 1)}, manual: 1},
		{name: "page rule matching the query", prs: []cf.PageRule{forward("www.r.test/p?id=*", "https://www.r.test/$1", 301, 1)}, manual: 1},
		{name: "page rule reference past the wildcards", prs: []cf.PageRule{forward("www.r.test/old/*", "https://www.r.test/$2", 301, 1)}, manual: 1},
		{name: "page rule trailing wildcard inside the URL", prs: []cf.PageRule{forward("www.r.test/old/*", "https://www.r.test/$1/x", 301, 1)}, manual: 1},
		{name: "page rule escaped dollar", prs: []cf.PageRule{forward("www.r.test/old/*", `https://www.r.test/\$1`, 301, 1)}, manual: 1},
		{name: "page rule status 307", prs: []cf.PageRule{forward("www.r.test/old/*", "https://www.r.test/", 307, 1)}, manual: 1},
		{name: "overlapping page rules: the higher priority is generated",
			prs:  []cf.PageRule{forward("www.r.test/*", "https://a.example.net/", 301, 2), forward("www.r.test/old/*", "https://b.example.net/", 301, 1)},
			auto: 1, manual: 1, lines: []string{"redir https://a.example.net/ 301"}},
		{name: "a higher non-forwarding page rule shadows a forward",
			prs: []cf.PageRule{{Target: "www.r.test/*", Status: "active", Priority: 2, Actions: map[string]any{"cache_level": "bypass"}},
				forward("www.r.test/old/*", "https://b.example.net/", 301, 1)},
			manual: 1},
		{name: "disjoint page rules are both generated",
			prs:  []cf.PageRule{forward("www.r.test/a/*", "https://a.example.net/", 301, 2), forward("www.r.test/b", "https://b.example.net/", 302, 1)},
			auto: 2, lines: []string{"redir /a/* https://a.example.net/ 301", "redir /b https://b.example.net/ 302"}},
		{name: "page rule on a host a Single Redirect takes whole",
			rules: []cf.Rule{singleRedirect(`http.host eq "www.r.test"`, "https://new.example.net/", nil)},
			prs:   []cf.PageRule{forward("www.r.test/old/*", "https://b.example.net/", 301, 1)},
			auto:  1, manual: 1, lines: []string{"redir https://new.example.net/ 301"}},
	}
	for _, c := range cases {
		s := redirectZone()
		if c.rules != nil {
			s.Rulesets = dr(c.rules...)
		}
		s.PageRules = c.prs
		finds, lines := redirectOutcome(t, s)
		auto, manual := 0, 0
		for _, f := range finds {
			switch f.Verdict {
			case report.Auto:
				auto++
			case report.Manual:
				manual++
			}
		}
		if auto != c.auto || manual != c.manual {
			t.Errorf("%s: %d AUTO and %d MANUAL redirect findings, want %d and %d: %+v", c.name, auto, manual, c.auto, c.manual, finds)
		}
		if strings.Join(lines, "\n") != strings.Join(c.lines, "\n") {
			t.Errorf("%s: redir lines\n%s\nwant\n%s", c.name, strings.Join(lines, "\n"), strings.Join(c.lines, "\n"))
		}
	}
}
