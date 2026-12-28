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

// A header or rewrite is AUTO exactly when the Caddyfile carries it, and it
// carries the literal: Caddy expands placeholders in header values and
// rewrite targets at request time ({env.NAME} is the edge's environment).
func TestTransformsAreGeneratedLiterallyOrMANUAL(t *testing.T) {
	rule := func(params map[string]any) cf.Rule {
		return cf.Rule{Description: "t", Expression: "true", Action: "rewrite", Enabled: true, ActionParams: params}
	}
	hdr := func(spec map[string]any) map[string]any {
		return map[string]any{"headers": map[string]any{"X-T": spec}}
	}
	cases := []struct {
		name, phase string
		params      map[string]any
		auto        bool
		line        string // a line the Caddyfile must hold, when AUTO
	}{
		{"placeholder in a response value", "http_response_headers_transform", hdr(map[string]any{"operation": "set", "value": "{env.HOME}"}), true, `header X-T "\{env.HOME\}"`},
		{"quote in a response value", "http_response_headers_transform", hdr(map[string]any{"operation": "add", "value": `say "hi"`}), true, `header +X-T "say \"hi\""`},
		{"placeholder in a request value", "http_request_late_transform", hdr(map[string]any{"operation": "set", "value": "{host}"}), true, `request_header X-T "\{host\}"`},
		{"dynamic request value", "http_request_late_transform", hdr(map[string]any{"operation": "set", "expression": "ip.src"}), false, ""},
		{"add on a request header", "http_request_late_transform", hdr(map[string]any{"operation": "add", "value": "v"}), false, ""},
		{"backslash in a value", "http_response_headers_transform", hdr(map[string]any{"operation": "set", "value": `a\b`}), false, ""},
		{"static rewrite", "http_request_transform", map[string]any{"uri": map[string]any{"path": map[string]any{"value": "/new"}}}, true, "rewrite /new"},
		{"brace in a rewrite", "http_request_transform", map[string]any{"uri": map[string]any{"path": map[string]any{"value": "/n/{env.HOME}"}}}, false, ""},
		{"space in a rewrite", "http_request_transform", map[string]any{"uri": map[string]any{"query": map[string]any{"value": "a=b c"}}}, false, ""},
	}
	for _, c := range cases {
		s := cf.Snapshot{}
		s.Zone.Name = "h.test"
		s.Settings.SSL = "full"
		s.DNSRecords = []cf.DNSRecord{{Type: "A", Name: "www.h.test", Content: "192.0.2.1", Proxied: true}}
		s.Rulesets = []cf.Ruleset{{ID: "t", Phase: c.phase, Rules: []cf.Rule{rule(c.params)}}}
		var got []report.Finding
		for _, f := range classify.Classify(s).Findings {
			if f.Kind == "transform" {
				got = append(got, f)
			}
		}
		if len(got) != 1 || (got[0].Verdict == report.Auto) != c.auto {
			t.Errorf("%s: transform findings %+v, want AUTO=%v", c.name, got, c.auto)
		}
		p, err := plan.Build(s, plan.Options{Decisions: map[string]string{"origin:www.h.test": "192.0.2.1:443"}})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		prof, _ := stack.Profile("caddy")
		arts, err := prof.Generate(p)
		if err != nil {
			t.Fatal(err)
		}
		var caddyfile string
		for _, a := range arts {
			if a.Path == "caddy/Caddyfile" {
				caddyfile = string(a.Content)
			}
		}
		emitted := strings.Contains(caddyfile, "X-T") || strings.Contains(caddyfile, "\trewrite ")
		if emitted != c.auto {
			t.Errorf("%s: emitted=%v, reported AUTO=%v:\n%s", c.name, emitted, c.auto, caddyfile)
		}
		if c.line != "" && !strings.Contains(caddyfile, "\t"+c.line+"\n") {
			t.Errorf("%s: Caddyfile lacks %q:\n%s", c.name, c.line, caddyfile)
		}
	}
}
