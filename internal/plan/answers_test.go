// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package plan_test

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/classify"
	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/report"
)

// TestEveryAnswerChangesThePlan holds an ASK to what it promises: the options
// are choices, so for every kind of question there is a zone where two
// different answers build two different plans. A question whose answer no
// generator reads (as "redirect-template" and "r2-migrate" were) fails here,
// because answering it settles the exit code while nothing was generated.
// One zone may legitimately build the same plan for both answers (the
// conformance zone already blocks CN with a custom rule, so hardening its CN
// challenge adds nothing), which is why the check is per kind of question.
func TestEveryAnswerChangesThePlan(t *testing.T) {
	variants := map[string]func(*cf.Snapshot){
		"as-is":      func(*cf.Snapshot) {},
		"ssl-strict": func(s *cf.Snapshot) { s.Settings.SSL = "strict" },
		"ssl-flex":   func(s *cf.Snapshot) { s.Settings.SSL = "flexible" },
		"ssl-off":    func(s *cf.Snapshot) { s.Settings.SSL = "off" },
		"tls-1.0":    func(s *cf.Snapshot) { s.Settings.MinTLSVersion = "1.0" },
		"https-off":  func(s *cf.Snapshot) { s.Settings.AlwaysUseHTTPS = nil },
		"challenge-rule": func(s *cf.Snapshot) {
			s.Rulesets = append(s.Rulesets, cf.Ruleset{Phase: "http_request_firewall_custom", Rules: []cf.Rule{{
				Description: "challenge wp-login", Expression: `http.request.uri.path eq "/wp-login.php"`,
				Action: "managed_challenge", Enabled: true,
			}}})
		},
	}
	fixtures := map[string]string{
		"example":     "../../testdata/fixtures/example.decisions.json",
		"conformance": "../../testdata/fixtures/conformance.decisions.json",
		"strict-ssl":  "",
	}
	seen := map[string]bool{}    // question kinds reached
	changes := map[string]bool{} // question kinds whose answer changed a plan
	for fx, decPath := range fixtures {
		base := map[string]string{}
		if decPath != "" {
			base = readDecisions(t, decPath)
		}
		for vn, mutate := range variants {
			s := readSnapshot(t, "../../testdata/fixtures/"+fx+".snapshot.json")
			mutate(&s)
			rep := classify.Classify(s)
			// Free-text questions (an origin) get a value, so every proxied
			// host builds a site and the answers below have something to act on.
			for _, f := range rep.Findings {
				if q := f.Question; q != nil && strings.HasPrefix(q.Options[0], "<") && base[q.ID] == "" {
					base[q.ID] = "192.0.2.1:443"
				}
			}
			for _, f := range rep.Findings {
				q := f.Question
				if f.Verdict != report.Ask || q == nil || strings.HasPrefix(q.Options[0], "<") {
					continue
				}
				kind := strings.SplitN(q.ID, ":", 2)[0]
				seen[kind] = true
				built := map[string]string{}
				for _, opt := range q.Options {
					dec := map[string]string{}
					for k, v := range base {
						dec[k] = v
					}
					dec[q.ID] = opt
					p, err := plan.Build(s, plan.Options{EdgeIP: "203.0.113.1", CA: "letsencrypt", Decisions: dec})
					if err != nil {
						t.Fatalf("%s/%s %s=%s: %v", fx, vn, q.ID, opt, err)
					}
					b, _ := json.Marshal(p)
					built[opt] = string(b)
				}
				for i := 1; i < len(q.Options); i++ {
					if built[q.Options[i]] != built[q.Options[0]] {
						changes[kind] = true
					}
				}
			}
		}
	}
	var dead []string
	for kind := range seen {
		if !changes[kind] {
			dead = append(dead, kind)
		}
	}
	sort.Strings(dead)
	if len(dead) > 0 {
		t.Errorf("no answer to %v changes any plan: the question offers a choice that generates nothing", dead)
	}
	// The fixtures must keep reaching every question, or this test would pass
	// by checking nothing.
	want := []string{"challenge-as-block", "dnssec-ds-update", "enable-https", "flexible-origin-scheme",
		"min-tls-floor", "origin-verify", "plain-http", "ua-challenge-as-block", "waf-challenge"}
	var missing []string
	for _, id := range want {
		if !seen[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("no fixture variant asks %v", missing)
	}
}
