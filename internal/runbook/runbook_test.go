// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package runbook

import (
	"strings"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/ir"
	"github.com/fabriziosalmi/flareover/internal/report"
)

func TestGenerate(t *testing.T) {
	rep := report.Report{Zone: "example.com", Findings: []report.Finding{
		{Kind: "worker", Name: "api/*", Verdict: report.Manual, Rationale: "edge code"},
		{Kind: "dns", Name: "A example.com", Verdict: report.Ask, Rationale: "origin?",
			Question: &report.Question{Prompt: "Origin?", Default: ""}},
		{Kind: "tls", Name: "hsts", Verdict: report.Auto, Rationale: "ok"},
	}}
	p := ir.Plan{Zone: "example.com", DNS: ir.DNSZone{DNSSEC: true, Records: make([]ir.DNSRecord, 3)},
		Sites: make([]ir.Site, 2)}
	md := string(Generate(rep, p, []string{"caddy/Caddyfile", "powerdns/example.com.zone"}, nil))

	// Report header + the found→became table + MANUAL/ASK sections + gated cutover.
	for _, want := range []string{
		"Migration report", "Cloudflare elements found", "migrated as Cloudflare had them", "mapped automatically",
		"What we found on Cloudflare", "✅ AUTO", "✋ MANUAL", "⚠️ ASK",
		"Handle by hand (MANUAL)", "worker", "edge code",
		"Decisions required (ASK)", "Origin?",
		"flareover present", "GATE: PASS", "Rollback",
		"DNSSEC", "caddy/Caddyfile",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("MIGRATION.md missing %q", want)
		}
	}
}

// MIGRATION.md says what prepare's exit code says: an answered ASK is a
// decision taken, with its answer, not a decision required; a PARTIAL is
// counted apart from what migrated as Cloudflare had it; and the provision
// command it prints carries the flags provision requires.
func TestGenerateTellsAnsweredFromOpenAndPartialFromExact(t *testing.T) {
	q := func(id string) *report.Question {
		return &report.Question{ID: id, Prompt: "Pick " + id + "?", Default: "a"}
	}
	rep := report.Report{Zone: "example.com", Findings: []report.Finding{
		{Kind: "tls", Name: "hsts", Verdict: report.Auto, Rationale: "ok"},
		{Kind: "waf-managed", Name: "owasp", Verdict: report.Auto, Rationale: "PARTIAL: not identical"},
		{Kind: "tls", Name: "floor", Verdict: report.Ask, Question: q("min-tls-floor")},
		{Kind: "dns", Name: "A x", Verdict: report.Ask, Question: q("origin:x")},
	}}
	md := string(Generate(rep, ir.Plan{Zone: "example.com"}, nil, map[string]string{"min-tls-floor": "1.0", "origin:x": " "}))
	for _, want := range []string{
		"**1 migrated as Cloudflare had them** (AUTO), **1 migrated with a stated difference** (AUTO, PARTIAL)",
		"**1** decided by your answers and **1** still open (ASK)",
		"| ✅ AUTO (PARTIAL) | waf-managed `owasp`",
		"| ⚠️ ASK (answered) | tls `floor`", "Answered: 1.0.",
		"## Decisions taken (ASK)", "- **tls** `floor`: Pick min-tls-floor? **1.0**",
		"## Decisions required (ASK)", "- **dns** `A x`: Pick origin:x?",
		"--nameservers", "--edge-ip",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("MIGRATION.md missing %q\n%s", want, md)
		}
	}
	req := md[strings.Index(md, "## Decisions required"):]
	if strings.Contains(req[:strings.Index(req, "\n\n## ")], "floor") {
		t.Error("an answered ASK is listed as a decision required")
	}
}
