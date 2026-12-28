// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package plan_test

import (
	"testing"

	"github.com/fabriziosalmi/flareover/internal/classify"
	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/report"
)

// A grey-clouded CNAME at the apex is Cloudflare flattening. Copied as a
// CNAME it took over the apex: PowerDNS 4.9 answered CNAME to the MX, TXT and
// NS queries, and its API refused the zone. It is MANUAL and left out; the
// rest of the apex stays.
func TestFlattenedApexCNAMEIsReportedAndLeftOut(t *testing.T) {
	prio := 10
	s := cf.Snapshot{}
	s.Zone.Name = "Cname.Test"
	s.Settings.SSL = "full"
	s.DNSRecords = []cf.DNSRecord{
		{Type: "CNAME", Name: "cname.test.", Content: "target.example.net", TTL: 300},
		{Type: "MX", Name: "cname.test", Content: "mx.example.net", TTL: 300, Priority: &prio},
		{Type: "CNAME", Name: "www.cname.test", Content: "target.example.net", TTL: 300},
	}
	var apex *report.Finding
	for _, f := range classify.Classify(s).Findings {
		if f.Name == "CNAME cname.test." {
			f := f
			apex = &f
		}
	}
	if apex == nil || apex.Verdict != report.Manual {
		t.Fatalf("apex CNAME finding = %+v, want MANUAL", apex)
	}
	p, err := plan.Build(s, plan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, r := range p.DNS.Records {
		types = append(types, r.Type+" "+r.Name)
	}
	want := map[string]bool{"MX cname.test": true, "CNAME www.cname.test": true}
	if len(types) != 2 || !want[types[0]] || !want[types[1]] {
		t.Errorf("records = %v, want the MX and the www CNAME only", types)
	}
}
