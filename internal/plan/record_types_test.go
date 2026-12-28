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
)

// A record type no generator renders was copied as Cloudflare's content and
// called AUTO. On PowerDNS 4.9.17 the PTR came back as
// host.types.test.types.test. (no trailing dot), and a URI line without its
// priority made load-zone refuse the whole zone. They are MANUAL now, and left
// out; the mapped types are untouched.
func TestUnmappedRecordTypesAreReportedAndLeftOut(t *testing.T) {
	prio := 10
	s := cf.Snapshot{}
	s.Zone.Name = "types.test"
	s.Settings.SSL = "full"
	mapped := []cf.DNSRecord{
		{Type: "A", Name: "types.test", Content: "192.0.2.1"},
		{Type: "AAAA", Name: "types.test", Content: "2001:db8::1"},
		{Type: "CNAME", Name: "www.types.test", Content: "types.test"},
		{Type: "NS", Name: "sub.types.test", Content: "ns1.example.net"},
		{Type: "MX", Name: "types.test", Content: "mx.example.net", Priority: &prio},
		{Type: "SRV", Name: "_sip._tcp.types.test", Content: "5 5060 sip.types.test", Priority: &prio},
		{Type: "TXT", Name: "types.test", Content: `"v=spf1 -all"`},
		{Type: "caa", Name: "types.test", Content: `0 issue "letsencrypt.org"`},
	}
	unmapped := []cf.DNSRecord{
		{Type: "PTR", Name: "1.types.test", Content: "host.types.test"},
		{Type: "URI", Name: "_ftp._tcp.types.test", Content: `1 "ftp://ftp.types.test/"`, Priority: &prio},
		{Type: "HTTPS", Name: "types.test", Content: `1 . alpn="h2"`},
		{Type: "LOC", Name: "loc.types.test", Content: "51 30 12.748 N 0 7 39.611 W 0.00m 0.00m 0.00m 0.00m"},
	}
	s.DNSRecords = append(append([]cf.DNSRecord{}, mapped...), unmapped...)

	verdict := map[string]report.Verdict{}
	for _, f := range classify.Classify(s).Findings {
		if f.Kind == "dns" {
			verdict[f.Name] = f.Verdict
		}
	}
	for _, r := range mapped {
		if v := verdict[r.Type+" "+r.Name]; v != report.Auto {
			t.Errorf("%s %s: %s, want AUTO", r.Type, r.Name, v)
		}
	}
	for _, r := range unmapped {
		if v := verdict[r.Type+" "+r.Name]; v != report.Manual {
			t.Errorf("%s %s: %s, want MANUAL", r.Type, r.Name, v)
		}
	}
	p, err := plan.Build(s, plan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.DNS.Records) != len(mapped) {
		t.Errorf("plan has %d records, want the %d mapped ones", len(p.DNS.Records), len(mapped))
	}
	for _, r := range p.DNS.Records {
		switch strings.ToUpper(r.Type) {
		case "PTR", "URI", "HTTPS", "LOC":
			t.Errorf("plan carries %s %s", r.Type, r.Name)
		}
	}
}
