// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package plan_test

import (
	"testing"

	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/plan"
)

// A proxied host answered over IPv6 behind Cloudflare. With --edge-ip6 each
// de-proxied host gets one AAAA to the edge beside its A; without it, none.
func TestEdgeIPv6PublishesOneAAAAPerHost(t *testing.T) {
	s := cf.Snapshot{}
	s.Zone.Name = "v6.test"
	s.Settings.SSL = "full"
	s.DNSRecords = []cf.DNSRecord{
		{Type: "A", Name: "www.v6.test", Content: "192.0.2.1", Proxied: true},
		{Type: "AAAA", Name: "www.v6.test", Content: "2001:db8::1", Proxied: true},
		{Type: "AAAA", Name: "only6.v6.test", Content: "2001:db8::2", Proxied: true},
	}
	dec := map[string]string{"origin:www.v6.test": "192.0.2.1:80", "origin:only6.v6.test": "[2001:db8::2]:80"}
	count := func(edge6 string) map[string]int {
		p, err := plan.Build(s, plan.Options{EdgeIP: "203.0.113.10", EdgeIP6: edge6, Decisions: dec})
		if err != nil {
			t.Fatal(err)
		}
		n := map[string]int{}
		for _, r := range p.DNS.Records {
			n[r.Type+" "+r.Name+" "+r.Content]++
		}
		return n
	}
	with := count("2001:db8::10")
	for _, h := range []string{"www.v6.test", "only6.v6.test"} {
		if with["A "+h+" 203.0.113.10"] != 1 || with["AAAA "+h+" 2001:db8::10"] != 1 {
			t.Errorf("%s with --edge-ip6: %v, want one A and one AAAA to the edge", h, with)
		}
	}
	if len(with) != 4 {
		t.Errorf("with --edge-ip6: %d records, want 4: %v", len(with), with)
	}
	for k := range count("") {
		if k[:4] == "AAAA" {
			t.Errorf("without --edge-ip6 the plan carries %s", k)
		}
	}
}
