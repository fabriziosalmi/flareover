// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package plan_test

import (
	"errors"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/target/certmate"
)

// Actalis issues no wildcard over ACME (guide.actalis.com/faq/SSL/ACME), and
// a free account only single-name certificates. Before, --ca actalis asked
// CertMate for *.<zone> plus the apex, which Actalis refuses mid-provision.
func TestActalisIsNeverAskedForAWildcard(t *testing.T) {
	// The example zone's Cloudflare edge certificate is a wildcard: with a
	// CA that issues one it stays one certificate, with Actalis each host
	// gets its own, with no extra names.
	s := load(t)
	for _, ca := range []string{"actalis", "Actalis", " actalis "} {
		opts := buildPlan(t, s)
		opts.CA = ca
		p, err := plan.Build(s, opts)
		if err != nil {
			t.Fatalf("--ca %q: %v", ca, err)
		}
		for _, rq := range certmate.PlanCerts(p, "actalis", "", "") {
			if rq.Domain[0] == '*' || len(rq.SANs) > 0 {
				t.Errorf("--ca %q requests %s with SANs %v", ca, rq.Domain, rq.SANs)
			}
		}
		for _, site := range p.Sites {
			if site.TLS.CA != "actalis" {
				t.Errorf("--ca %q: site %s has CA %q, want actalis", ca, site.Host, site.TLS.CA)
			}
		}
	}
	opts := buildPlan(t, s)
	opts.CA = "letsencrypt"
	p, err := plan.Build(s, opts)
	if err != nil {
		t.Fatal(err)
	}
	if reqs := certmate.PlanCerts(p, "letsencrypt", "", ""); len(reqs) != 1 || reqs[0].Domain != "*.example.com" {
		t.Errorf("letsencrypt keeps the one wildcard: got %+v", reqs)
	}

	// A proxied *.<zone> host cannot be served without a wildcard: refused.
	conf := readSnapshot(t, "../../testdata/fixtures/conformance.snapshot.json")
	dec := readDecisions(t, "../../testdata/fixtures/conformance.decisions.json")
	if _, err := plan.Build(conf, plan.Options{CA: "actalis", Decisions: dec}); !errors.Is(err, plan.ErrCANoWildcard) {
		t.Errorf("a *.<zone> site with --ca actalis: err = %v, want ErrCANoWildcard", err)
	}
}
