// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package certmate

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fabriziosalmi/flareover/internal/ir"
	"github.com/fabriziosalmi/flareover/internal/target/caddy"
	"regexp"
)

func TestIssueSendsDNS01AndCA(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/certificates/create") {
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &body)
			w.WriteHeader(202)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	err := NewClient(srv.URL, "tok").Issue(context.Background(), IssueRequest{
		Domain: "*.example.com", SANs: []string{"example.com"}, CA: "actalis",
	})
	if err != nil {
		t.Fatal(err)
	}
	if body["dns_provider"] != "powerdns" {
		t.Errorf("dns_provider = %v, want powerdns (wildcard needs DNS-01)", body["dns_provider"])
	}
	if body["ca_provider"] != "actalis" {
		t.Errorf("ca_provider = %v, want actalis (EU CA)", body["ca_provider"])
	}
	if body["domain"] != "*.example.com" {
		t.Errorf("domain = %v", body["domain"])
	}
}

func TestIssueIdempotentOnAlreadyExists(t *testing.T) {
	// CertMate rejects a duplicate create with 409 CERTIFICATE_ALREADY_EXISTS.
	// A re-run must be a success (the cert already exists = goal met), not a fail.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"Certificate for *.example.com already exists.","code":"CERTIFICATE_ALREADY_EXISTS"}`))
	}))
	defer srv.Close()

	err := NewClient(srv.URL, "t").Issue(context.Background(), IssueRequest{Domain: "*.example.com"})
	if err != nil {
		t.Fatalf("409 already-exists must be idempotent success, got: %v", err)
	}
}

func TestIssueOtherConflictStillErrors(t *testing.T) {
	// A 409 that is NOT the already-exists signal must still surface as an error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"account is locked","code":"ACCOUNT_LOCKED"}`))
	}))
	defer srv.Close()

	err := NewClient(srv.URL, "t").Issue(context.Background(), IssueRequest{Domain: "*.example.com"})
	if err == nil {
		t.Fatal("a non-already-exists 409 must not be swallowed")
	}
}

func TestDownloadReturnsMaterial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"fullchain_pem":"FULL","private_key_pem":"KEY","chain_pem":"CH","cert_pem":"CRT"}`))
	}))
	defer srv.Close()

	m, err := NewClient(srv.URL, "t").Download(context.Background(), "*.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if m.FullchainPEM != "FULL" || m.PrivateKeyPEM != "KEY" {
		t.Errorf("material = %+v", m)
	}
}

func TestEnsureReadyPolls(t *testing.T) {
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n < 2 {
			w.WriteHeader(404) // not ready yet
			return
		}
		_, _ = w.Write([]byte(`{"fullchain_pem":"F","private_key_pem":"K"}`))
	}))
	defer srv.Close()

	m, err := NewClient(srv.URL, "t").EnsureReady(context.Background(), "d", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if m.FullchainPEM != "F" {
		t.Error("expected material after polling")
	}
}

func TestPlanCertsWildcardConsolidation(t *testing.T) {
	// A plan with a wildcard site → ONE *.apex cert (with apex SAN), via DNS-01.
	p := ir.Plan{Zone: "example.com", Sites: []ir.Site{
		{Host: "*.example.com", TLS: ir.TLS{Wildcard: true}},
		{Host: "www.example.com"},
		{Host: "api.example.com"},
	}}
	certs := PlanCerts(p, "actalis", "prod", "")
	if len(certs) != 1 {
		t.Fatalf("wildcard plan should yield 1 cert, got %d", len(certs))
	}
	c := certs[0]
	if c.Domain != "*.example.com" || len(c.SANs) != 1 || c.SANs[0] != "example.com" {
		t.Errorf("wildcard cert = %+v", c)
	}
	if c.DNSProvider != "powerdns" || c.CA != "actalis" {
		t.Errorf("wildcard cert must default to DNS-01/powerdns + actalis: %+v", c)
	}
}

func TestPlanCertsDNSProviderOverride(t *testing.T) {
	// Pre-cutover bootstrap: NS still at the source, so the DNS-01 challenge must
	// be written to the SOURCE provider (cloudflare), not the target powerdns.
	p := ir.Plan{Zone: "example.com", Sites: []ir.Site{
		{Host: "*.example.com", TLS: ir.TLS{Wildcard: true}},
	}}
	certs := PlanCerts(p, "letsencrypt", "", "cloudflare")
	if len(certs) != 1 || certs[0].DNSProvider != "cloudflare" {
		t.Errorf("override must thread through to the request: %+v", certs)
	}
}

func TestPlanCertsPerHostWithoutWildcard(t *testing.T) {
	p := ir.Plan{Zone: "example.com", Sites: []ir.Site{
		{Host: "www.example.com"}, {Host: "api.example.com"},
	}}
	certs := PlanCerts(p, "letsencrypt", "", "")
	if len(certs) != 2 {
		t.Fatalf("no wildcard → per-host certs, got %d", len(certs))
	}
}

// Every certificate path the Caddyfile opens must be a certificate CertMate is
// asked for, and nothing else. Before, a wildcard zone requested only
// `*.<zone>` while each site read /etc/caddy/certs/<host>/, so no site had a
// certificate. A host two labels deep is not covered by the wildcard (RFC 6125)
// and must get its own.
func TestEveryCaddyCertPathIsACertRequest(t *testing.T) {
	site := func(h string) ir.Site {
		return ir.Site{Host: h, Origin: ir.Origin{Upstreams: []string{"192.0.2.1:443"}, Scheme: "https"}}
	}
	for _, tc := range []struct {
		name  string
		sites []ir.Site
		want  []string
	}{
		{"wildcard zone", []ir.Site{site("example.com"), site("*.example.com"), site("www.example.com"), site("a.b.example.com")},
			[]string{"*.example.com", "a.b.example.com"}},
		{"no wildcard", []ir.Site{site("example.com"), site("www.example.com")},
			[]string{"example.com", "www.example.com"}},
		{"wildcard below a subdomain", []ir.Site{site("*.dev.example.com"), site("www.example.com")},
			[]string{"*.dev.example.com", "www.example.com"}},
	} {
		p := ir.Plan{Zone: "example.com", Sites: tc.sites}
		var got []string
		for _, r := range PlanCerts(p, "letsencrypt", "", "") {
			got = append(got, r.Domain)
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: requested %v, want %v", tc.name, got, tc.want)
		}
		arts, err := caddy.Generator{}.Generate(p)
		if err != nil {
			t.Fatal(err)
		}
		requested := map[string]bool{}
		for _, d := range got {
			requested[d] = true
		}
		var cfile string
		for _, a := range arts {
			if strings.HasSuffix(a.Path, "Caddyfile") {
				cfile = string(a.Content)
			}
		}
		paths := regexp.MustCompile(`/etc/caddy/certs/([^/]+)/`).FindAllStringSubmatch(cfile, -1)
		if len(paths) == 0 {
			t.Fatalf("%s: no certificate path in the Caddyfile", tc.name)
		}
		for _, m := range paths {
			if !requested[m[1]] {
				t.Errorf("%s: Caddyfile reads %s, which is never requested (%v)", tc.name, m[1], got)
			}
		}
	}
}
