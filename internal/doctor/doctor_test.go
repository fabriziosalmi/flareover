// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTokenStrength(t *testing.T) {
	cases := []struct {
		token string
		want  Status
	}{
		{"short", Fail}, // < 32
		{"flareover-certmate-demo-token-1234567890abcdef", Fail}, // contains "demo"
		{"aVeryLongButPerfectlyStrongBearerToken0001", OK},
	}
	for _, c := range cases {
		got := checkTokenStrength("tok", c.token).Status
		if got != c.want {
			t.Errorf("token %q: got %v want %v", c.token, got, c.want)
		}
	}
}

func TestGoNoGo(t *testing.T) {
	if !GoNoGo([]Check{{Status: OK}, {Status: Warn}}) {
		t.Error("OK + WARN must be GO")
	}
	if GoNoGo([]Check{{Status: OK}, {Status: Fail}}) {
		t.Error("any FAIL must be NO-GO")
	}
}

func TestPowerDNS(t *testing.T) {
	pdns := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`[{"id":"localhost"}]`))
	}))
	defer pdns.Close()
	if checks := Run(context.Background(), Options{PDNSURL: pdns.URL, PDNSKey: "k"}); !GoNoGo(checks) {
		t.Fatalf("accepted key: %+v", checks)
	}
	if GoNoGo(Run(context.Background(), Options{PDNSURL: pdns.URL, PDNSKey: "nope"})) {
		t.Error("a rejected PowerDNS key must be NO-GO")
	}
}

const cmToken = "aStrongEnoughBearerTokenValue00001"

// fakeCertMate answers like CertMate v2.61.1 did when measured: /api/settings
// returns every DNS provider credential as null even when it is configured,
// the provider's accounts say whether it is, and the CA accounts appear only
// in the web UI's settings.
func fakeCertMate(t *testing.T, email string, configured bool, caAccounts string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			_, _ = w.Write([]byte(`{"status": "healthy", "checks": {"settings": "ok"}}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+cmToken {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"Invalid or missing token"}`))
			return
		}
		switch r.URL.Path {
		case "/api/settings":
			fmt.Fprintf(w, `{"email":%q,"cloudflare_token":"","dns_provider":"powerdns","dns_providers":{"powerdns":{"api_url":null,"api_key":null}}}`, email)
		case "/api/dns/powerdns/accounts":
			fmt.Fprintf(w, `[{"account_id":"default","configured":%t,"provider":"powerdns"}]`, configured)
		case "/api/dns/cloudflare/accounts":
			_, _ = w.Write([]byte(`[]`))
		case "/api/web/settings":
			fmt.Fprintf(w, `{"email":%q,"ca_providers":%s}`, email, caAccounts)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func statusOf(checks []Check, name string) (Status, bool) {
	for _, c := range checks {
		if c.Name == name {
			return c.Status, true
		}
	}
	return 0, false
}

func TestCertMateChecksWhatProvisionNeeds(t *testing.T) {
	actalis := `{"actalis":{"accounts":{"default":{"email":"ca@example.net","eab_kid":"kid","eab_hmac":"********"}}}}`
	cases := []struct {
		name, email, token, dns, ca, caAccounts string
		configured                              bool
		line                                    string
		want                                    Status
	}{
		{"ready", "ops@example.net", cmToken, "", "", "null", true, "CertMate CA (letsencrypt)", OK},
		{"wrong token", "ops@example.net", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "", "", "null", true, "CertMate token", Fail},
		{"no token", "ops@example.net", "", "", "", "null", true, "CertMate token", Fail},
		{"provider not configured", "ops@example.net", cmToken, "", "", "null", false, "CertMate DNS-01 (powerdns)", Fail},
		{"other provider, no account", "ops@example.net", cmToken, "cloudflare", "", "null", true, "CertMate DNS-01 (cloudflare)", Fail},
		{"provider configured", "ops@example.net", cmToken, "", "", "null", true, "CertMate DNS-01 (powerdns)", OK},
		{"no email anywhere", "", cmToken, "", "", "null", true, "CertMate CA (letsencrypt)", Fail},
		{"email on the CA account", "", cmToken, "", "actalis", actalis, true, "CertMate CA (actalis)", OK},
		{"actalis without EAB", "ops@example.net", cmToken, "", "actalis", "null", true, "CertMate CA (actalis)", Fail},
	}
	for _, c := range cases {
		srv := fakeCertMate(t, c.email, c.configured, c.caAccounts)
		checks := Run(context.Background(), Options{CertMateURL: srv.URL, CertMateToken: c.token, CertMateDNS: c.dns, CA: c.ca})
		got, ok := statusOf(checks, c.line)
		if !ok || got != c.want {
			t.Errorf("%s: %q = %v (present %v), want %v\n%+v", c.name, c.line, got, ok, c.want, checks)
		}
		if (c.want == Fail) == GoNoGo(checks) {
			t.Errorf("%s: GO/NO-GO = %v with %q %v", c.name, GoNoGo(checks), c.line, c.want)
		}
	}
}

// fakeSPM answers like secure-proxy-manager v3.45.4 through its web UI: the
// API under /api/, and the dashboard's HTML with a 200 for any other path,
// /readyz included.
func fakeSPM(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/ready":
			_, _ = w.Write([]byte(`{"status":"ready"}`))
		case "/api/session":
			switch r.Header.Get("Authorization") {
			case "Bearer w":
				_, _ = w.Write([]byte(`{"data":{"scope":"write","via":"token"},"status":"success"}`))
			case "Bearer r":
				_, _ = w.Write([]byte(`{"data":{"scope":"read","via":"token"},"status":"success"}`))
			default:
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"code":"unauthorized","detail":"invalid API token","status":"error"}`))
			}
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><html lang="en"><head><title>Secure Proxy Manager</title></head></html>`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSPMReadinessAndToken(t *testing.T) {
	srv := fakeSPM(t)
	cases := []struct {
		token string
		want  Status
	}{{"w", OK}, {"r", Fail}, {"bogus", Fail}, {"", Warn}}
	for _, c := range cases {
		checks := Run(context.Background(), Options{SPMURL: srv.URL, SPMToken: c.token})
		if st, _ := statusOf(checks, "secure-proxy-manager"); st != OK {
			t.Errorf("token %q: readiness = %v, want OK: %+v", c.token, st, checks)
		}
		if st, ok := statusOf(checks, "secure-proxy-manager token"); !ok || st != c.want {
			t.Errorf("token %q: token line = %v, want %v: %+v", c.token, st, c.want, checks)
		}
	}
	// A URL that answers HTML for every path is not secure-proxy-manager.
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<!doctype html><html></html>`))
	}))
	defer html.Close()
	checks := Run(context.Background(), Options{SPMURL: html.URL})
	if st, _ := statusOf(checks, "secure-proxy-manager"); st != Fail || GoNoGo(checks) {
		t.Errorf("an HTML catch-all passed as a ready secure-proxy-manager: %+v", checks)
	}
}
