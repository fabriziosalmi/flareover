// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package caddy

import (
	"os"
	"strings"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/ir"
)

func samplePlan() ir.Plan {
	return ir.Plan{
		Zone: "example.com",
		Sites: []ir.Site{{
			Host:    "example.com",
			Origin:  ir.Origin{Upstreams: []string{"10.44.44.20:8080"}, Scheme: "https", VerifyTLS: false},
			TLS:     ir.TLS{Provider: "certmate", MinVersion: "1.2", HSTS: &ir.HSTS{MaxAge: 31536000, IncludeSubDomains: true}},
			Headers: []ir.HeaderOp{{Phase: "response", Op: "set", Name: "X-Frame-Options", Value: "DENY"}},
			Redirects: []ir.Redirect{
				{Match: "*", To: "https://www.example.com", Status: 301},
				{Match: "/old/*", To: "https://example.com/new/$1", Status: 301},
			},
		}},
		WAF: ir.WAFPolicy{
			ManagedOWASP: true,
			CustomRules:  []ir.WAFRule{{Description: "block bad UA", Pattern: "(?i)badbot", Targets: []string{"HEADERS:User-Agent"}, Action: "block", Score: 10}},
			RateLimits:   []ir.RateLimit{{Requests: 20, Window: 60, Paths: []string{"^/login$"}}},
		},
	}
}

func generate(t *testing.T) string {
	t.Helper()
	arts, err := Generator{}.Generate(samplePlan())
	if err != nil {
		t.Fatal(err)
	}
	if len(arts) != 1 {
		t.Fatalf("artifacts = %d, want 1", len(arts))
	}
	return string(arts[0].Content)
}

// TestNoCloudflareCaptureSyntax is the 0% FP guard: Cloudflare's `$1` capture
// must never survive into a Caddyfile (it would silently break the redirect).
func TestNoCloudflareCaptureSyntax(t *testing.T) {
	out := generate(t)
	if strings.Contains(out, "/new/$1") {
		t.Error("Caddyfile leaked Cloudflare capture syntax $1")
	}
	if !strings.Contains(out, "path_regexp") || !strings.Contains(out, "{re.rd") {
		t.Error("capture redirect was not translated to a path_regexp matcher")
	}
}

func TestCaddyfileEssentials(t *testing.T) {
	out := generate(t)
	wants := []string{
		"order waf first",
		"example.com {",
		"reverse_proxy https://10.44.44.20:8080",
		"tls_insecure_skip_verify",            // https origin, no verify
		"Strict-Transport-Security",           // HSTS
		"protocols tls1.2",                    // min TLS floor
		`header X-Frame-Options "DENY"`,       // header transform
		"import waf",                          // WAF snippet
		"order redir before waf",              // Single Redirects run before the WAF
		"redir https://www.example.com 301\n", // a static target is a literal Location
		"rate_limit {",
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("Caddyfile missing %q\n---\n%s", w, out)
		}
	}
}

func TestRedirectOrdering(t *testing.T) {
	out := generate(t)
	specific := strings.Index(out, "path_regexp")
	catchall := strings.Index(out, "redir https://www.example.com 301")
	if specific == -1 || catchall == -1 || specific > catchall {
		t.Errorf("specific redirect must precede catch-all (specific=%d catchall=%d)", specific, catchall)
	}
}

// The Location is literal; the query string is added only when asked
// (preserve_query_string, or a trailing Page Rule wildcard), with {?query}
// so a request without one gets no stray "?".
func TestRedirectQuery(t *testing.T) {
	cases := []struct {
		r    ir.Redirect
		want string
	}{
		{ir.Redirect{Match: "*", To: "https://n.example/", Status: 301}, "\tredir https://n.example/ 301\n"},
		{ir.Redirect{Match: "*", To: "https://n.example/l", Status: 302, KeepQuery: true}, "\tredir https://n.example/l{?query} 302\n"},
		{ir.Redirect{Match: "/*", To: "https://n.example/", Status: 301}, "\tredir https://n.example/ 301\n"},
		{ir.Redirect{Match: "/*", To: "https://n.example/$1", Status: 301, KeepQuery: true},
			"\t@rd0 path_regexp rd0 ^/(.*)$\n\tredir @rd0 https://n.example/{re.rd0.1}{?query} 301\n"},
		{ir.Redirect{Match: "/fixed", To: "https://n.example/t", Status: 302}, "\tredir /fixed https://n.example/t 302\n"},
	}
	for _, c := range cases {
		if got := renderRedirect(0, c.r); got != c.want {
			t.Errorf("renderRedirect(%+v) = %q, want %q", c.r, got, c.want)
		}
	}
}

// caddyQuote's token reads back as the literal (measured on the pinned build
// in the conformance case headers): braces and quotes escaped, nothing else.
func TestCaddyQuote(t *testing.T) {
	for in, want := range map[string]string{
		"plain":             `"plain"`,
		"{env.HOME}":        `"\{env.HOME\}"`,
		`say "hi"`:          `"say \"hi\""`,
		`{"group":"g"}`:     `"\{\"group\":\"g\"\}"`,
		"caf\u00e9 \u00a0x": "\"caf\u00e9 \u00a0x\"",
	} {
		if got := caddyQuote(in); got != want {
			t.Errorf("caddyQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestDeterministic(t *testing.T) {
	a := generate(t)
	b := generate(t)
	if a != b {
		t.Error("Caddyfile generation is not deterministic")
	}
}

func TestReverseProxyOriginOverride(t *testing.T) {
	plan := ir.Plan{
		Zone: "example.com",
		Sites: []ir.Site{{
			Host:   "app.example.com",
			Origin: ir.Origin{Upstreams: []string{"backend.internal:8443"}, Scheme: "https", VerifyTLS: true, HostHeader: "app.origin", SNI: "backend.tls"},
			TLS:    ir.TLS{Provider: "certmate"},
		}},
	}
	arts, err := Generator{}.Generate(plan)
	if err != nil {
		t.Fatal(err)
	}
	out := string(arts[0].Content)
	for _, w := range []string{"reverse_proxy https://backend.internal:8443", "header_up Host app.origin", "tls_server_name backend.tls"} {
		if !strings.Contains(out, w) {
			t.Errorf("Caddyfile missing %q\n---\n%s", w, out)
		}
	}
}

func TestMatcherGuardedHeader(t *testing.T) {
	plan := ir.Plan{
		Zone: "example.com",
		Sites: []ir.Site{{
			Host:   "example.com",
			Origin: ir.Origin{Upstreams: []string{"10.0.0.1:80"}, Scheme: "http"},
			TLS:    ir.TLS{Provider: "certmate"},
			Headers: []ir.HeaderOp{
				{Phase: "response", Op: "set", Name: "X-Global", Value: "g"},                   // unscoped → flat
				{Phase: "response", Op: "set", Name: "X-Api", Value: "a", Match: "path /api*"}, // path-scoped → matcher
			},
		}},
	}
	arts, err := Generator{}.Generate(plan)
	if err != nil {
		t.Fatal(err)
	}
	out := string(arts[0].Content)
	for _, w := range []string{`header X-Global "g"`, "@h0 path /api*", `header @h0 X-Api "a"`} {
		if !strings.Contains(out, w) {
			t.Errorf("Caddyfile missing %q\n---\n%s", w, out)
		}
	}
}

// TestOriginTrustedCARendered pins #12's render side: a verified origin with a
// private replacement-cert CA emits tls_trusted_ca_certs and never skips
// verification.
func TestOriginTrustedCARendered(t *testing.T) {
	plan := ir.Plan{Zone: "example.com", Sites: []ir.Site{{
		Host:   "example.com",
		Origin: ir.Origin{Upstreams: []string{"10.0.0.9:443"}, Scheme: "https", VerifyTLS: true, TrustedCA: "/etc/caddy/origin-ca.pem"},
		TLS:    ir.TLS{Provider: "certmate"},
	}}}
	arts, err := Generator{}.Generate(plan)
	if err != nil {
		t.Fatal(err)
	}
	out := string(arts[0].Content)
	if !strings.Contains(out, "tls_trusted_ca_certs /etc/caddy/origin-ca.pem") {
		t.Errorf("verified origin with a trusted CA must emit tls_trusted_ca_certs:\n%s", out)
	}
	if strings.Contains(out, "tls_insecure_skip_verify") {
		t.Error("a verified origin must NOT skip verification")
	}
}

func TestScopedProxyEmission(t *testing.T) {
	plan := ir.Plan{Zone: "example.com", Sites: []ir.Site{{
		Host:   "example.com",
		Origin: ir.Origin{Upstreams: []string{"10.0.0.1:80"}, Scheme: "http"},
		TLS:    ir.TLS{Provider: "certmate"},
		ScopedProxies: []ir.ScopedProxy{{
			Match:  "path /api*",
			Origin: ir.Origin{Upstreams: []string{"api.internal:8443"}, Scheme: "https", VerifyTLS: true},
		}},
	}}}
	arts, err := Generator{}.Generate(plan)
	if err != nil {
		t.Fatal(err)
	}
	out := string(arts[0].Content)
	scoped := strings.Index(out, "reverse_proxy @p0 https://api.internal:8443")
	deflt := strings.Index(out, "reverse_proxy http://10.0.0.1:80")
	if scoped < 0 || deflt < 0 || scoped > deflt {
		t.Errorf("scoped proxy must precede the catch-all default:\n%s", out)
	}
	if !strings.Contains(out, "@p0 path /api*") {
		t.Error("named path matcher missing")
	}
}

// TestWAFDirectivesCaddyWAFAccepts pins the caddy-waf directive shapes measured
// against caddy-waf v0.4.19: block_asns and block_countries take the GeoLite2
// database path as their first argument (a bare ASN there is read as a path and
// the filter answers 403 to every request), there is no ip_whitelist_file
// directive (Caddy refuses to start on it), and an allowlisted peer must skip the
// whole WAF, as a Cloudflare allow rule skips every security check.
func TestWAFDirectivesCaddyWAFAccepts(t *testing.T) {
	p := ir.Plan{
		Zone:  "example.com",
		Sites: []ir.Site{{Host: "example.com", Origin: ir.Origin{Upstreams: []string{"10.0.0.1:80"}, Scheme: "http"}}},
		WAF: ir.WAFPolicy{
			BlockASNs:      []int{64512},
			BlockCountries: []string{"CN"},
			AllowIPs:       []string{"203.0.113.5", "2001:db8::/32"},
			RateLimits:     []ir.RateLimit{{Requests: 5, Window: 10, All: true}},
		},
	}
	arts, err := Generator{}.Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	out := string(arts[0].Content)
	for _, w := range []string{
		"block_asns " + GeoASNDB + " 64512",
		"block_countries " + GeoCountryDB + " CN",
		"@waf_scope not remote_ip 203.0.113.5 2001:db8::/32",
		"waf @waf_scope {",
		"match_all_paths true",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("Caddyfile missing %q\n---\n%s", w, out)
		}
	}
	for _, bad := range []string{"ip_whitelist_file", "whitelist_file", "block_asns 64512", "GeoLite2-Country.mmdb CN"} {
		if strings.Contains(out, " "+bad) || strings.Contains(out, "\t"+bad) {
			t.Errorf("Caddyfile carries %q, which caddy-waf rejects or misreads\n---\n%s", bad, out)
		}
	}
	if !strings.Contains(arts[0].Note, GeoCountryDB) || !strings.Contains(arts[0].Note, GeoASNDB) {
		t.Errorf("prepare note does not name the GeoLite2 databases the edge needs: %q", arts[0].Note)
	}
}

// TestDockerfileMatchesPinnedBuild keeps deploy/Dockerfile.caddy on the exact
// versions the generator and the cloud-init use: an unpinned or drifting image
// would run the config against modules it was never tested with.
func TestDockerfileMatchesPinnedBuild(t *testing.T) {
	b, err := os.ReadFile("../../../deploy/Dockerfile.caddy")
	if err != nil {
		t.Fatal(err)
	}
	df := string(b)
	for _, w := range []string{
		"caddy:" + strings.TrimPrefix(CaddyVersion, "v") + "-builder@sha256:",
		"xcaddy build " + CaddyVersion,
		CaddyWAFModule + "@" + CaddyWAFVersion,
		SouinModule + "@" + SouinVersion,
		"FROM caddy:" + strings.TrimPrefix(CaddyVersion, "v") + "@sha256:",
	} {
		if !strings.Contains(df, w) {
			t.Errorf("deploy/Dockerfile.caddy does not carry %q", w)
		}
	}
}
