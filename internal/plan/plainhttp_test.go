// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package plan_test

import (
	"strings"
	"testing"

	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/stack"
)

// With Always Use HTTPS off Cloudflare serves plain HTTP. The edge does too
// only when plain-http is answered "serve": then the site gets an http://
// block with the same handlers, no tls and no HSTS, and a Page Rule
// always_use_https keeps its pattern redirecting; one covering the whole host
// keeps the host HTTPS-only.
func TestPlainHTTPIsServedOnlyWhenAnswered(t *testing.T) {
	on := cf.OnOff(true)
	build := func(alwaysHTTPS *cf.OnOff, answer, pattern string) string {
		s := cf.Snapshot{}
		s.Zone.Name = "p.test"
		s.Settings.SSL = "full"
		s.Settings.AlwaysUseHTTPS = alwaysHTTPS
		s.Settings.HSTS = &cf.HSTS{Enabled: true, MaxAge: 31536000}
		s.DNSRecords = []cf.DNSRecord{{Type: "A", Name: "www.p.test", Content: "192.0.2.1", Proxied: true}}
		if pattern != "" {
			s.PageRules = []cf.PageRule{{Target: "www.p.test" + pattern, Status: "active", Actions: map[string]any{"always_use_https": nil}}}
		}
		dec := map[string]string{"origin:www.p.test": "192.0.2.1:80"}
		if answer != "" {
			dec["plain-http"] = answer
		}
		p, err := plan.Build(s, plan.Options{Decisions: dec})
		if err != nil {
			t.Fatal(err)
		}
		prof, _ := stack.Profile("caddy")
		arts, err := prof.Generate(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range arts {
			if a.Path == "caddy/Caddyfile" {
				return string(a.Content)
			}
		}
		t.Fatal("no Caddyfile")
		return ""
	}
	httpBlock := func(c string) string {
		i := strings.Index(c, "http://www.p.test {")
		if i < 0 {
			return ""
		}
		return c[i:]
	}

	for _, c := range []struct {
		name    string
		on      *cf.OnOff
		answer  string
		pattern string
	}{{"always on", &on, "serve", ""}, {"unanswered", nil, "", ""}, {"redirect", nil, "redirect", ""}, {"whole-host page rule", nil, "serve", "/*"}} {
		if b := httpBlock(build(c.on, c.answer, c.pattern)); b != "" {
			t.Errorf("%s: an http:// block was generated:\n%s", c.name, b)
		}
	}
	b := httpBlock(build(nil, "serve", "/admin*"))
	if b == "" {
		t.Fatal("serve: no http:// block")
	}
	if strings.Contains(b, "\ttls ") || strings.Contains(b, "Strict-Transport-Security") {
		t.Errorf("the http:// block carries tls or HSTS:\n%s", b)
	}
	if !strings.Contains(b, "redir /admin* https://{host}{uri} 308") || !strings.Contains(b, "reverse_proxy https://192.0.2.1:80") {
		t.Errorf("the http:// block lacks the Page Rule redirect or the proxy:\n%s", b)
	}
}
