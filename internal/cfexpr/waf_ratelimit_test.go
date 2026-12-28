// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package cfexpr

import (
	"regexp"
	"testing"
)

// TestWAFFieldRuleSemantics checks the translated pattern against the values
// Cloudflare would and would not match. Each row was a live divergence on a
// generated edge before this predicate: `eq` matched substrings and any case,
// and fields without a caddy-waf target were matched against every header.
func TestWAFFieldRuleSemantics(t *testing.T) {
	cases := []struct {
		expr, target string
		match, miss  []string
	}{
		{`http.request.method eq "POST"`, "METHOD", []string{"POST"}, []string{"GET", "post", "XPOST"}},
		{`http.request.uri.path eq "/admin"`, "PATH", []string{"/admin"}, []string{"/administrator", "/api/admin-stats", "/ADMIN"}},
		{`http.user_agent eq "badbot"`, "HEADERS:User-Agent", []string{"badbot"}, []string{"BadBot", "Mozilla badbot-compatible"}},
		{`http.user_agent contains "sqlmap"`, "HEADERS:User-Agent", []string{"sqlmap/1.7", "x sqlmap y"}, []string{"SQLMAP"}},
		{`http.request.uri.path contains "a.b"`, "PATH", []string{"/a.b/"}, []string{"/axb/"}},
		{`http.host eq "api.example.com"`, "HOST", []string{"api.example.com"}, []string{"xapi.example.com"}},
	}
	for _, c := range cases {
		m, ok := SimpleWAFMatch(c.expr)
		if !ok {
			t.Fatalf("%s: not a simple match", c.expr)
		}
		target, pattern, ok := WAFFieldRule(m)
		if !ok || target != c.target {
			t.Fatalf("%s: target %q ok=%v, want %q", c.expr, target, ok, c.target)
		}
		re := regexp.MustCompile(pattern)
		for _, v := range c.match {
			if !re.MatchString(v) {
				t.Errorf("%s: %q should match (pattern %s)", c.expr, v, pattern)
			}
		}
		for _, v := range c.miss {
			if re.MatchString(v) {
				t.Errorf("%s: %q must not match (pattern %s)", c.expr, v, pattern)
			}
		}
	}
	for _, expr := range []string{
		`http.request.full_uri eq "https://x/"`, // no caddy-waf target holds it
		`http.user_agent eq "a\\b"`,             // escape in the literal
	} {
		if m, ok := SimpleWAFMatch(expr); ok {
			if _, _, ok := WAFFieldRule(m); ok {
				t.Errorf("%s: must not be reproducible", expr)
			}
		}
	}
}

func TestRateLimitsZoneWide(t *testing.T) {
	ip := []string{"ip.src", "cf.colo.id"}
	path := func(p string, n, per int) RateLimitRule {
		return RateLimitRule{Expression: `http.request.uri.path eq "` + p + `"`, Action: "block", Requests: n, Period: per, Characteristics: ip}
	}
	t.Run("same threshold merges into one block", func(t *testing.T) {
		blk, v := RateLimits([]RateLimitRule{path("/login", 5, 60), path("/api/token", 5, 60)})
		if blk == nil || blk.All || len(blk.Paths) != 2 || blk.Paths[0] != `^/api/token$` || blk.Paths[1] != `^/login$` {
			t.Fatalf("block = %+v", blk)
		}
		if !v[0].Emitted || !v[1].Emitted {
			t.Fatalf("verdicts = %+v", v)
		}
	})
	t.Run("different thresholds emit nothing", func(t *testing.T) {
		blk, v := RateLimits([]RateLimitRule{path("/login", 5, 60), path("/api", 100, 60)})
		if blk != nil || v[0].Emitted || v[1].Emitted {
			t.Fatalf("caddy-waf has one rate_limit block; got %+v %+v", blk, v)
		}
	})
	t.Run("zone-wide true limits every path", func(t *testing.T) {
		blk, _ := RateLimits([]RateLimitRule{{Expression: "true", Action: "block", Requests: 50, Period: 10, Characteristics: ip}})
		if blk == nil || !blk.All || len(blk.Paths) != 0 {
			t.Fatalf("block = %+v", blk)
		}
	})
	t.Run("not reproducible", func(t *testing.T) {
		rules := []RateLimitRule{
			{Expression: `starts_with(http.request.uri.path, "/api")`, Action: "block", Requests: 5, Period: 60, Characteristics: ip},
			{Expression: `http.host eq "api.example.com"`, Action: "block", Requests: 5, Period: 60, Characteristics: ip},
			{Expression: "true", Action: "log", Requests: 5, Period: 60, Characteristics: ip},
			{Expression: "true", Action: "managed_challenge", Requests: 5, Period: 60, Characteristics: ip},
			{Expression: "true", Action: "block", Requests: 5, Period: 60, Characteristics: []string{"http.request.headers[\"x-api-key\"]"}},
		}
		for _, r := range rules {
			if blk, v := RateLimits([]RateLimitRule{r}); blk != nil || v[0].Emitted || v[0].Why == "" {
				t.Errorf("%+v: emitted %+v %+v", r, blk, v)
			}
		}
	})
	t.Run("mitigation timeout longer than the period is partial", func(t *testing.T) {
		r := path("/login", 5, 10)
		r.Timeout = 600
		_, v := RateLimits([]RateLimitRule{r})
		if !v[0].Emitted || !v[0].Partial {
			t.Fatalf("verdict = %+v", v[0])
		}
	})
}

func TestIPToken(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.5": "203.0.113.5", "198.51.100.7/24": "198.51.100.0/24", "2001:DB8::/32": "2001:db8::/32"} {
		if got, ok := IPToken(in); !ok || got != want {
			t.Errorf("IPToken(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "1.2.3.4 }", "example.com", "fe80::1%eth0", "1.2.3.4/33"} {
		if _, ok := IPToken(bad); ok {
			t.Errorf("IPToken(%q) accepted", bad)
		}
	}
}
