// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package ir

import (
	"strings"
	"testing"
)

// A redirect reaches the Caddyfile as raw tokens: a brace is a placeholder
// ({env.NAME} would put an environment variable in the Location header), a
// space splits the directive. Validate refuses them even from a hand-edited
// plan.
func TestValidateRefusesRedirectsCaddyWouldMisread(t *testing.T) {
	site := func(r Redirect) Plan {
		return Plan{Zone: "r.test", Sites: []Site{{Host: "www.r.test", Redirects: []Redirect{r}}}}
	}
	if err := site(Redirect{Match: "/old/*", To: "https://n.example/$1", Status: 301}).Validate(); err != nil {
		t.Fatalf("a valid redirect was refused: %v", err)
	}
	for _, c := range []struct {
		r    Redirect
		want string
	}{
		{Redirect{Match: "*", To: "https://n.example/{env.SECRET}", Status: 301}, ".To"},
		{Redirect{Match: "*", To: "https://n.example/a b", Status: 301}, ".To"},
		{Redirect{Match: "*", To: "/relative", Status: 301}, ".To"},
		{Redirect{Match: "*", To: "javascript:alert(1)", Status: 301}, ".To"},
		{Redirect{Match: "/a b", To: "https://n.example/", Status: 301}, ".Match"},
		{Redirect{Match: "/p?id=*", To: "https://n.example/", Status: 301}, ".Match"},
		{Redirect{Match: "old", To: "https://n.example/", Status: 301}, ".Match"},
		{Redirect{Match: "*", To: "https://n.example/", Status: 200}, ".Status"},
	} {
		err := site(c.r).Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: Validate = %v, want a problem with %s", c.r, err, c.want)
		}
	}
}

// A header value reaches the Caddyfile quoted with \", \{ and \} escapes, so a
// backslash has no literal spelling; a rewrite target is a bare token whose
// only brace is the path placeholder of a query-only rewrite.
func TestValidateRefusesHeaderAndRewriteLiteralsCaddyWouldMisread(t *testing.T) {
	site := func(s Site) Plan { s.Host = "www.r.test"; return Plan{Zone: "r.test", Sites: []Site{s}} }
	if err := site(Site{Headers: []HeaderOp{{Phase: "response", Op: "set", Name: "X-A", Value: `{env.HOME} "q"`}},
		Rewrites: []Rewrite{{To: "{http.request.uri.path}?a=1"}}}).Validate(); err != nil {
		t.Fatalf("valid literals were refused: %v", err)
	}
	for _, s := range []Site{
		{Headers: []HeaderOp{{Phase: "response", Op: "set", Name: "X-A", Value: `a\b`}}},
		{Rewrites: []Rewrite{{To: "/n/{env.HOME}"}}},
		{Rewrites: []Rewrite{{To: "/a b"}}},
	} {
		if err := site(s).Validate(); err == nil {
			t.Errorf("%+v: accepted", s)
		}
	}
}
