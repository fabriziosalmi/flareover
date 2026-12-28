// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package plan

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/fabriziosalmi/flareover/internal/cfexpr"
	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/ir"
)

// RedirectDecision is what flareover does with one Cloudflare redirect: a
// Single Redirect rule or a Page Rule forwarding_url. The classifier and the
// plan builder both read these, so a redirect reported AUTO is exactly a
// redirect the Caddyfile carries.
type RedirectDecision struct {
	Host     string
	Redirect ir.Redirect
	// Manual, when set, says why nothing is generated for this redirect
	// (Host and Redirect may still say what it would have been).
	Manual string
	// Note is a caveat for a redirect that is generated (reported PARTIAL).
	Note string
}

// redirectStatuses are the codes Cloudflare offers for a redirect and Caddy's
// redir accepts.
var redirectStatuses = map[int]bool{301: true, 302: true, 303: true, 307: true, 308: true}

// SingleRedirectDecision is the decision for one Single Redirect rule.
type SingleRedirectDecision struct {
	Rule cf.Rule
	RedirectDecision
}

// SingleRedirectDecisions decides every enabled rule of the
// http_request_dynamic_redirect phase, in snapshot order. Cloudflare runs
// that phase before the WAF; a static target is a literal Location (the
// request path is not appended), the query string is added only with
// preserve_query_string, and the status defaults to 301.
func SingleRedirectDecisions(s cf.Snapshot) []SingleRedirectDecision {
	sites := s.ProxiedHTTPHosts()
	taken := map[string]string{} // host -> name of the rule that redirects all of it
	var out []SingleRedirectDecision
	for _, rs := range s.Rulesets {
		if rs.Phase != "http_request_dynamic_redirect" {
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			d := singleRedirect(rule, sites)
			if d.Manual == "" {
				if first, ok := taken[d.Host]; ok {
					d.Manual = fmt.Sprintf("An earlier Single Redirect (%s) already redirects every request to %s; flareover generates that one only.", first, d.Host)
				} else {
					taken[d.Host] = ruleLabel(rule)
				}
			}
			out = append(out, SingleRedirectDecision{rule, d})
		}
	}
	return out
}

func ruleLabel(r cf.Rule) string {
	if r.Description != "" {
		return strconv.Quote(r.Description)
	}
	return strconv.Quote(r.Expression)
}

func singleRedirect(rule cf.Rule, sites map[string]bool) RedirectDecision {
	tgt, static := cfexpr.StaticRedirectTarget(rule.ActionParams)
	if !static {
		return RedirectDecision{Manual: "Redirect target is built from request fields by a Cloudflare expression; flareover generates no redirect for it. Recreate it by hand as a Caddy redir with placeholders ({host}, {uri}, {path}, {query})."}
	}
	host, ok := cfexpr.HostEq(rule.Expression)
	if !ok {
		return RedirectDecision{Manual: fmt.Sprintf("Single Redirect matches %q; flareover generates a redirect only for an expression of the form http.host eq \"<host>\". Recreate it by hand as a Caddy redir with a matcher.", rule.Expression)}
	}
	if !sites[host] {
		return RedirectDecision{Manual: fmt.Sprintf("Single Redirect is scoped to %s, which is not a proxied host of this zone, so no Caddy site carries it.", host)}
	}
	if pageRuleRef.MatchString(tgt) {
		return RedirectDecision{Manual: "Single Redirect target " + strconv.Quote(tgt) + " holds a literal $ followed by a digit, which the generated Caddyfile would read as a capture; recreate it by hand."}
	}
	if why := ir.RedirectTargetProblem(tgt); why != "" {
		return RedirectDecision{Manual: "Single Redirect target " + strconv.Quote(tgt) + " " + why + "; recreate it by hand."}
	}
	status := cfexpr.RedirectStatus(rule.ActionParams)
	if !redirectStatuses[status] {
		return RedirectDecision{Manual: fmt.Sprintf("Single Redirect status %d is not a redirect status Caddy's redir takes; recreate it by hand.", status)}
	}
	keep := cfexpr.RedirectPreservesQuery(rule.ActionParams)
	if keep && strings.Contains(tgt, "?") {
		return RedirectDecision{Manual: "Single Redirect target has a query string and preserve_query_string is on: Cloudflare replaces it with the request's query string, and does not document what remains when the request has none. Recreate it by hand."}
	}
	return RedirectDecision{Host: host, Redirect: ir.Redirect{Match: "*", To: tgt, Status: status, KeepQuery: keep}}
}

// pageRuleRef is a $1..$9 reference to a Page Rule wildcard.
var pageRuleRef = regexp.MustCompile(`\$([0-9])`)

// PageRuleRedirectDecisions decides every active Page Rule with a
// forwarding_url action, keyed by its index in s.PageRules. Only the
// highest-priority matching Page Rule takes effect on a request (a higher
// number is a higher priority), so a forwarding rule another rule may shadow
// is not generated: Caddy orders redirects by path, not by priority.
func PageRuleRedirectDecisions(s cf.Snapshot) map[int]RedirectDecision {
	sites := s.ProxiedHTTPHosts()
	whole := map[string]string{} // host -> the generated Single Redirect that takes all of it
	for _, d := range SingleRedirectDecisions(s) {
		if d.Manual == "" {
			whole[d.Host] = ruleLabel(d.Rule)
		}
	}
	out := map[int]RedirectDecision{}
	for i, pr := range s.PageRules {
		if pr.Status != "active" {
			continue
		}
		fwd, ok := pr.Actions["forwarding_url"].(map[string]any)
		if !ok {
			continue
		}
		d := pageRuleRedirect(pr, fwd, sites)
		if d.Manual == "" {
			if other := shadowingPageRule(s, i); other != "" {
				d.Manual = fmt.Sprintf("Page Rule %s has the same or a higher priority and may match the same URLs; Cloudflare applies only the highest-priority match, while Caddy orders redirects by path. Recreate this one by hand, ordered against it.", strconv.Quote(other))
			} else if first := whole[d.Host]; first != "" {
				d.Manual = fmt.Sprintf("Single Redirect %s redirects every request to %s, and Cloudflare does not document whether Single Redirects run before Page Rules; flareover generates the Single Redirect only.", first, d.Host)
			}
		}
		out[i] = d
	}
	return out
}

func pageRuleRedirect(pr cf.PageRule, fwd map[string]any, sites map[string]bool) RedirectDecision {
	pattern := strings.ToLower(pr.Target)
	if strings.HasPrefix(pattern, "http://") || strings.HasPrefix(pattern, "https://") {
		return RedirectDecision{Manual: "Page Rule pattern " + strconv.Quote(pr.Target) + " is limited to one scheme; the generated site serves both, so recreate it by hand."}
	}
	host, path := pageRuleHost(pattern), pageRulePath(pattern)
	if !sites[host] {
		return RedirectDecision{Manual: "Page Rule pattern " + strconv.Quote(pr.Target) + " is not scoped to one proxied host of this zone; recreate it by hand."}
	}
	if strings.ContainsAny(path, "?#{}\"'\\ \t") {
		return RedirectDecision{Manual: "Page Rule pattern " + strconv.Quote(pr.Target) + " matches the query string or carries Caddyfile syntax; Caddy's path matchers see the path only. Recreate it by hand."}
	}
	to, _ := fwd["url"].(string)
	if strings.Contains(to, `\$`) {
		return RedirectDecision{Manual: "Page Rule forwarding URL escapes a $; recreate it by hand."}
	}
	stars := strings.Count(path, "*")
	trailing := strings.HasSuffix(path, "*")
	keep := false
	for _, m := range pageRuleRef.FindAllStringSubmatchIndex(to, -1) {
		n := int(to[m[2]] - '0')
		if n == 0 || n > stars {
			return RedirectDecision{Manual: fmt.Sprintf("Page Rule forwarding URL refers to $%d and the pattern has %d wildcard(s); recreate it by hand.", n, stars)}
		}
		// A wildcard may include the query string. Caddy's path_regexp sees
		// the path only, so the trailing wildcard's query is carried over by
		// appending it, which is the same only when its reference ends the URL.
		if trailing && n == stars {
			if m[1] != len(to) {
				return RedirectDecision{Manual: fmt.Sprintf("Page Rule forwarding URL puts $%d, which may include the query string, before the end of the URL; recreate it by hand.", n)}
			}
			keep = true
		}
	}
	if why := ir.RedirectTargetProblem(pageRuleRef.ReplaceAllString(to, "x")); why != "" {
		return RedirectDecision{Manual: "Page Rule forwarding URL " + strconv.Quote(to) + " " + why + "; recreate it by hand."}
	}
	status := 302
	switch v := fwd["status_code"].(type) {
	case float64:
		status = int(v)
	case int:
		status = v
	}
	if status != 301 && status != 302 {
		return RedirectDecision{Manual: fmt.Sprintf("Page Rule forwarding status %d is not 301 or 302; recreate it by hand.", status)}
	}
	note := "Cloudflare does not document whether Page Rule forwarding runs before or after the WAF; Caddy redirects before the WAF, as Cloudflare does for Single Redirects."
	if !trailing {
		note += " Cloudflare does not document whether a pattern that does not end in * matches the same path with a query string; Caddy redirects it."
	}
	return RedirectDecision{Host: host, Redirect: ir.Redirect{Match: path, To: to, Status: status, KeepQuery: keep}, Note: note}
}

// shadowingPageRule names an active Page Rule with a higher priority than
// s.PageRules[i] (or the same: their order is then not documented) whose
// pattern may match some of the same URLs, or "".
// It errs on the side of "may": a false MANUAL is honest, a false AUTO is not.
func shadowingPageRule(s cf.Snapshot, i int) string {
	me := s.PageRules[i]
	host, path := pageRuleHost(strings.ToLower(me.Target)), pageRulePath(strings.ToLower(me.Target))
	for j, other := range s.PageRules {
		if j == i || other.Status != "active" || other.Priority < me.Priority {
			continue
		}
		t := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(other.Target), "https://"), "http://")
		oh, op := pageRuleHost(t), pageRulePath(t)
		if oh != host && !strings.Contains(oh, "*") {
			continue
		}
		if globsMayOverlap(path, op) {
			return other.Target
		}
	}
	return ""
}

// globsMayOverlap is false only when no URL path can match both patterns:
// two literals that differ, or literal prefixes (up to the first *) of which
// neither starts the other.
func globsMayOverlap(a, b string) bool {
	pa, wa := literalPrefix(a)
	pb, wb := literalPrefix(b)
	switch {
	case !wa && !wb:
		return a == b
	case !wa:
		return strings.HasPrefix(a, pb)
	case !wb:
		return strings.HasPrefix(b, pa)
	}
	return strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa)
}

func literalPrefix(g string) (string, bool) {
	if i := strings.IndexByte(g, '*'); i >= 0 {
		return g[:i], true
	}
	return g, false
}

// redirectsByHost is every generated redirect, by site host: the Single
// Redirects first, then the Page Rule forwards in snapshot order, then sorted
// by match (Caddy orders redir directives by their matchers in any case).
func redirectsByHost(s cf.Snapshot) map[string][]ir.Redirect {
	out := map[string][]ir.Redirect{}
	for _, d := range SingleRedirectDecisions(s) {
		if d.Manual == "" {
			out[d.Host] = append(out[d.Host], d.Redirect)
		}
	}
	prs := PageRuleRedirectDecisions(s)
	idx := make([]int, 0, len(prs))
	for i := range prs {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	for _, i := range idx {
		if d := prs[i]; d.Manual == "" {
			out[d.Host] = append(out[d.Host], d.Redirect)
		}
	}
	for h := range out {
		reds := out[h]
		sort.SliceStable(reds, func(i, j int) bool { return reds[i].Match < reds[j].Match })
	}
	return out
}
