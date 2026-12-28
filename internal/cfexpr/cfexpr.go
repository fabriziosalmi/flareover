// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Package cfexpr holds the small, shared interpreters for Cloudflare's rules
// language and action parameters. Both the classifier (which decides AUTO/ASK/
// MANUAL) and the plan builder (which emits config) depend on it, so the
// "is this faithfully translatable?" judgement is made in exactly one place:
// there is no way for classification and generation to drift, which is what the
// 0% false-positive contract requires.
package cfexpr

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// compound matches expression operators that indicate more than a single-field
// equality/membership test. Presence of any means "not simple".
var compound = regexp.MustCompile(`\b(and|or|not)\b|[!<>]=|\bmatches\b|\bconcat\b|\blower\b|\blen\b`)

// IsSimple reports whether an expression is a single-field match that can be
// translated with confidence. Deliberately strict: anything with boolean
// composition or functions is "not simple" so it routes to ASK/MANUAL rather
// than a risky AUTO.
func IsSimple(expr string) bool {
	e := strings.TrimSpace(strings.ToLower(expr))
	if e == "" {
		return false
	}
	return !compound.MatchString(e)
}

// WAFMatch describes a Cloudflare firewall expression that flareover can
// faithfully translate, and how.
type WAFMatch struct {
	Kind  string // "field" | "country" | "asn"
	Field string // the http.* field, for Kind == "field"
	Op    string // "eq" | "contains", for Kind == "field"
	Value string // matched value: field value, ISO country code, or ASN digits
}

var (
	wafField   = regexp.MustCompile(`(?i)^\s*(http\.[a-z0-9_.]+)\s+(eq|contains)\s+"([^"]+)"\s*$`)
	wafCountry = regexp.MustCompile(`(?i)^\s*ip\.geoip\.country\s+eq\s+"([A-Za-z]{2})"\s*$`)
	wafASN     = regexp.MustCompile(`(?i)^\s*ip\.geoip\.asnum\s+eq\s+([0-9]+)\s*$`)
)

// SimpleWAFMatch is the SINGLE predicate both the classifier (AUTO decision) and
// the plan builder (emission) use for custom firewall rules, so a rule is only
// marked AUTO when config is actually generated for it: the 0% false-positive
// invariant. It is a deliberate allowlist of shapes flareover emits faithfully:
// a single-field `http.<field> eq|contains "…"` (→ caddy-waf JSON rule), a
// `ip.geoip.country eq "XX"` (→ block_countries), or a `ip.geoip.asnum eq N`
// (→ block_asns). Anything else (compound expressions, other fields/operators)
// returns ok=false and must route to ASK/MANUAL, never AUTO.
func SimpleWAFMatch(expr string) (WAFMatch, bool) {
	if m := wafCountry.FindStringSubmatch(expr); m != nil {
		return WAFMatch{Kind: "country", Value: strings.ToUpper(m[1])}, true
	}
	if m := wafASN.FindStringSubmatch(expr); m != nil {
		return WAFMatch{Kind: "asn", Value: m[1]}, true
	}
	if m := wafField.FindStringSubmatch(expr); m != nil {
		return WAFMatch{Kind: "field", Field: strings.ToLower(m[1]), Op: strings.ToLower(m[2]), Value: m[3]}, true
	}
	return WAFMatch{}, false
}

var (
	pathStartsWith = regexp.MustCompile(`(?i)^\s*starts_with\(\s*http\.request\.uri\.path\s*,\s*"([^"]+)"\s*\)\s*$`)
	pathEq         = regexp.MustCompile(`(?i)^\s*http\.request\.uri\.path\s+eq\s+"([^"]+)"\s*$`)
)

// CaddyMatcher translates a simple PATH-scoped Cloudflare expression into a Caddy
// `path` matcher directive (the body of an @named matcher). It is the SINGLE
// predicate the classifier and the plan builder use for path-scoped rules
// (transforms, config rules, origin rules), so such a rule is AUTO only when its
// scope is faithfully reproducible: a wrong matcher would be worse than MANUAL.
// Deliberately narrow: prefix (starts_with) and exact (eq) only. `contains`,
// compound expressions, or host scoping (that is HostEq's job) return ok=false
// and must stay MANUAL.
func CaddyMatcher(expr string) (string, bool) {
	if m := pathStartsWith.FindStringSubmatch(expr); m != nil {
		if !safePathToken.MatchString(m[1]) {
			return "", false
		}
		return "path " + m[1] + "*", true // prefix → Caddy path glob
	}
	if m := pathEq.FindStringSubmatch(expr); m != nil {
		if !safePathToken.MatchString(m[1]) {
			return "", false
		}
		return "path " + m[1], true // exact
	}
	return "", false
}

// safePathToken is a path that survives becoming ONE argument of a Caddy `path`
// matcher.
//
// The capture above is `[^"]+`, which admits whitespace and braces, and the
// matcher takes a space-separated LIST of patterns — so a rule scoped to
// `starts_with(http.request.uri.path, "/a b")` would render as `path /a b*`,
// which Caddy reads as two patterns: everything under /a, plus b*. The result
// is a matcher far broader than the rule it came from, applied silently, with
// the classifier calling the element AUTO because this function returned ok.
// That is precisely the outcome the comment above rules out. A path that is not
// a single safe token has no faithful Caddy matcher, so it degrades to MANUAL
// like any other unmappable scope.
var safePathToken = regexp.MustCompile(`^/[^\s"'{}\\]*$`)

var hostEq = regexp.MustCompile(`(?i)^\s*http\.host\s+eq\s+"([^"]+)"\s*$`)

// HostEq extracts the host from a `http.host eq "example.com"` expression.
// ok is false for anything more complex.
func HostEq(expr string) (string, bool) {
	m := hostEq.FindStringSubmatch(expr)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// TransformScope decides how a transform (header/rewrite) rule's expression
// scopes, for BOTH the classifier and the plan builder (classify ⟺ generate):
//
//   - global: expr == "true"          → ("", "", true)        applies to every site
//   - host:   http.host eq "H"        → ("H", "", true)       the whole H site
//   - path:   starts_with/eq on path  → ("", "path …", true)  that path, all sites
//
// A compound, combined host+path, or otherwise unmappable expression returns
// ok=false and must stay MANUAL, never a silent AUTO. Host- and path-scoping are
// mutually exclusive here (different fields), so exactly one of host/match is set.
func TransformScope(expr string) (host, match string, ok bool) {
	if strings.TrimSpace(strings.ToLower(expr)) == "true" {
		return "", "", true
	}
	if h, ok := HostEq(expr); ok {
		return h, "", true
	}
	if m, ok := CaddyMatcher(expr); ok {
		return "", m, true
	}
	return "", "", false
}

// RewriteTarget maps a Cloudflare URL-rewrite action's `uri` parameters to a
// Caddy rewrite target, for BOTH the classifier and the plan builder
// (classify ⟺ generate). Only STATIC rewrites are faithful: a path/query given
// by a literal value maps 1:1; a path/query built from an expression at runtime
// does not, so it returns ok=false → MANUAL. A path-only rewrite keeps the query
// (Caddy preserves an unspecified query), a query-only rewrite keeps the path via
// the {http.request.uri.path} placeholder, and both may be set together. A
// literal that Caddy would not read literally returns ok=false too.
func RewriteTarget(uri map[string]any) (string, bool) {
	path, pStatic, pDyn := uriPart(uri["path"])
	query, qStatic, qDyn := uriPart(uri["query"])
	if pDyn || qDyn { // any expression-derived part → not faithfully static
		return "", false
	}
	if !pStatic && !qStatic {
		return "", false
	}
	// The target is one bare Caddyfile token: a brace would be read as a
	// placeholder (measured: {env.NAME} is replaced by that environment
	// variable), whitespace splits the token, a quote or backslash changes it.
	// None is valid unencoded in a URL path or query.
	if strings.ContainsAny(path+query, "{}\"'\\ \t") {
		return "", false
	}
	to := path
	if !pStatic {
		to = "{http.request.uri.path}" // query-only rewrite must preserve the path
	}
	if qStatic {
		to += "?" + query
	}
	return to, true
}

// uriPart inspects a uri sub-parameter, which is either a literal
// ({"value": "/x"}) or expression-derived ({"expression": "…"}).
func uriPart(v any) (value string, static, dynamic bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return "", false, false
	}
	if _, ok := m["expression"]; ok {
		return "", false, true
	}
	if s, ok := m["value"].(string); ok && s != "" {
		return s, true, false
	}
	return "", false, false
}

// Override is an Origin Rule mapping flareover can faithfully emit as Caddy
// reverse_proxy directives. Exactly one of Host (host-scoped → the whole site's
// origin) or Match (path-scoped → a matcher-guarded reverse_proxy) is set.
type Override struct {
	Host       string // the http.host the rule is scoped to (host-scoped)
	Match      string // a Caddy path matcher, e.g. "path /api*" (path-scoped)
	Upstream   string // "host[:port]" if the origin param overrides the backend, else ""
	HostHeader string // Host header override (→ header_up Host), else ""
	SNI        string // SNI override (→ tls_server_name), else ""
}

// OriginOverride is the SINGLE predicate the classifier (AUTO decision) and the
// plan builder (emission) use for Origin Rules, so a rule is AUTO only when Caddy
// config is actually produced for it. It maps a rule whose parameters are all
// faithfully reproducible, host_header (→ header_up Host), origin {host,port}
// (→ the upstream), sni (→ tls_server_name), scoped either to a host
// (`http.host eq "…"` → the whole site's origin) or to a path (starts_with / eq
// → a matcher-guarded reverse_proxy). A path-scoped rule must carry an origin
// (the upstream that path routes to). An empty rule, an unrecognized parameter,
// or an unmappable expression returns ok=false and must stay MANUAL.
func OriginOverride(expr string, params map[string]any) (Override, bool) {
	if len(params) == 0 {
		return Override{}, false
	}
	var ov Override
	if h, ok := HostEq(expr); ok {
		ov.Host = h // host-scoped → the whole site origin
	} else if m, ok := CaddyMatcher(expr); ok {
		ov.Match = m // path-scoped → a matcher-guarded reverse_proxy
	} else {
		return Override{}, false
	}
	for k, v := range params {
		switch k {
		case "host_header":
			s, ok := v.(string)
			if !ok || s == "" {
				return Override{}, false
			}
			ov.HostHeader = s
		case "origin":
			m, ok := v.(map[string]any)
			if !ok {
				return Override{}, false
			}
			h, _ := m["host"].(string)
			if h == "" {
				return Override{}, false
			}
			if p, ok := m["port"].(float64); ok && p > 0 {
				ov.Upstream = h + ":" + strconv.Itoa(int(p))
			} else {
				ov.Upstream = h
			}
		case "sni":
			m, ok := v.(map[string]any)
			if !ok {
				return Override{}, false
			}
			s, ok := m["value"].(string)
			if !ok || s == "" {
				return Override{}, false
			}
			ov.SNI = s
		default:
			return Override{}, false // an unmappable parameter → not AUTO
		}
	}
	// A path-scoped override needs an upstream: the whole point is routing that
	// path to a different origin. A host_header/sni-only path rule (proxy the
	// same backend with a different Host on one path) needs the site default
	// upstream to be woven in. Not modeled yet, so it stays MANUAL.
	if ov.Match != "" && ov.Upstream == "" {
		return Override{}, false
	}
	return ov, true
}

// IsPerIPRateLimit reports whether a rate-limit's characteristics reduce to a
// per-client-IP counter. Cloudflare's free tier forces "cf.colo.id" into the
// characteristics (counting happens per-colo), which is a Cloudflare accounting
// detail with no bearing on the intent, so it is ignored. Any other key
// (headers, cookies, query) means the limit is not faithfully per-IP.
func IsPerIPRateLimit(chars []string) bool {
	hasIP := false
	for _, c := range chars {
		switch c {
		case "ip.src":
			hasIP = true
		case "cf.colo.id":
			// Cloudflare-mandated colo counter; ignore.
		default:
			return false
		}
	}
	return hasIP
}

// StaticRedirectTarget extracts a constant redirect target URL from dynamic-
// redirect action parameters, returning ok=false when the target is
// expression-derived (built from request fields at runtime).
func StaticRedirectTarget(params map[string]any) (string, bool) {
	fromValue, ok := params["from_value"].(map[string]any)
	if !ok {
		return "", false
	}
	tv, ok := fromValue["target_url"].(map[string]any)
	if !ok {
		return "", false
	}
	if v, ok := tv["value"].(string); ok && v != "" {
		return v, true
	}
	return "", false
}

// RedirectStatus reads the status code from dynamic-redirect action
// parameters. Cloudflare's default for a Single Redirect is 301.
func RedirectStatus(params map[string]any) int {
	fromValue, ok := params["from_value"].(map[string]any)
	if !ok {
		return 301
	}
	switch v := fromValue["status_code"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 301
}

// RedirectPreservesQuery reports a Single Redirect's preserve_query_string
// (default off): when on, Cloudflare appends the request's query string to
// the target.
func RedirectPreservesQuery(params map[string]any) bool {
	fromValue, ok := params["from_value"].(map[string]any)
	if !ok {
		return false
	}
	v, _ := fromValue["preserve_query_string"].(bool)
	return v
}

// IPToken validates a Cloudflare IP Access Rule value (an address or a CIDR,
// IPv4 or IPv6) and returns it in canonical form. It is the single predicate
// the classifier and the plan builder share for IP entries: a value that is
// not an address or a prefix is never written into the Caddyfile (where it
// would be a raw token) and never reported AUTO.
func IPToken(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked().String(), true
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		return a.String(), true
	}
	return "", false
}

// wafTargets maps a Cloudflare request field to the caddy-waf target whose
// extracted value is the same string. A field that is not here has no faithful
// target: matching it against, say, every request header would block requests
// Cloudflare lets through and let through requests it blocks.
var wafTargets = map[string]string{
	"http.user_agent":        "HEADERS:User-Agent",
	"http.referer":           "HEADERS:Referer",
	"http.cookie":            "HEADERS:Cookie",
	"http.x_forwarded_for":   "HEADERS:X-Forwarded-For",
	"http.host":              "HOST",
	"http.request.method":    "METHOD",
	"http.request.uri.path":  "PATH",
	"http.request.uri":       "URI",
	"http.request.uri.query": "ARGS",
}

// WAFFieldRule is the single predicate the classifier and the plan builder use
// for a single-field firewall match: it returns the caddy-waf target and the
// regular expression that reproduce Cloudflare's operator, or ok=false when the
// match cannot be reproduced. Cloudflare's `eq` is an exact, case-sensitive
// comparison and `contains` a case-sensitive substring test, so the pattern is
// anchored for `eq` and never case-folded. A value carrying a backslash is
// refused: Cloudflare reads it as an escape, and guessing which one would be
// guessing.
func WAFFieldRule(m WAFMatch) (target, pattern string, ok bool) {
	if m.Kind != "field" || strings.ContainsRune(m.Value, '\\') {
		return "", "", false
	}
	target, ok = wafTargets[strings.ToLower(m.Field)]
	if !ok {
		return "", "", false
	}
	switch strings.ToLower(m.Op) {
	case "eq":
		return target, "^" + regexp.QuoteMeta(m.Value) + "$", true
	case "contains":
		return target, regexp.QuoteMeta(m.Value), true
	}
	return "", "", false
}

// ExactPattern is the caddy-waf pattern for a literal that must equal the whole
// value, case-sensitively: what a Cloudflare User Agent Blocking rule does (its
// documented equivalent is `http.user_agent eq "<value>"`).
func ExactPattern(v string) string { return "^" + regexp.QuoteMeta(v) + "$" }

// RateLimitRule is the part of a Cloudflare rate-limiting rule that decides
// whether caddy-waf can reproduce it.
type RateLimitRule struct {
	Expression      string
	Action          string
	Requests        int
	Period          int // seconds
	Timeout         int // mitigation_timeout, seconds (0 = not set)
	Characteristics []string
}

// RateLimitVerdict is what the classifier reports for one rule.
type RateLimitVerdict struct {
	Emitted bool   // the rule is part of the generated rate_limit block
	Partial bool   // emitted, but with a stated difference
	Why     string // the rationale shown to the operator
}

// RateLimitBlock is the single caddy-waf rate_limit block a zone can have.
type RateLimitBlock struct {
	Requests int
	Window   int // seconds
	All      bool
	Paths    []string // anchored regexes, one per Cloudflare rule
}

var rlPathEq = regexp.MustCompile(`(?i)^\s*http\.request\.uri\.path\s+eq\s+"([^"]+)"\s*$`)

// RateLimits is the single predicate the classifier and the plan builder use
// for a zone's rate-limiting rules. caddy-waf accepts exactly one rate_limit
// block per edge (a second one is a startup error), counts per client IP and,
// with paths, per IP and exact path; with neither paths nor match_all_paths it
// limits nothing. So a zone's rules are reproduced only when every mappable
// rule shares one threshold and is either the zone-wide `true` (one rule) or an
// exact path (`http.request.uri.path eq`). Anything else is not emitted and
// says why. The verdicts are aligned with rules.
func RateLimits(rules []RateLimitRule) (*RateLimitBlock, []RateLimitVerdict) {
	verdicts := make([]RateLimitVerdict, len(rules))
	type cand struct {
		i    int
		all  bool
		path string
	}
	var cands []cand
	for i, r := range rules {
		switch {
		case !IsPerIPRateLimit(r.Characteristics):
			verdicts[i].Why = fmt.Sprintf("Rate limit counted by %s: caddy-waf counts by client IP only, so this key cannot be reproduced; set it up by hand.", strings.Join(r.Characteristics, "+"))
			continue
		case r.Action != "block":
			verdicts[i].Why = fmt.Sprintf("Rate limit action %q: caddy-waf can only block (429) when the limit is exceeded, not log or challenge; set it up by hand.", r.Action)
			continue
		case r.Requests <= 0 || r.Period <= 0:
			verdicts[i].Why = "Rate limit without a positive threshold and period: nothing to reproduce."
			continue
		}
		expr := strings.TrimSpace(r.Expression)
		if expr == "true" {
			cands = append(cands, cand{i: i, all: true})
			continue
		}
		if m := rlPathEq.FindStringSubmatch(expr); m != nil && safePathToken.MatchString(m[1]) {
			cands = append(cands, cand{i: i, path: "^" + regexp.QuoteMeta(m[1]) + "$"})
			continue
		}
		verdicts[i].Why = "Rate limit scoped by an expression other than `true` or an exact path (`http.request.uri.path eq`): caddy-waf counts per exact path, so a prefix, host or compound scope would count differently; set it up by hand."
	}
	if len(cands) == 0 {
		return nil, verdicts
	}
	first := rules[cands[0].i]
	consistent := true
	allCount := 0
	for _, c := range cands {
		r := rules[c.i]
		if r.Requests != first.Requests || r.Period != first.Period {
			consistent = false
		}
		if c.all {
			allCount++
		}
	}
	if !consistent || (allCount > 0 && len(cands) > 1) {
		for _, c := range cands {
			verdicts[c.i].Why = "The zone has several rate-limiting rules with different thresholds or scopes, and caddy-waf enforces a single rate_limit block per edge: none of them is carried over; set them up by hand."
		}
		return nil, verdicts
	}
	blk := &RateLimitBlock{Requests: first.Requests, Window: first.Period, All: allCount == 1}
	for _, c := range cands {
		r := rules[c.i]
		v := &verdicts[c.i]
		v.Emitted = true
		scope := "every path"
		if !c.all {
			blk.Paths = append(blk.Paths, c.path)
			scope = "exactly that path"
		}
		v.Why = fmt.Sprintf("Per-IP rate limit (%d req / %ds) on %s → caddy-waf rate_limit, answering 429. Each edge node counts on its own.", r.Requests, r.Period, scope)
		if r.Timeout > 0 && r.Timeout != r.Period {
			v.Partial = true
			v.Why += fmt.Sprintf(" Cloudflare keeps blocking for %ds after the limit is hit; caddy-waf blocks only until the %ds window rolls over.", r.Timeout, r.Period)
		}
	}
	sort.Strings(blk.Paths)
	return blk, verdicts
}
