// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Package plan builds the provider-agnostic ir.Plan from a Cloudflare snapshot
// plus the answers to any ASK questions. It emits IR only for what can be
// faithfully translated (the same judgement the classifier makes, via the
// shared cfexpr package) so the generated stack is exactly the AUTO plus
// answered-ASK surface, never more. Anything needing an unanswered decision is
// left out (and shows up in the assessment report as ASK), never guessed.
package plan

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fabriziosalmi/flareover/internal/cfexpr"
	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/ir"
)

// Options carries deployment parameters and the resolved ASK answers.
type Options struct {
	// EdgeIP is the public address of the new Caddy edge; proxied records are
	// repointed here. Empty yields a clearly-marked placeholder in the zone.
	EdgeIP string
	// EdgeIP6 is the edge's public IPv6 address. When set, every de-proxied
	// host also gets an AAAA to it; when empty the edge is IPv4-only.
	EdgeIP6 string
	// CA is the default certificate authority ("letsencrypt" | "actalis").
	CA string
	// OriginCA is a PEM path Caddy trusts when verifying the origin (Full strict
	// answered "verify" with a private replacement origin cert → transport
	// tls_trusted_ca_certs). Empty means the replacement origin cert is expected
	// to be publicly trusted.
	OriginCA string
	// Decisions maps report.Question.ID → chosen answer.
	Decisions map[string]string
	// Egress* configure the optional outbound shield (secure-proxy-manager).
	EgressDeny    bool
	EgressAllow   []string
	EgressSSLBump bool
}

func (o Options) answer(id string) (string, bool) {
	v, ok := o.Decisions[id]
	return v, ok && strings.TrimSpace(v) != ""
}

// minTLSFloor is the TLS floor the edge enforces. It mirrors the classifier:
// 1.2 and 1.3 carry over; 1.0 and 1.1 (which Caddy cannot serve) become the
// answer to min-tls-floor, 1.2 unless 1.3 was chosen; anything else is left to
// Caddy's default.
func minTLSFloor(s cf.Snapshot, opts Options) string {
	switch v := s.Settings.MinTLSVersion; v {
	case "1.2", "1.3":
		return v
	case "1.0", "1.1":
		if a, ok := opts.answer("min-tls-floor"); ok && a == "1.3" {
			return "1.3"
		}
		return "1.2"
	}
	return ""
}

func (o Options) edge() string {
	if strings.TrimSpace(o.EdgeIP) == "" {
		return "EDGE_IP_PLACEHOLDER"
	}
	return o.EdgeIP
}

// Build turns a snapshot and its decisions into a deployable plan.
func Build(s cf.Snapshot, opts Options) (ir.Plan, error) {
	// CertMate accepts only the lower-case CA ids ("Actalis" is a 400).
	opts.CA = strings.ToLower(strings.TrimSpace(opts.CA))
	if opts.CA == "" {
		opts.CA = "letsencrypt"
	}
	p := ir.Plan{Zone: s.Zone.Name}
	p.DNS = buildDNS(s, opts)
	p.Sites = buildSites(s, opts)
	if !caIssuesWildcard(opts.CA) {
		for _, site := range p.Sites {
			if strings.HasPrefix(site.Host, "*.") {
				return ir.Plan{}, fmt.Errorf("%w: %s issues no wildcard, and %s needs one; use --ca letsencrypt", ErrCANoWildcard, opts.CA, site.Host)
			}
		}
	}
	p.WAF = buildWAF(s, opts)
	if opts.EgressDeny || len(opts.EgressAllow) > 0 {
		p.Egress = &ir.EgressPolicy{
			DefaultDeny: opts.EgressDeny, Allow: opts.EgressAllow, SSLBump: opts.EgressSSLBump,
		}
	}
	// The last gate before any generator renders this. Build is the single
	// choke point every target adapter draws its plan from, so validating here
	// means no generator has to remember to defend itself — and it is the only
	// check that also covers values that came from decisions.lock rather than
	// from the snapshot.
	if err := p.Validate(); err != nil {
		return ir.Plan{}, err
	}
	return p, nil
}

// --- DNS ---------------------------------------------------------------------

// accessGatedHosts is the set of hostnames protected by a Cloudflare Access
// (Zero Trust) application, lower-cased for comparison.
//
// The classifier already reports each of these MANUAL ("identity policies must
// be re-authored; no faithful automatic mapping"), but the report is advice and
// the generated config is what gets deployed. Until this existed the plan
// builder never looked at Snapshot.AccessApps at all, so the honest verdict and
// the emitted artifact disagreed: the report said "re-author this by hand" and
// the Caddyfile served the host to anyone.
func accessGatedHosts(s cf.Snapshot) accessGate {
	var g accessGate
	for _, a := range s.AccessApps {
		// Access app domains can carry a path ("app.example.com/admin"); the
		// gate applies to the host, and we are deliberately coarse here —
		// omitting a little too much is the safe direction.
		host := a.Domain
		if i := strings.IndexByte(host, '/'); i >= 0 {
			host = host[:i]
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		// An Access app can be registered on a wildcard domain. Stored
		// verbatim, "*.internal.example.com" would be a key nothing ever
		// matches, so every host it actually protects would be generated as a
		// public one — the gate silently covering nothing.
		if suffix, ok := strings.CutPrefix(host, "*."); ok {
			if suffix != "" {
				g.suffixes = append(g.suffixes, suffix)
			}
			continue
		}
		if g.exact == nil {
			g.exact = map[string]bool{}
		}
		g.exact[host] = true
	}
	return g
}

// accessGate answers "is this host behind a Cloudflare Access application?".
// Two kinds of membership, because Access has two kinds of app domain.
type accessGate struct {
	exact    map[string]bool
	suffixes []string // wildcard app domains, with the leading "*." removed
}

func (g accessGate) has(host string) bool {
	h := strings.ToLower(host)
	if g.exact[h] {
		return true
	}
	for _, suf := range g.suffixes {
		// "*.internal.example.com" gates app.internal.example.com. Cloudflare's
		// wildcard does not cover the bare parent, and neither do we.
		if strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

func buildDNS(s cf.Snapshot, opts Options) ir.DNSZone {
	z := ir.DNSZone{Name: s.Zone.Name}
	gated := accessGatedHosts(s)
	if s.Settings.DNSSEC == "active" {
		if a, ok := opts.answer("dnssec-ds-update"); ok && a == "yes" {
			z.DNSSEC = true
		}
	}
	deproxied := map[string]bool{}
	for _, rec := range s.DNSRecords {
		if rec.Proxied && isHTTPFrontable(rec.Type) {
			// De-proxy: only if we know the origin (answered ASK). The record now
			// points at the new edge; the origin lives on the Site. A host with
			// several proxied records (A + AAAA) yields ONE A → edge, not a
			// duplicate.
			if _, ok := opts.answer("origin:" + rec.Name); !ok {
				continue
			}
			// An Access-gated host gets no Site (see buildSites), so it must get
			// no edge A record either: repointing DNS at an edge that does not
			// serve the host would be an outage dressed up as a migration.
			if gated.has(rec.Name) {
				continue
			}
			if deproxied[rec.Name] {
				continue
			}
			deproxied[rec.Name] = true
			z.Records = append(z.Records, ir.DNSRecord{
				Type: "A", Name: rec.Name, Content: opts.edge(), TTL: normalizeTTL(rec.TTL),
			})
			if v6 := strings.TrimSpace(opts.EdgeIP6); v6 != "" {
				z.Records = append(z.Records, ir.DNSRecord{
					Type: "AAAA", Name: rec.Name, Content: v6, TTL: normalizeTTL(rec.TTL),
				})
			}
			continue
		}
		if rec.FlattenedApexCNAME(s.Zone.Name) || !rec.MappedType() {
			continue // classify reports it MANUAL
		}
		// Everything else copies verbatim.
		z.Records = append(z.Records, ir.DNSRecord{
			Type: rec.Type, Name: rec.Name, Content: rec.Content,
			TTL: normalizeTTL(rec.TTL), Priority: rec.Priority,
		})
	}
	sort.SliceStable(z.Records, func(i, j int) bool {
		if z.Records[i].Name != z.Records[j].Name {
			return z.Records[i].Name < z.Records[j].Name
		}
		return z.Records[i].Type < z.Records[j].Type
	})
	return z
}

// --- Sites -------------------------------------------------------------------

// ErrCANoWildcard is returned by Build when the plan needs a wildcard
// certificate and the chosen CA cannot issue one.
var ErrCANoWildcard = errors.New("the CA cannot issue this plan's certificates")

// caIssuesWildcard reports whether the CA issues wildcard certificates over
// ACME. Actalis does not: "ACME cannot currently be purchased for Wildcard DV
// SSL Certificates" (guide.actalis.com/faq/SSL/ACME). CertMate declares it
// (supports_wildcard: false) but does not refuse the request, so the refusal
// would come from Actalis in the middle of provision.
func caIssuesWildcard(ca string) bool { return ca != "actalis" }

func buildSites(s cf.Snapshot, opts Options) []ir.Site {
	scheme, verify := originScheme(s, opts)
	siteHeaders := buildHeaders(s)
	siteRewrites := buildRewrites(s)
	scopedProxies := pathScopedProxies(s, scheme, verify)
	// A Cloudflare wildcard edge certificate becomes one CertMate wildcard,
	// unless the CA issues none: then every host gets its own certificate.
	wildcard := hasWildcardCert(s) && caIssuesWildcard(opts.CA)

	gated := accessGatedHosts(s)

	var sites []ir.Site
	seen := map[string]bool{}
	for _, rec := range s.DNSRecords {
		if !rec.Proxied || !isHTTPFrontable(rec.Type) {
			continue
		}
		// One host may have several proxied records (A + AAAA, etc.): it is a
		// single virtual host, not several. Emit it once.
		if seen[rec.Name] {
			continue
		}
		// A host behind Cloudflare Access is gated by an identity policy the
		// classifier marks MANUAL because it cannot be translated. Emitting a
		// plain reverse_proxy for it would take an application that today
		// requires a login and publish it to the internet — the largest control
		// this tool could silently drop. Omit it, exactly as an unanswered
		// origin is omitted, and let the MANUAL finding carry it to the operator.
		if gated.has(rec.Name) {
			continue
		}
		origin, ok := opts.answer("origin:" + rec.Name)
		if !ok {
			continue
		}
		seen[rec.Name] = true
		// An origin answer may carry an explicit scheme ("http://host:port"),
		// which overrides the SSL-mode-derived scheme: the operator knows what
		// the backend actually speaks. Without a scheme, the SSL mode decides.
		upstream, oScheme, oVerify := resolveOrigin(origin, scheme, verify)
		// A verified HTTPS origin trusts a private replacement-cert CA when the
		// operator supplied one (--origin-ca); otherwise the replacement cert is
		// expected to be publicly trusted. Skip-verify origins carry no CA.
		trustedCA := ""
		if oVerify && oScheme == "https" {
			trustedCA = opts.OriginCA
		}
		site := ir.Site{
			Host: rec.Name,
			Origin: ir.Origin{
				Upstreams: []string{upstream},
				Scheme:    oScheme,
				VerifyTLS: oVerify,
				TrustedCA: trustedCA,
			},
			TLS: ir.TLS{
				Provider:   "certmate",
				CA:         opts.CA,
				MinVersion: minTLSFloor(s, opts),
				Wildcard:   wildcard,
				HSTS:       buildHSTS(s),
			},
			Headers:   headersForSite(siteHeaders, rec.Name),
			Rewrites:  rewritesForSite(siteRewrites, rec.Name),
			Redirects: redirectsForHost(s, rec.Name),
		}
		site.PlainHTTP, site.HTTPSOnly = plainHTTP(s, opts, rec.Name)
		// Apply a host-scoped Origin Rule (host_header / origin / sni), if the
		// classifier judged it faithfully mappable: same predicate, so what is
		// reported AUTO is exactly what gets emitted here.
		if ov, ok := originOverrideForHost(s, rec.Name); ok {
			if ov.Upstream != "" {
				site.Origin.Upstreams = []string{ov.Upstream}
			}
			site.Origin.HostHeader = ov.HostHeader
			site.Origin.SNI = ov.SNI
		}
		// Path-scoped Origin Rules route a matched path to a different origin;
		// they apply zone-wide, so every site carries them.
		site.ScopedProxies = scopedProxies
		sites = append(sites, site)
	}
	sort.SliceStable(sites, func(i, j int) bool { return sites[i].Host < sites[j].Host })
	return sites
}

// originOverrideForHost returns the faithfully-mappable Origin-Rule override
// scoped to host, if any. Path-scoped or unmappable rules return ok=false (the
// classifier keeps them MANUAL), so they are ignored here.
func originOverrideForHost(s cf.Snapshot, host string) (cfexpr.Override, bool) {
	for _, rs := range s.Rulesets {
		if rs.Phase != "http_request_origin" {
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			if ov, ok := cfexpr.OriginOverride(rule.Expression, rule.ActionParams); ok && ov.Host == host {
				return ov, true
			}
		}
	}
	return cfexpr.Override{}, false
}

// pathScopedProxies collects path-scoped Origin Rules (a path matcher + an
// origin) as matcher-guarded reverse_proxies. They apply zone-wide; the scoped
// origin inherits the site's default scheme/verify. Host-scoped and unmappable
// rules are handled elsewhere / left MANUAL: the same OriginOverride predicate.
func pathScopedProxies(s cf.Snapshot, scheme string, verify bool) []ir.ScopedProxy {
	var out []ir.ScopedProxy
	for _, rs := range s.Rulesets {
		if rs.Phase != "http_request_origin" {
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			ov, ok := cfexpr.OriginOverride(rule.Expression, rule.ActionParams)
			if !ok || ov.Match == "" { // host-scoped or unmappable → not here
				continue
			}
			out = append(out, ir.ScopedProxy{
				Match: ov.Match,
				Origin: ir.Origin{
					Upstreams: []string{ov.Upstream}, Scheme: scheme, VerifyTLS: verify,
					HostHeader: ov.HostHeader, SNI: ov.SNI,
				},
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Match < out[j].Match })
	return out
}

// resolveOrigin splits an origin answer into (host:port, scheme, verifyTLS).
// An explicit "http://" / "https://" prefix wins over the SSL-mode default and
// avoids scheme/port conflicts Caddy would reject (e.g. https:// with :80).
func resolveOrigin(answer, defScheme string, defVerify bool) (string, string, bool) {
	switch {
	case strings.HasPrefix(answer, "http://"):
		return strings.TrimPrefix(answer, "http://"), "http", false
	case strings.HasPrefix(answer, "https://"):
		return strings.TrimPrefix(answer, "https://"), "https", defVerify
	default:
		return answer, defScheme, defVerify
	}
}

// originScheme maps the zone SSL mode (and the Flexible ASK answer) to how the
// edge should talk to the origin.
func originScheme(s cf.Snapshot, opts Options) (scheme string, verify bool) {
	switch strings.ToLower(s.Settings.SSL) {
	case "strict":
		// Verified by default; "skip" is an explicit, answered downgrade (the
		// origin's Cloudflare Origin CA cert can't be verified by Caddy; see the
		// origin-verify ASK). classify surfaces this, so it is never a silent break.
		if a, ok := opts.answer("origin-verify"); ok && a == "skip" {
			return "https", false
		}
		return "https", true
	case "full":
		return "https", false
	case "flexible":
		if a, ok := opts.answer("flexible-origin-scheme"); ok {
			return a, false
		}
		return "http", false
	default:
		if a, ok := opts.answer("enable-https"); ok && a == "no" {
			return "http", false
		}
		return "https", false
	}
}

func buildHSTS(s cf.Snapshot) *ir.HSTS {
	h := s.Settings.HSTS
	if h == nil || !h.Enabled {
		return nil
	}
	return &ir.HSTS{MaxAge: h.MaxAge, IncludeSubDomains: h.IncludeSubDomains, Preload: h.Preload}
}

// buildHeaders translates header-transform rules into header ops applied to
// every site. A global rule (expression == "true") is unscoped; a path-scoped
// rule whose expression maps to a Caddy matcher (cfexpr.CaddyMatcher) carries
// that matcher on the op. Host-scoped or compound expressions have no faithful
// matcher: they are skipped here and classified MANUAL, never a silent AUTO
// (classify ⟺ generate, via the same CaddyMatcher predicate).
func buildHeaders(s cf.Snapshot) []ir.HeaderOp {
	var ops []ir.HeaderOp
	for _, rs := range s.Rulesets {
		phase := ""
		switch rs.Phase {
		case "http_request_transform", "http_request_late_transform":
			phase = "request"
		case "http_response_headers_transform":
			phase = "response"
		default:
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			host, match, ok := cfexpr.TransformScope(rule.Expression)
			if !ok {
				continue // compound / host+path / unmappable → left MANUAL by the classifier
			}
			headers, ok := rule.ActionParams["headers"].(map[string]any)
			if !ok {
				continue
			}
			for name, raw := range headers {
				spec, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				op, _ := spec["operation"].(string)
				val, _ := spec["value"].(string)
				if op == "" {
					op = "set"
				}
				ops = append(ops, ir.HeaderOp{Phase: phase, Op: op, Name: name, Value: val, Host: host, Match: match})
			}
		}
	}
	// Deterministic: global ops first, then host-scoped, then path-scoped, each
	// group ordered by name.
	sort.SliceStable(ops, func(i, j int) bool {
		if ops[i].Host != ops[j].Host {
			return ops[i].Host < ops[j].Host
		}
		if ops[i].Match != ops[j].Match {
			return ops[i].Match < ops[j].Match
		}
		return ops[i].Name < ops[j].Name
	})
	return ops
}

// headersForSite selects the header ops that apply to one host. Global ops and
// zone-wide path-scoped ops apply to every site as-is; a host-scoped op applies
// only to its own host, where it is emitted unmatched (the whole block is that
// host), so its Host hint is cleared. The result is re-sorted for a stable,
// matcher-grouped rendering.
func headersForSite(all []ir.HeaderOp, host string) []ir.HeaderOp {
	var out []ir.HeaderOp
	for _, op := range all {
		switch {
		case op.Host == "": // global or path-scoped (zone-wide)
			out = append(out, op)
		case op.Host == host: // host-scoped → this site; drop the scope, emit plainly
			op.Host = ""
			out = append(out, op)
		}
		// else: host-scoped for a different host → not part of this site
	}
	if len(out) == 0 {
		return nil
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Match != out[j].Match {
			return out[i].Match < out[j].Match
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// buildRewrites translates static URL-rewrite transform rules (request phase
// only: a response transform cannot rewrite the URL) into internal rewrites,
// using the same cfexpr.TransformScope + cfexpr.RewriteTarget predicates the
// classifier decides AUTO from (classify ⟺ generate). A dynamic (expression-
// derived) or unmappable rule is skipped here and left MANUAL by the classifier.
func buildRewrites(s cf.Snapshot) []ir.Rewrite {
	var rws []ir.Rewrite
	for _, rs := range s.Rulesets {
		switch rs.Phase {
		case "http_request_transform", "http_request_late_transform":
		default:
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			uri, ok := rule.ActionParams["uri"].(map[string]any)
			if !ok {
				continue
			}
			host, match, ok := cfexpr.TransformScope(rule.Expression)
			if !ok {
				continue
			}
			to, ok := cfexpr.RewriteTarget(uri)
			if !ok {
				continue
			}
			rws = append(rws, ir.Rewrite{Host: host, Match: match, To: to})
		}
	}
	sort.SliceStable(rws, func(i, j int) bool {
		if rws[i].Host != rws[j].Host {
			return rws[i].Host < rws[j].Host
		}
		if rws[i].Match != rws[j].Match {
			return rws[i].Match < rws[j].Match
		}
		return rws[i].To < rws[j].To
	})
	return rws
}

// rewritesForSite mirrors headersForSite for URL rewrites: global/zone-wide
// rewrites apply to every site; a host-scoped one applies only to its host,
// emitted unmatched there (Host cleared).
func rewritesForSite(all []ir.Rewrite, host string) []ir.Rewrite {
	var out []ir.Rewrite
	for _, rw := range all {
		switch {
		case rw.Host == "": // global or path-scoped (zone-wide)
			out = append(out, rw)
		case rw.Host == host: // host-scoped → this site; drop the scope, emit plainly
			rw.Host = ""
			out = append(out, rw)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Match != out[j].Match {
			return out[i].Match < out[j].Match
		}
		return out[i].To < out[j].To
	})
	return out
}

// plainHTTP decides whether host is also served over plain HTTP: only when
// Always Use HTTPS is off and the operator answered plain-http "serve". A
// Page Rule always_use_https on the host keeps its pattern redirecting; one
// that covers the whole host keeps the host HTTPS-only.
func plainHTTP(s cf.Snapshot, opts Options, host string) (bool, []string) {
	if s.Settings.AlwaysUseHTTPS.On() {
		return false, nil
	}
	if a, ok := opts.answer("plain-http"); !ok || a != "serve" {
		return false, nil
	}
	var only []string
	for _, pr := range s.PageRules {
		if pr.Status != "active" || pageRuleHost(pr.Target) != host {
			continue
		}
		// Cloudflare returns this action with a null value: present means on.
		if _, on := pr.Actions["always_use_https"]; !on {
			continue
		}
		p := pageRulePath(pr.Target)
		if p == "/*" || p == "*" {
			return false, nil
		}
		only = append(only, p)
	}
	sort.Strings(only)
	return true, only
}

// redirectsForHost collects redirects that faithfully bind to a given host:
// dynamic redirects with a static target guarded by `http.host eq "<host>"`,
// and Page Rule forwarding_url rules whose pattern is on that host.
func redirectsForHost(s cf.Snapshot, host string) []ir.Redirect {
	var reds []ir.Redirect
	for _, rs := range s.Rulesets {
		if rs.Phase != "http_request_dynamic_redirect" {
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			h, ok := cfexpr.HostEq(rule.Expression)
			if !ok || h != host {
				continue
			}
			tgt, static := cfexpr.StaticRedirectTarget(rule.ActionParams)
			if !static {
				continue
			}
			reds = append(reds, ir.Redirect{Match: "*", To: tgt, Status: cfexpr.RedirectStatus(rule.ActionParams)})
		}
	}
	for _, pr := range s.PageRules {
		if pr.Status != "active" {
			continue
		}
		fwd, ok := pr.Actions["forwarding_url"].(map[string]any)
		if !ok || pageRuleHost(pr.Target) != host {
			continue
		}
		to, _ := fwd["url"].(string)
		status := 302
		if sc, ok := fwd["status_code"].(float64); ok {
			status = int(sc)
		}
		reds = append(reds, ir.Redirect{Match: pageRulePath(pr.Target), To: to, Status: status})
	}
	sort.SliceStable(reds, func(i, j int) bool { return reds[i].Match < reds[j].Match })
	return reds
}

// --- WAF ---------------------------------------------------------------------

func buildWAF(s cf.Snapshot, opts Options) ir.WAFPolicy {
	var w ir.WAFPolicy
	for _, rs := range s.Rulesets {
		switch rs.Phase {
		case "http_request_firewall_custom":
			for _, rule := range rs.Rules {
				if !rule.Enabled {
					continue
				}
				// block/log emit directly. A Cloudflare challenge emits only when
				// the operator opted to harden it into a block (the waf-challenge
				// ASK); otherwise it is skipped and classify surfaces it, never a
				// silent drop. wafRuleFromMatch renders any non-log action as block.
				allow := rule.Action == "block" || rule.Action == "log"
				if !allow && isChallengeAction(rule.Action) {
					if a, ok := opts.answer("waf-challenge:" + rule.Name()); ok && a == "yes" {
						allow = true
					}
				}
				if !allow {
					continue
				}
				// Same predicate the classifier gates AUTO on, so what is reported
				// AUTO is exactly what gets emitted here (the 0%FP invariant).
				m, ok := cfexpr.SimpleWAFMatch(rule.Expression)
				if !ok {
					continue
				}
				switch m.Kind {
				case "country":
					w.BlockCountries = append(w.BlockCountries, m.Value)
				case "asn":
					if n, err := strconv.Atoi(m.Value); err == nil {
						w.BlockASNs = append(w.BlockASNs, n)
					}
				default: // field
					if r, ok := wafRuleFromMatch(rule, m); ok {
						w.CustomRules = append(w.CustomRules, r)
					}
				}
			}
		}
	}
	if blk, _ := cfexpr.RateLimits(RateLimitRules(s)); blk != nil {
		w.RateLimits = []ir.RateLimit{{Requests: blk.Requests, Window: blk.Window, All: blk.All, Paths: blk.Paths}}
	}
	for _, m := range s.ManagedRules {
		if m.Enabled && strings.Contains(strings.ToLower(m.Name), "owasp") {
			w.ManagedOWASP = true
		}
	}
	// Zone IP Access Rules become deny/allow lists and country/ASN blocks. A
	// challenge mode emits only when the operator hardened it into a block (the
	// classifier's challenge-as-block ASK); otherwise classify surfaces it and
	// nothing is emitted, never a silent drop, and never an answered ASK that
	// changes nothing.
	for _, r := range s.IPAccessRules {
		asBlock := r.Mode == "block"
		if !asBlock && isChallengeAction(r.Mode) {
			name := r.Mode + " " + r.Target + "=" + r.Value // matches classifyIPAccessRules' name
			if a, ok := opts.answer("challenge-as-block:" + name); ok && a == "yes" {
				asBlock = true
			}
		}
		if asBlock {
			switch r.Target {
			case "country":
				w.BlockCountries = append(w.BlockCountries, r.Value)
			case "asn":
				if n, ok := parseASN(r.Value); ok {
					w.BlockASNs = append(w.BlockASNs, n)
				}
			case "ip", "ip_range", "ip6":
				if ip, ok := cfexpr.IPToken(r.Value); ok {
					w.BlockIPs = append(w.BlockIPs, ip)
				}
			}
			continue
		}
		if r.Mode == "whitelist" && (r.Target == "ip" || r.Target == "ip_range" || r.Target == "ip6") {
			if ip, ok := cfexpr.IPToken(r.Value); ok {
				w.AllowIPs = append(w.AllowIPs, ip)
			}
		}
	}
	// Zone User-Agent Blocking rules → caddy-waf rules matching HEADERS:User-Agent
	// (the same shape wafRuleFromMatch produces for an http.user_agent firewall
	// rule). A block emits directly; a challenge emits only when hardened into a
	// block (the ua-challenge-as-block ASK): same predicate the classifier uses.
	for _, r := range s.UARules {
		name := r.UserAgent
		if r.Description != "" {
			name = r.Description
		}
		emit := r.Mode == "block"
		if !emit && isChallengeAction(r.Mode) {
			if a, ok := opts.answer("ua-challenge-as-block:" + name); ok && a == "yes" {
				emit = true
			}
		}
		if !emit {
			continue
		}
		w.CustomRules = append(w.CustomRules, ir.WAFRule{
			Description: r.Description,
			Pattern:     cfexpr.ExactPattern(r.UserAgent),
			Targets:     []string{"HEADERS:User-Agent"},
			Action:      "block",
			Score:       10,
			Sample:      r.UserAgent,
		})
	}
	// Country/ASN blocks can arrive from both IP Access Rules and firewall custom
	// rules (a zone may express the same block twice): dedup so the directive is
	// emitted once.
	w.BlockCountries = dedupStrings(w.BlockCountries)
	w.BlockASNs = dedupInts(w.BlockASNs)
	w.AllowIPs = dedupStrings(w.AllowIPs)
	return w
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func dedupInts(in []int) []int {
	seen := map[int]bool{}
	out := in[:0]
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// parseASN turns "AS64512" or "64512" into 64512.
func parseASN(s string) (int, bool) {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "AS")
	n := 0
	if s == "" {
		return 0, false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	return n, true
}

// wafRuleFromMatch turns a faithfully-matched single-field firewall rule into a
// caddy-waf rule. The match came from cfexpr.SimpleWAFMatch (the shared
// predicate), so this only ever runs for shapes the classifier reported AUTO.
// isChallengeAction reports whether a Cloudflare firewall action is a challenge
// (CAPTCHA/JS): the actions the operator may opt to harden into a hard block.
func isChallengeAction(a string) bool {
	return a == "managed_challenge" || a == "challenge" || a == "js_challenge"
}

func wafRuleFromMatch(rule cf.Rule, m cfexpr.WAFMatch) (ir.WAFRule, bool) {
	target, pattern, ok := cfexpr.WAFFieldRule(m)
	if !ok {
		return ir.WAFRule{}, false
	}
	action := "block"
	if rule.Action == "log" {
		action = "log"
	}
	return ir.WAFRule{
		Description: rule.Description,
		Pattern:     pattern,
		Targets:     []string{target},
		Action:      action,
		Score:       10,
		Sample:      m.Value,
	}, true
}

// --- small helpers -----------------------------------------------------------

func isHTTPFrontable(recType string) bool {
	switch strings.ToUpper(recType) {
	case "A", "AAAA", "CNAME":
		return true
	}
	return false
}

func normalizeTTL(ttl int) int {
	if ttl <= 1 { // Cloudflare "automatic"
		return 300
	}
	return ttl
}

func hasWildcardCert(s cf.Snapshot) bool {
	for _, c := range s.Certificates {
		for _, h := range c.Hosts {
			if strings.HasPrefix(h, "*.") {
				return true
			}
		}
	}
	return false
}

func pageRuleHost(target string) string {
	t := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	if i := strings.IndexByte(t, '/'); i >= 0 {
		return t[:i]
	}
	return t
}

func pageRulePath(target string) string {
	t := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	if i := strings.IndexByte(t, '/'); i >= 0 {
		return t[i:]
	}
	return "/*"
}

// fieldMatch parses `http.<field> eq|contains "<value>"`.
// RateLimitRules lists the zone's enabled rate-limiting rules, in snapshot
// order, in the shape cfexpr.RateLimits decides on. The classifier calls it too,
// so both read the same rules in the same order.
func RateLimitRules(s cf.Snapshot) []cfexpr.RateLimitRule {
	var out []cfexpr.RateLimitRule
	for _, rs := range s.Rulesets {
		if rs.Phase != "http_ratelimit" {
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled || rule.RateLimit == nil {
				continue
			}
			rl := rule.RateLimit
			out = append(out, cfexpr.RateLimitRule{
				Expression: rule.Expression, Action: rule.Action,
				Requests: rl.RequestsPerPeriod, Period: rl.Period, Timeout: rl.MitigationTimeout,
				Characteristics: rl.Characteristics,
			})
		}
	}
	return out
}
