// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Package classify is the verdict engine. It turns a cloudflare.Snapshot into a
// report.Report by classifying every element AUTO / ASK / MANUAL. The single
// invariant that makes the 0% false-positive claim true: when equivalence
// cannot be proven, classification degrades to ASK or MANUAL, never AUTO. Every
// branch below is written to fail toward honesty, not toward coverage.
package classify

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fabriziosalmi/flareover/internal/cfexpr"
	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/report"
)

// Classify produces the full assessment report for a snapshot.
func Classify(s cf.Snapshot) report.Report {
	r := report.Report{Zone: s.Zone.Name}
	add := func(f report.Finding) { r.Findings = append(r.Findings, f) }

	classifyDNS(s, add)
	classifyDNSSEC(s, add)
	classifyTLS(s, add)
	classifyGlobalSettings(s, add)
	classifyPageRules(s, add)
	classifyRulesets(s, add)
	classifyRateLimits(s, add)
	classifyManagedRules(s, add)
	classifyIPAccessRules(s, add)
	classifyUARules(s, add)
	classifyScrapeShield(s, add)
	classifySnippets(s, add)
	classifyWorkers(s, add)
	classifyLoadBalancers(s, add)
	classifyR2(s, add)
	classifyAccess(s, add)
	classifyEmail(s, add)
	classifyStaleCapture(s, add)
	classifyExtractionGaps(s, add)

	return r
}

// classifyStaleCapture reports a snapshot written before the extractor could
// record what it failed to read.
//
// This is the same boundary condition as classifyExtractionGaps, one step
// earlier: that function classifies the gaps a snapshot declares, and this one
// classifies a snapshot that cannot declare any. Below schema_version 2 an
// absent surface and an unread surface are the same empty slice, so the report
// would claim full coverage on the strength of a file's age. The case that
// makes this a security property rather than a tidiness one is Cloudflare
// Access: plan.accessGatedHosts reads an empty AccessApps as "no host needs an
// identity gate" and emits a plain reverse_proxy for every host, which would
// publish an application that today requires a login.
func classifyStaleCapture(s cf.Snapshot, add func(report.Finding)) {
	if !s.PredatesGapReporting() {
		return
	}
	shape := fmt.Sprintf("schema_version %d", s.SchemaVersion)
	if s.SchemaVersion == 0 {
		shape = "no schema_version at all"
	}
	add(manual("extraction-gap", "snapshot schema_version",
		fmt.Sprintf("This snapshot carries %s; this build writes %d. A snapshot written before that version could not record which surfaces extraction failed to read, so anything absent here may be absent from the zone or merely never read, and nothing distinguishes the two. That includes Cloudflare Access, whose emptiness is what decides that a host needs no identity gate. Re-run `flareover extract` and re-assess before trusting this report.",
			shape, cf.CurrentSchemaVersion)))
}

// classifyExtractionGaps turns every surface the extractor could not read into a
// MANUAL finding.
//
// This is the contract's boundary condition. Everything else in this file
// classifies what the snapshot *contains*; this classifies what it is missing.
// Without it, a token lacking Firewall Services:Read produces a snapshot with no
// IP access rules, and the report says the zone has none — a false claim of full
// coverage, produced by an absence rather than a mistranslation. A gap can never
// be AUTO or ASK: the tool does not know what it did not read, so there is
// nothing to generate and no bounded question to ask.
func classifyExtractionGaps(s cf.Snapshot, add func(report.Finding)) {
	for _, g := range s.ExtractionGaps {
		why := fmt.Sprintf("Extraction could not read this surface, so the snapshot does not describe it: anything configured there is NOT covered by this report and was NOT migrated. %s Cause: %s",
			gapRemedy(g), gapDetail(g))
		add(manual("extraction-gap", g.Surface, why))
	}
}

// gapRemedy picks the instruction that matches the cause.
//
// warn() is called for every non-fatal read failure, so one text covered a
// missing token scope, an unset account id, a rate limit and a transient 5xx —
// and it named the first for all four. An operator throttled halfway through an
// account-wide extraction got a list of MANUAL items each telling them to
// obtain permissions they already had, while the actual remedy (wait, re-run)
// appeared nowhere.
func gapRemedy(g cf.Gap) string {
	d := strings.ToLower(g.Detail)
	switch {
	case strings.Contains(d, "rate limited") || strings.Contains(d, "429"):
		return "The API refused the read because this token is being rate limited, not because it lacks access: wait for the limit to reset and re-run `flareover extract`, then re-assess."
	case strings.Contains(d, "transient") || strings.Contains(d, "http 5"):
		return "The API failed transiently rather than refusing access: re-run `flareover extract`, then re-assess."
	case strings.Contains(d, "cloudflare_account_id"):
		return "This surface is account-scoped: set CLOUDFLARE_ACCOUNT_ID and re-run `flareover extract`, then re-assess."
	case strings.Contains(d, "scope") || strings.Contains(d, "403") || strings.Contains(d, "401"):
		return "Re-run `flareover extract` with a token that can read it, then re-assess."
	}
	return "Re-run `flareover extract` once the cause below is addressed, then re-assess."
}

func gapDetail(g cf.Gap) string {
	if strings.TrimSpace(g.Detail) == "" {
		return "not reported"
	}
	return g.Detail
}

// --- DNS ---------------------------------------------------------------------

func classifyDNS(s cf.Snapshot, add func(report.Finding)) {
	for _, rec := range s.DNSRecords {
		name := fmt.Sprintf("%s %s", rec.Type, rec.Name)
		if rec.Proxied {
			// Orange cloud: the record content is a Cloudflare edge IP, not the
			// true origin. We cannot know the backend from the snapshot alone.
			add(report.Finding{
				Kind: "dns", Name: name, Verdict: report.Ask, Target: "powerdns",
				Rationale: "Proxied (orange-cloud) record hides the true origin behind Cloudflare; the new edge needs the real backend address.",
				Question: &report.Question{
					ID:      "origin:" + rec.Name,
					Prompt:  fmt.Sprintf("Real origin (host:port) that %s should forward to?", rec.Name),
					Options: []string{"<host:port>"},
					Default: "",
				},
			})
			continue
		}
		if !rec.MappedType() {
			add(manual("dns", name, fmt.Sprintf("Record type %s: flareover renders A, AAAA, CNAME, NS, MX, SRV, TXT and CAA, and copying Cloudflare's content for any other type is not proven to give the right rdata (a URI record's priority, for one, is a separate field), so it is not carried over: recreate it by hand.", strings.ToUpper(rec.Type))))
			continue
		}
		if rec.FlattenedApexCNAME(s.Zone.Name) {
			add(manual("dns", name, fmt.Sprintf("CNAME at the zone apex: Cloudflare flattens it into the addresses of %s. Standard DNS forbids a CNAME beside the apex SOA, NS, MX and TXT (PowerDNS answers CNAME to those queries, or refuses the zone), so it is not carried over: publish the target's A/AAAA at the apex, or an ALIAS record where the DNS provider supports one.", rec.Content)))
			continue
		}
		// Grey-clouded / non-proxyable records transcribe 1:1 to PowerDNS.
		add(report.Finding{
			Kind: "dns", Name: name, Verdict: report.Auto, Target: "powerdns",
			Rationale: "Unproxied record copied verbatim into the authoritative PowerDNS zone.",
		})
	}
}

func classifyDNSSEC(s cf.Snapshot, add func(report.Finding)) {
	if s.Settings.DNSSEC != "active" {
		return
	}
	add(report.Finding{
		Kind: "dnssec", Name: s.Zone.Name, Verdict: report.Ask, Target: "powerdns",
		Rationale: "DNSSEC is active. PowerDNS can sign the zone, but the DS record at the registrar must be replaced during cutover or resolution breaks.",
		Question: &report.Question{
			ID:      "dnssec-ds-update",
			Prompt:  "Confirm you can update the DS record at the registrar during cutover?",
			Options: []string{"yes", "no"},
			Default: "no",
		},
	})
}

// --- TLS / SSL mode ----------------------------------------------------------

func classifyTLS(s cf.Snapshot, add func(report.Finding)) {
	switch strings.ToLower(s.Settings.SSL) {
	case "strict":
		// Full (strict) verifies the origin cert, but on Cloudflare that cert is
		// typically a Cloudflare Origin CA cert, trusted ONLY by Cloudflare. A
		// self-hosted Caddy edge would fail to verify it, so emitting verify_tls
		// unconditionally would ship a Caddyfile whose edge→origin handshake
		// breaks. Not a silent AUTO: ask how the new edge should trust the origin.
		add(report.Finding{
			Kind: "tls", Name: "ssl-mode", Verdict: report.Ask, Target: "caddy",
			Rationale: "SSL Full (strict) verifies the origin certificate, but a Cloudflare Origin CA cert is trusted only by Cloudflare: a self-hosted Caddy edge cannot verify it. Reproduce the verified edge→origin link with a replacement origin cert, or accept an encrypted-but-unverified link (a downgrade from strict).",
			Question: &report.Question{
				ID:      "origin-verify",
				Prompt:  "Verify the origin certificate on the new edge? 'verify' needs a replacement trusted origin cert (issue one via CertMate and install it on the origin, or pass --origin-ca <ca.pem>); 'skip' encrypts but does not verify (a downgrade from strict).",
				Options: []string{"verify", "skip"}, Default: "verify",
			},
		})
	case "full":
		add(auto("tls", "ssl-mode", "caddy",
			"SSL Full → Caddy terminates TLS and forwards over HTTPS without verifying the origin cert."))
	case "flexible":
		add(report.Finding{
			Kind: "tls", Name: "ssl-mode", Verdict: report.Ask, Target: "caddy",
			Rationale: "SSL Flexible means Cloudflare→origin is plaintext HTTP. That is insecure and often reflects an origin with no TLS. Confirm the intended origin scheme.",
			Question: &report.Question{
				ID: "flexible-origin-scheme", Prompt: "Keep plaintext HTTP to the origin (Flexible), or upgrade to HTTPS?",
				Options: []string{"http", "https"}, Default: "http",
			},
		})
	case "off", "":
		add(report.Finding{
			Kind: "tls", Name: "ssl-mode", Verdict: report.Ask, Target: "caddy",
			Rationale: "SSL is off / not captured. Confirm whether the site should serve HTTPS on the new edge.",
			Question:  &report.Question{ID: "enable-https", Prompt: "Serve HTTPS on the new edge?", Options: []string{"yes", "no"}, Default: "yes"},
		})
	default:
		add(manual("tls", "ssl-mode",
			fmt.Sprintf("Unrecognized SSL mode %q; cannot map without a decision.", s.Settings.SSL)))
	}

	// Edge certificate issuance strategy.
	needWildcard := false
	for _, c := range s.Certificates {
		for _, h := range c.Hosts {
			if strings.HasPrefix(h, "*.") {
				needWildcard = true
			}
		}
	}
	if needWildcard {
		add(auto("tls", "certificate", "certmate",
			"Wildcard edge cert → CertMate issues via DNS-01 through PowerDNS (Caddy's native ACME is HTTP-01 only and cannot do wildcards)."))
	} else if len(s.Certificates) > 0 {
		add(auto("tls", "certificate", "certmate",
			"Edge certificate → CertMate issues per-host certs (Let's Encrypt, or Actalis for an EU CA); Caddy consumes them."))
	}
}

// cacheNote says why caching is MANUAL. flareover used to emit a zone-wide
// souin cache: it stored HTML and, measured in the pinned build, served a page
// fetched with a session cookie or an Authorization header to anonymous
// visitors. Until a faithful mapping exists, nothing is cached.
const cacheNote = "The new edge caches nothing: flareover generates no cache, because a zone-wide cache stores HTML and can serve one user's logged-in page to another. If the origin needs one, add it by hand, scoped to static paths (the Caddy build carries the souin module)."

func classifyGlobalSettings(s cf.Snapshot, add func(report.Finding)) {
	st := s.Settings
	if st.AlwaysUseHTTPS.On() {
		add(auto("redirect", "always-use-https", "caddy", "Always Use HTTPS → Caddy global HTTP→HTTPS redirect (built in)."))
	} else if len(s.ProxiedHTTPHosts()) > 0 {
		// Caddy redirects HTTP to HTTPS on its own for every site with a
		// certificate, so off had no mapping and the edge redirected anyway.
		add(report.Finding{
			Kind: "redirect", Name: "always-use-https", Verdict: report.Ask, Target: "caddy",
			Rationale: "Always Use HTTPS is off: Cloudflare serves plain HTTP requests. Caddy redirects HTTP to HTTPS (308) unless the site is also served over HTTP.",
			Question: &report.Question{ID: "plain-http", Prompt: "Keep redirecting HTTP to HTTPS on the new edge, or serve plain HTTP as Cloudflare does?",
				Options: []string{"redirect", "serve"}, Default: "redirect"},
		})
	}
	if st.HSTS != nil && st.HSTS.Enabled {
		add(auto("tls", "hsts", "caddy",
			fmt.Sprintf("HSTS → Strict-Transport-Security header (max-age=%d, includeSubDomains=%v, preload=%v).",
				st.HSTS.MaxAge, st.HSTS.IncludeSubDomains, st.HSTS.Preload)))
	}
	switch v := st.MinTLSVersion; v {
	case "":
	case "1.2", "1.3":
		add(auto("tls", "min-tls-version", "caddy",
			fmt.Sprintf("Minimum TLS %s → Caddy tls protocols floor.", v)))
	case "1.0", "1.1":
		// Caddy accepts only tls1.2 and tls1.3 in `protocols`: emitting the
		// Cloudflare value verbatim makes the whole Caddyfile fail to load.
		// Cloudflare's default is 1.0, so most zones land here.
		add(report.Finding{
			Kind: "tls", Name: "min-tls-version", Verdict: report.Ask, Target: "caddy",
			Rationale: fmt.Sprintf("Minimum TLS %s on Cloudflare. Caddy serves only TLS 1.2 and 1.3, so clients limited to TLS 1.0/1.1 are refused on the new edge. Choose the new floor.", v),
			Question:  &report.Question{ID: "min-tls-floor", Prompt: "Minimum TLS version on the new edge?", Options: []string{"1.2", "1.3"}, Default: "1.2"},
		})
	default:
		add(manual("tls", "min-tls-version",
			fmt.Sprintf("Unrecognized minimum TLS version %q; Caddy keeps its default floor (TLS 1.2).", v)))
	}
	if len(s.ProxiedHTTPHosts()) > 0 {
		level := st.CacheLevel
		if level == "" {
			level = "not captured"
		}
		add(manual("cache", "edge-cache",
			fmt.Sprintf("Cloudflare caches proxied traffic at the edge (cache level: %s; by default static file extensions, never HTML). %s", level, cacheNote)))
	}
	if st.HTTP3.On() {
		add(auto("proto", "http3", "caddy", "HTTP/3 → Caddy serves HTTP/3 (enabled by default)."))
	}
	if st.AutomaticHTTPSRewrites.On() {
		// Cloudflare rewrites http:// asset links inside response BODIES. Caddy's
		// default build has no response-body replace directive (the xcaddy build
		// carries only caddy-waf + souin), and nothing in the plan/IR emits one,
		// so this cannot be AUTO without silently claiming coverage it never emits.
		add(manual("transform", "automatic-https-rewrites",
			"Automatic HTTPS Rewrites rewrites http:// asset links in response bodies; Caddy's default build has no equivalent (it would need a response-body replace plugin): reproduce it at the origin/app."))
	}
	if len(st.Ciphers) > 0 {
		// A custom cipher list is not mapped: ir.TLS carries no cipher field and the
		// caddy generator emits only `protocols`, never `ciphers`. Surfacing this as
		// an answerable ASK would be a false-ASK (the answer changes nothing), so it
		// is MANUAL: Caddy's default suite is safe but not a faithful reproduction.
		add(manual("tls", "custom-ciphers",
			"A custom cipher suite is configured. Caddy's default cipher set is safe but flareover does not map a custom list: apply cipher customization by hand if it is required."))
	}
}

// --- Page Rules --------------------------------------------------------------

func classifyPageRules(s cf.Snapshot, add func(report.Finding)) {
	fwd := plan.PageRuleRedirectDecisions(s) // the same decisions the plan builder reads
	for i, pr := range s.PageRules {
		if pr.Status != "active" {
			continue
		}
		name := pr.Target
		// A page rule may carry several actions; classify each once, but collapse
		// the cache-related actions into a single cache finding so a rule with
		// cache_level + edge_cache_ttl doesn't surface as duplicates. No cache is
		// generated (see cacheNote), so every cache action is MANUAL.
		cacheEmitted := false
		for action := range pr.Actions {
			switch action {
			case "forwarding_url":
				d := fwd[i]
				switch {
				case d.Manual != "":
					add(manual("redirect", name, d.Manual))
				case d.Note != "":
					add(partial("redirect", name, "caddy", fmt.Sprintf("Page Rule forwarding_url → Caddy redir to %s (%d). %s", d.Redirect.To, d.Redirect.Status, d.Note)))
				default:
					add(auto("redirect", name, "caddy", fmt.Sprintf("Page Rule forwarding_url → Caddy redir to %s (%d).", d.Redirect.To, d.Redirect.Status)))
				}
			case "always_use_https":
				add(auto("redirect", name, "caddy", "Page Rule Always Use HTTPS → Caddy HTTP→HTTPS redirect for the matched pattern."))
			case "cache_level", "edge_cache_ttl", "browser_cache_ttl":
				if !cacheEmitted {
					cacheEmitted = true
					add(manual("cache", name, "Page Rule cache settings (cache_level, edge_cache_ttl, browser_cache_ttl) are not reproduced. "+cacheNote))
				}
			case "ssl":
				add(partial("tls", name, "caddy", "Page Rule per-URL SSL override → Caddy per-site TLS; review scope."))
			default:
				add(manual("pagerule", name,
					fmt.Sprintf("Page Rule action %q has no faithful deterministic mapping.", action)))
			}
		}
	}
}

// --- Rules engine ------------------------------------------------------------

func classifyRulesets(s cf.Snapshot, add func(report.Finding)) {
	proxied := s.ProxiedHTTPHosts() // hosts that become a Caddy site (for host-scoped rules)
	// The plan builder reads the same decisions, one per enabled rule of the
	// redirect phase in snapshot order, which is the order this loop visits.
	redirects, next := plan.SingleRedirectDecisions(s), 0
	for _, rs := range s.Rulesets {
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			name := ruleName(rule)
			switch rs.Phase {
			case "http_request_firewall_custom":
				classifyCustomWAFRule(rule, name, add)
			case "http_ratelimit":
				// Decided zone-wide (caddy-waf has one rate_limit block): see
				// classifyRateLimits, called once from Classify.
			case "http_request_transform", "http_request_late_transform", "http_response_headers_transform":
				classifyTransform(rule, rs.Phase, name, proxied, add)
			case "http_request_dynamic_redirect":
				classifyRedirect(redirects[next], name, add)
				next++
			case "http_request_cache_settings":
				add(manual("cache", name, "Cache rule is not reproduced. "+cacheNote))
			case "http_config_settings":
				classifyConfigRule(rule, name, add)
			case "http_request_origin":
				classifyOriginRule(rule, name, add)
			default:
				add(manual("ruleset", name,
					fmt.Sprintf("Ruleset phase %q is not yet mapped; handle manually.", rs.Phase)))
			}
		}
	}
}

func classifyCustomWAFRule(rule cf.Rule, name string, add func(report.Finding)) {
	switch rule.Action {
	case "block", "log":
		// AUTO only for shapes the plan actually emits (SimpleWAFMatch is the
		// shared predicate), otherwise the coverage report would claim a mapping
		// the generator drops, a false positive.
		if m, ok := cfexpr.SimpleWAFMatch(rule.Expression); ok && wafEmittable(m) {
			switch m.Kind {
			case "country", "asn":
				add(partial("waf-custom", name, "caddy-waf", wafAutoRationale(m)))
			default:
				add(auto("waf-custom", name, "caddy-waf", wafAutoRationale(m)))
			}
		} else if ok {
			add(manual("waf-custom", name, fmt.Sprintf(
				"Custom firewall rule matches field %q with %q: caddy-waf has no target holding exactly that value, or the literal carries an escape: reproduce it by hand.", m.Field, m.Op)))
		} else {
			// The plan emits only SimpleWAFMatch shapes, so a compound/non-standard
			// expression has no faithful mapping, and no answer could change that.
			// MANUAL, never an ASK the generator would silently ignore (0%FP).
			add(manual("waf-custom", name,
				"Custom firewall rule uses a compound or non-standard Cloudflare expression with no faithful caddy-waf translation: reproduce the intent by hand (compose caddy-waf conditions)."))
		}
	case "managed_challenge", "challenge", "js_challenge":
		// caddy-waf can block or log, not issue a CAPTCHA/JS challenge. Converting
		// to a hard block is a faithful-to-intent hardening the operator can opt
		// into, but only when the match is one the plan can actually emit. Offer
		// the ASK only for a SimpleWAFMatch expression (the plan honors it); a
		// compound match can't be reproduced even as a block, so it is MANUAL,
		// never an ASK the generator would then ignore.
		if m, ok := cfexpr.SimpleWAFMatch(rule.Expression); ok && wafEmittable(m) {
			add(report.Finding{
				Kind: "waf-custom", Name: name, Verdict: report.Ask, Target: "caddy-waf",
				Rationale: "Cloudflare challenge (CAPTCHA/JS) has no caddy-waf equivalent; caddy-waf can block or log, not challenge.",
				Question:  &report.Question{ID: "waf-challenge:" + name, Prompt: "Convert this challenge to a hard block?", Options: []string{"yes", "no"}, Default: "no"},
			})
		} else {
			add(manual("waf-custom", name,
				"Cloudflare challenge on a compound/non-standard expression: caddy-waf cannot challenge, and the match can't be reproduced even as a hard block: handle by hand."))
		}
	case "skip", "set_config":
		add(manual("waf-custom", name, "Rule uses skip/set_config (bypass/override semantics) that have no faithful caddy-waf equivalent."))
	default:
		add(manual("waf-custom", name, fmt.Sprintf("Firewall action %q has no faithful caddy-waf mapping.", rule.Action)))
	}
}

// wafEmittable reports whether the plan builder emits a SimpleWAFMatch: country
// and ASN matches always, a field match only when cfexpr.WAFFieldRule maps it
// (the same predicate buildWAF uses, so classify and generate agree).
func wafEmittable(m cfexpr.WAFMatch) bool {
	if m.Kind != "field" {
		return true
	}
	_, _, ok := cfexpr.WAFFieldRule(m)
	return ok
}

// The geolocation caveat of every country and ASN block, stated once.
const (
	geoCountryNote = "Country block → caddy-waf block_countries, looked up in the MaxMind GeoLite2 Country database the edge must provide (without it caddy-waf answers 403 to every request). Cloudflare uses its own geolocation, so an address near a border can resolve to a different country."
	geoASNNote     = "ASN block → caddy-waf block_asns, looked up in the MaxMind GeoLite2 ASN database the edge must provide (without it caddy-waf answers 403 to every request). Cloudflare uses its own routing data, so a recently moved prefix can resolve to a different ASN."
)

// wafAutoRationale explains what a faithfully-mappable firewall rule becomes.
func wafAutoRationale(m cfexpr.WAFMatch) string {
	switch m.Kind {
	case "country":
		return geoCountryNote
	case "asn":
		return geoASNNote
	default:
		target, _, _ := cfexpr.WAFFieldRule(m)
		return fmt.Sprintf("%s %s → caddy-waf rule on %s, case-sensitive, %s.", m.Field, m.Op, target, opMeaning(m.Op))
	}
}

func opMeaning(op string) string {
	if strings.EqualFold(op, "eq") {
		return "matching the whole value"
	}
	return "matching a substring"
}

// classifyRateLimits reports every enabled rate-limiting rule with the verdict
// cfexpr.RateLimits gives it, over the same rule list the plan builder emits
// from (plan.RateLimitRules), so what is AUTO here is exactly what is emitted.
func classifyRateLimits(s cf.Snapshot, add func(report.Finding)) {
	rules := plan.RateLimitRules(s)
	_, verdicts := cfexpr.RateLimits(rules)
	i := 0
	for _, rs := range s.Rulesets {
		if rs.Phase != "http_ratelimit" {
			continue
		}
		for _, rule := range rs.Rules {
			if !rule.Enabled {
				continue
			}
			name := ruleName(rule)
			if rule.RateLimit == nil {
				add(manual("ratelimit", name, "Rate-limit rule missing characteristics; cannot map."))
				continue
			}
			v := verdicts[i]
			i++
			switch {
			case v.Emitted && v.Partial:
				add(partial("ratelimit", name, "caddy-waf", v.Why))
			case v.Emitted:
				add(auto("ratelimit", name, "caddy-waf", v.Why))
			default:
				add(manual("ratelimit", name, v.Why))
			}
		}
	}
}

func classifyTransform(rule cf.Rule, phase, name string, proxied map[string]bool, add func(report.Finding)) {
	// Header transforms and simple URL rewrites map cleanly onto Caddy, which,
	// unlike some proxies, supports arbitrary request/response header ops.
	if _, ok := rule.ActionParams["headers"]; ok {
		// Same cfexpr.TransformScope predicate the plan builder emits from, so a
		// header transform is AUTO only when config is actually generated for it
		// (classify ⟺ generate). Global → every site; path-scoped → a matcher-
		// guarded directive on every site; host-scoped → an unmatched directive in
		// that host's block, but only if the host is a proxied record (else there
		// is no site to attach it to). Compound/host+path → MANUAL, never silent.
		host, match, ok := cfexpr.TransformScope(rule.Expression)
		_, why := cfexpr.HeaderOps(rule.ActionParams, phase != "http_response_headers_transform")
		switch {
		case why != "":
			add(manual("transform", name, "Header transform not generated: "+why+". Reproduce it by hand (Caddy's header and request_header take placeholders such as {remote_host})."))
		case !ok:
			add(manual("transform", name, "Compound or host+path header transform: no faithful Caddy matcher; reproduce it by hand (e.g. `@m <matcher>` then `header @m …`)."))
		case host != "" && !proxied[host]:
			add(manual("transform", name, "Header transform scoped to a host with no proxied record: there is no migrated site to attach it to; reproduce it by hand."))
		case host != "":
			add(auto("transform", name, "caddy", "Host-scoped header transform → Caddy header directive in that host's site block."))
		case match != "":
			add(auto("transform", name, "caddy", "Path-scoped header transform → Caddy header directive guarded by a path matcher."))
		default:
			add(auto("transform", name, "caddy", "Global header transform → Caddy header directive (add/set/remove request or response headers)."))
		}
		return
	}
	if uri, ok := rule.ActionParams["uri"].(map[string]any); ok {
		// Same predicates the plan emits from: the scope must be a faithful Caddy
		// matcher (global/host/path) AND the target must be static (a literal path/
		// query, not expression-derived). A host-scoped rewrite also needs its host
		// to be a proxied site. Anything else → MANUAL, never a silent AUTO.
		host, _, scopeOK := cfexpr.TransformScope(rule.Expression)
		_, targetOK := cfexpr.RewriteTarget(uri)
		switch {
		case !scopeOK || !targetOK:
			add(manual("transform", name, "URL rewrite with a dynamic (expression-derived) target, a target with characters Caddy would not read literally (braces, quotes, backslash, whitespace), or a compound/unmappable match: no faithful static Caddy rewrite; reproduce it by hand."))
		case host != "" && !proxied[host]:
			add(manual("transform", name, "URL rewrite scoped to a host with no proxied record: there is no migrated site to attach it to; reproduce it by hand."))
		default:
			add(auto("transform", name, "caddy", "Static URL rewrite → Caddy rewrite directive (matcher-guarded when path-scoped)."))
		}
		return
	}
	add(manual("transform", name, "Transform rule with dynamic/expression-derived values has no faithful static mapping."))
}

// caddyMappableConfig lists Config-Rule settings that Caddy could reproduce if
// a generator were built; everything else is a Cloudflare-only edge feature.
var caddyMappableConfig = map[string]bool{
	"automatic_https_rewrites": true,
	"ssl":                      true,
}

// classifyConfigRule gives Config Rules a specific verdict. They toggle
// Cloudflare edge features per matched request; we do not generate them yet, so
// the honest verdict is MANUAL, but with the exact settings named and split
// into "a Caddy generator could map this" vs "provider-only, no supported
// equivalent yet", which is far more useful than a generic "phase not mapped".
func classifyConfigRule(rule cf.Rule, name string, add func(report.Finding)) {
	var mappable, cfOnly []string
	for k := range rule.ActionParams {
		if caddyMappableConfig[k] {
			mappable = append(mappable, k)
		} else {
			cfOnly = append(cfOnly, k)
		}
	}
	sort.Strings(mappable)
	sort.Strings(cfOnly)
	var parts []string
	if len(mappable) > 0 {
		parts = append(parts, "Caddy-mappable once a Config-Rule generator exists: "+strings.Join(mappable, ", "))
	}
	if len(cfOnly) > 0 {
		parts = append(parts, "provider-only edge features with no supported equivalent yet: "+strings.Join(cfOnly, ", "))
	}
	add(manual("config-rule", name, "Config Rule ("+strings.Join(parts, "; ")+")."))
}

// classifyOriginRule gives Origin Rules a specific verdict. Host-header / origin
// / SNI overrides are reproducible in Caddy (header_up Host, upstream, matchers)
// but no generator emits them yet, so MANUAL with the concrete params named.
func classifyOriginRule(rule cf.Rule, name string, add func(report.Finding)) {
	// A host-scoped rule whose parameters all map (host_header / origin / sni) is
	// emitted as a Caddy reverse_proxy override: the same predicate the plan uses.
	if _, ok := cfexpr.OriginOverride(rule.Expression, rule.ActionParams); ok {
		add(auto("origin-rule", name, "caddy",
			"Host-scoped Origin Rule → Caddy reverse_proxy override (header_up Host / upstream / tls_server_name)."))
		return
	}
	var keys []string
	for k := range rule.ActionParams {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	detail := "no parameters"
	if len(keys) > 0 {
		detail = strings.Join(keys, ", ")
	}
	add(manual("origin-rule", name,
		"Origin Rule ("+detail+"): path-scoped, or a parameter with no faithful Caddy mapping; recreate by hand (reverse_proxy header_up Host / upstream / matchers)."))
}

func classifyRedirect(d plan.SingleRedirectDecision, name string, add func(report.Finding)) {
	if d.Manual != "" {
		add(manual("redirect", name, d.Manual))
		return
	}
	q := ""
	if d.Redirect.KeepQuery {
		q = ", with the request query string"
	}
	add(auto("redirect", name, "caddy", fmt.Sprintf("Single Redirect with a static target → Caddy redir to %s (%d%s), before the WAF as on Cloudflare.", d.Redirect.To, d.Redirect.Status, q)))
}

// --- Managed rules / Workers / misc -----------------------------------------

func classifyManagedRules(s cf.Snapshot, add func(report.Finding)) {
	for _, m := range s.ManagedRules {
		if !m.Enabled {
			continue
		}
		add(partial("waf-managed", m.Name, "caddy-waf",
			"Cloudflare managed ruleset → caddy-waf OWASP CRS import. OWASP CRS is not byte-identical to Cloudflare's proprietary set; coverage is comparable, not equal."))
	}
}

func classifyIPAccessRules(s cf.Snapshot, add func(report.Finding)) {
	for _, r := range s.IPAccessRules {
		name := fmt.Sprintf("%s %s=%s", r.Mode, r.Target, r.Value)
		switch r.Mode {
		case "block":
			switch r.Target {
			case "country":
				add(partial("ip-access", name, "caddy-waf", geoCountryNote))
			case "asn":
				add(partial("ip-access", name, "caddy-waf", geoASNNote))
			case "ip", "ip_range", "ip6":
				if _, ok := cfexpr.IPToken(r.Value); !ok {
					add(manual("ip-access", name, fmt.Sprintf("Block value %q is not an IP address or CIDR: not carried over.", r.Value)))
					continue
				}
				add(auto("ip-access", name, "caddy-waf", "IP/CIDR block → caddy-waf ip_blacklist_file entry."))
			default:
				add(manual("ip-access", name, fmt.Sprintf("Block on target %q has no caddy-waf mapping.", r.Target)))
			}
		case "whitelist":
			// buildWAF only materializes an allow entry for IP/CIDR targets
			// (AllowIPs); there is no allow-country / allow-ASN directive in
			// ir.WAFPolicy or caddy-waf, so a country/ASN allowlist must not be AUTO.
			switch r.Target {
			case "ip", "ip_range", "ip6":
				if _, ok := cfexpr.IPToken(r.Value); !ok {
					add(manual("ip-access", name, fmt.Sprintf("Allowlist value %q is not an IP address or CIDR: not carried over.", r.Value)))
					continue
				}
				add(auto("ip-access", name, "caddy-waf", "IP/CIDR allowlist → the client skips the WAF entirely (a `not remote_ip` matcher), as a Cloudflare allow rule skips every security check."))
			default:
				add(manual("ip-access", name, fmt.Sprintf("Allowlist on target %q has no caddy-waf allow directive (only IP/CIDR allowlists map).", r.Target)))
			}
		case "challenge", "js_challenge", "managed_challenge":
			add(report.Finding{
				Kind: "ip-access", Name: name, Verdict: report.Ask, Target: "caddy-waf",
				Rationale: "Challenge modes have no faithful caddy-waf equivalent (there is no interactive challenge). Treating as a hard block changes behavior for legitimate users.",
				Question:  &report.Question{ID: "challenge-as-block:" + name, Prompt: "Convert this challenge to a hard block?", Options: []string{"yes", "no"}, Default: "no"},
			})
		default:
			add(manual("ip-access", name, fmt.Sprintf("Access rule mode %q is not mapped.", r.Mode)))
		}
	}
}

func classifyUARules(s cf.Snapshot, add func(report.Finding)) {
	for _, r := range s.UARules {
		name := r.UserAgent
		if r.Description != "" {
			name = r.Description
		}
		switch r.Mode {
		case "block":
			add(auto("ua-block", name, "caddy-waf", "User-Agent block → caddy-waf rule matching HEADERS:User-Agent."))
		case "challenge", "js_challenge", "managed_challenge":
			add(report.Finding{
				Kind: "ua-block", Name: name, Verdict: report.Ask, Target: "caddy-waf",
				Rationale: "User-Agent challenge has no faithful caddy-waf equivalent (no interactive challenge); a hard block would change behavior for real users.",
				Question:  &report.Question{ID: "ua-challenge-as-block:" + name, Prompt: "Convert this UA challenge to a hard block?", Options: []string{"yes", "no"}, Default: "no"},
			})
		default:
			add(manual("ua-block", name, fmt.Sprintf("User-Agent rule mode %q is not mapped.", r.Mode)))
		}
	}
}

// classifyScrapeShield surfaces provider-only edge features so a migration never
// drops them silently: none has a supported equivalent yet, so each is MANUAL.
func classifyScrapeShield(s cf.Snapshot, add func(report.Finding)) {
	feats := []struct {
		on   bool
		name string
	}{
		{s.Settings.EmailObfuscation.On(), "email obfuscation"},
		{s.Settings.ServerSideExclude.On(), "server-side excludes"},
		{s.Settings.HotlinkProtection.On(), "hotlink protection"},
		{s.Settings.BotFightMode.On(), "Bot Fight Mode (ML)"},
	}
	for _, f := range feats {
		if f.on {
			add(manual("scrape-shield", f.name,
				"Provider-only edge feature: no supported equivalent yet; it is not carried over. Replicate it at the origin/app if you need it."))
		}
	}
}

func classifySnippets(s cf.Snapshot, add func(report.Finding)) {
	for _, sn := range s.Snippets {
		add(manual("snippet", sn.Name,
			"Snippet is arbitrary edge code (like a small Worker): no deterministic config mapping; port by hand."))
	}
}

func classifyWorkers(s cf.Snapshot, add func(report.Finding)) {
	for _, w := range s.Workers {
		add(manual("worker", w.Pattern,
			fmt.Sprintf("Worker %q is arbitrary edge code; it has no deterministic config mapping and must be ported by hand (e.g. to an app service or edge function).", w.Script)))
	}
}

func classifyLoadBalancers(s cf.Snapshot, add func(report.Finding)) {
	for _, lb := range s.LoadBalancers {
		add(partial("loadbalancer", lb.Name, "caddy",
			fmt.Sprintf("Load balancer (steering %q) → Caddy reverse_proxy upstream pool with health checks; advanced steering policies map approximately.", lb.SteeringPolicy)))
	}
}

func classifyR2(s cf.Snapshot, add func(report.Finding)) {
	for _, b := range s.R2Buckets {
		// prepare writes nothing for a bucket: the bucket and its data are
		// `flareover storage`'s job, so the zone report says so instead of
		// asking a question no generator reads.
		add(manual("r2", b.Name,
			"R2 bucket: prepare generates nothing for it. Run `flareover storage --extract-r2` to classify the bucket and generate the bucket and data-copy scripts; application code that binds to R2 must be repointed by hand."))
	}
}

func classifyAccess(s cf.Snapshot, add func(report.Finding)) {
	for _, a := range s.AccessApps {
		add(manual("access", a.Name,
			fmt.Sprintf("Zero-Trust/Access app on %s (%d policies) → Authelia/Authentik. Identity policies must be re-authored; no faithful automatic mapping.", a.Domain, a.Policies)))
	}
}

func classifyEmail(s cf.Snapshot, add func(report.Finding)) {
	if s.EmailRouting != nil && s.EmailRouting.Enabled {
		add(manual("email", s.Zone.Name,
			fmt.Sprintf("Cloudflare Email Routing (%d rules) requires standing up mail-forwarding infrastructure; not deterministically mappable.", s.EmailRouting.Rules)))
	}
}

// --- helpers -----------------------------------------------------------------

func auto(kind, name, target, why string) report.Finding {
	return report.Finding{Kind: kind, Name: name, Verdict: report.Auto, Target: target, Rationale: why}
}

// partial is an AUTO-with-caveat: config is emitted but the rationale flags that
// parity is approximate. We keep it as AUTO because it still produces output;
// the caveat is carried in the rationale so it is never silent.
func partial(kind, name, target, why string) report.Finding {
	return report.Finding{Kind: kind, Name: name, Verdict: report.Auto, Target: target, Rationale: "PARTIAL: " + why}
}

func manual(kind, name, why string) report.Finding {
	return report.Finding{Kind: kind, Name: name, Verdict: report.Manual, Rationale: why}
}

// ruleName delegates to cf.Rule.Name so classify and plan derive identical
// decision-lock keys (an answered ASK must route back to the same rule).
func ruleName(r cf.Rule) string { return r.Name() }
