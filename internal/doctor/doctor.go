// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Package doctor is the pre-flight: before you provision, it checks (read-only)
// that every target service is reachable, authorized, and configured the way the
// provisioning step will need it. It writes nothing and changes nothing, so it
// cannot affect the 0% FP contract; it only turns the failures we learned the
// hard way (a missing certbot, a too-short token, an unconfigured DNS provider,
// an unreachable API) into an explicit GO / NO-GO before anything is applied.
package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// Status is a single check's outcome.
type Status int

const (
	OK   Status = iota // ready
	Warn               // works, but attention advised
	Fail               // will break provisioning
)

func (s Status) String() string {
	switch s {
	case OK:
		return "OK"
	case Warn:
		return "WARN"
	default:
		return "FAIL"
	}
}

// Check is one pre-flight probe.
type Check struct {
	Name   string
	Status Status
	Detail string
}

// Options selects which services to probe; an empty field means "skip that one".
type Options struct {
	PDNSURL       string
	PDNSKey       string
	CertMateURL   string
	CertMateToken string
	// CertMateDNS and CertMateAccount are the DNS provider and account
	// provision asks CertMate to answer DNS-01 with (provision's
	// --certmate-dns, default powerdns, and --certmate-account).
	CertMateDNS     string
	CertMateAccount string
	// CA is the ACME CA provision will request from (--ca, default letsencrypt).
	CA            string
	MinIOEndpoint string
	SPMURL        string
	SPMToken      string
	CheckCaddy    bool
	HTTP          *http.Client
}

// eabCAs need External Account Binding credentials in CertMate before they
// issue (CertMate's ca_manager: requires_eab).
var eabCAs = map[string]bool{"actalis": true}

// weakTokenPatterns mirror the substrings CertMate/SPM reject in a bearer token.
var weakTokenPatterns = []string{"demo", "test", "changeme", "password", "admin", "secret", "12345678", "qwerty", "example"}

// Run executes every configured probe and returns the checks in a stable order.
func Run(ctx context.Context, o Options) []Check {
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: 8 * time.Second}
	}
	var checks []Check

	if o.PDNSURL != "" {
		checks = append(checks, checkPowerDNS(ctx, o))
	}
	if o.CertMateToken != "" {
		checks = append(checks, checkTokenStrength("CertMate token format", o.CertMateToken))
	}
	if o.CertMateURL != "" {
		checks = append(checks, checkCertMate(ctx, o)...)
	}
	if o.MinIOEndpoint != "" {
		checks = append(checks, checkReachable(ctx, o, "Object storage (S3)", o.MinIOEndpoint))
	}
	if o.SPMURL != "" {
		checks = append(checks, checkSPM(ctx, o)...)
	}
	if o.CheckCaddy {
		checks = append(checks, checkCaddyBuild())
	}
	return checks
}

// GoNoGo is true when no check FAILED (warnings are allowed through).
func GoNoGo(checks []Check) bool {
	for _, c := range checks {
		if c.Status == Fail {
			return false
		}
	}
	return true
}

func (o Options) get(ctx context.Context, url string, hdr map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, nil
}

func checkPowerDNS(ctx context.Context, o Options) Check {
	code, body, err := o.get(ctx, strings.TrimRight(o.PDNSURL, "/")+"/api/v1/servers", map[string]string{"X-API-Key": o.PDNSKey})
	switch {
	case err != nil:
		return Check{"PowerDNS API", Fail, "unreachable: " + err.Error()}
	case code == 401 || code == 403:
		return Check{"PowerDNS API", Fail, "API key rejected (set --pdns-key)"}
	case code >= 300:
		return Check{"PowerDNS API", Fail, fmt.Sprintf("HTTP %d", code)}
	default:
		var servers []struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(body, &servers)
		return Check{"PowerDNS API", OK, fmt.Sprintf("reachable, %d server(s)", len(servers))}
	}
}

// checkCertMate probes what provision will ask of CertMate, measured against
// CertMate v2.61.1: the API answers, the token is accepted, the DNS provider
// provision names has a configured account, and the CA has a contact email
// (and EAB credentials, for a CA that needs them). Each is its own line so a
// NO-GO says which one.
func checkCertMate(ctx context.Context, o Options) []Check {
	base := strings.TrimRight(o.CertMateURL, "/")
	code, body, err := o.get(ctx, base+"/api/health", nil)
	switch {
	case err != nil:
		return []Check{{"CertMate API", Fail, "unreachable: " + err.Error()}}
	case code != http.StatusOK:
		return []Check{{"CertMate API", Fail, fmt.Sprintf("HTTP %d on /api/health", code)}}
	}
	var health struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(body, &health) != nil || health.Status != "healthy" {
		return []Check{{"CertMate API", Fail, fmt.Sprintf("/api/health does not report healthy: %.80s", body)}}
	}
	checks := []Check{{"CertMate API", OK, "healthy"}}

	if o.CertMateToken == "" {
		return append(checks, Check{"CertMate token", Fail, "CERTMATE_TOKEN is not set: provision would call the API without one and be refused (401)"})
	}
	auth := map[string]string{"Authorization": "Bearer " + o.CertMateToken}
	code, body, err = o.get(ctx, base+"/api/settings", auth)
	switch {
	case err != nil:
		return append(checks, Check{"CertMate token", Fail, "settings unreachable: " + err.Error()})
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return append(checks, Check{"CertMate token", Fail, fmt.Sprintf("rejected (HTTP %d): CERTMATE_TOKEN is not this CertMate's API_BEARER_TOKEN", code)})
	case code != http.StatusOK:
		return append(checks, Check{"CertMate token", Fail, fmt.Sprintf("HTTP %d on /api/settings", code)})
	}
	checks = append(checks, Check{"CertMate token", OK, "accepted"})
	var settings struct {
		Email string `json:"email"`
	}
	_ = json.Unmarshal(body, &settings)

	checks = append(checks, checkCertMateDNS(ctx, o, base, auth))
	return append(checks, checkCertMateCA(ctx, o, base, auth, settings.Email))
}

// checkCertMateDNS reads the provider's accounts. /api/settings is no use
// here: it returns every provider credential as null, configured or not.
func checkCertMateDNS(ctx context.Context, o Options, base string, auth map[string]string) Check {
	prov := o.CertMateDNS
	if prov == "" {
		prov = "powerdns"
	}
	name := "CertMate DNS-01 (" + prov + ")"
	code, body, err := o.get(ctx, base+"/api/dns/"+url.PathEscape(prov)+"/accounts", auth)
	switch {
	case err != nil:
		return Check{name, Fail, "unreachable: " + err.Error()}
	case code == http.StatusNotFound:
		return Check{name, Fail, fmt.Sprintf("CertMate does not know the DNS provider %q", prov)}
	case code != http.StatusOK:
		return Check{name, Fail, fmt.Sprintf("HTTP %d on /api/dns/%s/accounts", code, prov)}
	}
	var accounts []struct {
		AccountID  string `json:"account_id"`
		Configured bool   `json:"configured"`
	}
	if err := json.Unmarshal(body, &accounts); err != nil {
		return Check{name, Fail, "unexpected accounts answer: " + err.Error()}
	}
	for _, a := range accounts {
		if a.Configured && (o.CertMateAccount == "" || a.AccountID == o.CertMateAccount) {
			return Check{name, OK, fmt.Sprintf("account %q configured", a.AccountID)}
		}
	}
	if o.CertMateAccount != "" {
		return Check{name, Fail, fmt.Sprintf("no configured account %q: DNS-01 will fail", o.CertMateAccount)}
	}
	return Check{name, Fail, "no configured account: DNS-01 will fail"}
}

// checkCertMateCA confirms the contact email CertMate refuses to issue
// without ("Email not configured", HTTP 400), and the EAB credentials an EAB
// CA needs. The CA accounts are only in the settings the web UI reads.
func checkCertMateCA(ctx context.Context, o Options, base string, auth map[string]string, instanceEmail string) Check {
	ca := o.CA
	if ca == "" {
		ca = "letsencrypt"
	}
	name := "CertMate CA (" + ca + ")"
	type caAccount struct {
		Email   string `json:"email"`
		EABKid  string `json:"eab_kid"`
		EABHMAC string `json:"eab_hmac"`
	}
	var web struct {
		CAProviders map[string]struct {
			Accounts map[string]caAccount `json:"accounts"`
		} `json:"ca_providers"`
	}
	code, body, err := o.get(ctx, base+"/api/web/settings", auth)
	readable := err == nil && code == http.StatusOK && json.Unmarshal(body, &web) == nil
	email, eab := instanceEmail != "", false
	for _, a := range web.CAProviders[ca].Accounts {
		email = email || a.Email != ""
		eab = eab || (a.EABKid != "" && a.EABHMAC != "")
	}
	switch {
	case !readable && (eabCAs[ca] || !email):
		return Check{name, Warn, "the CA accounts could not be read (/api/web/settings): email and EAB unchecked"}
	case !email:
		return Check{name, Fail, "no contact email, for the instance or the CA account: CertMate refuses to issue (Email not configured)"}
	case eabCAs[ca] && !eab:
		return Check{name, Fail, "no EAB key id and HMAC on the CA account: " + ca + " will not issue without them"}
	}
	if eabCAs[ca] {
		return Check{name, OK, "contact email and EAB set"}
	}
	return Check{name, OK, "contact email set"}
}

// checkSPM asks /api/ready, which the backend serves and the web UI proxies.
// /readyz exists only on the backend: through the web UI it is the dashboard's
// HTML with a 200. With SPM_TOKEN it also checks the token setup-egress.sh
// uses, which must have write scope.
func checkSPM(ctx context.Context, o Options) []Check {
	base := strings.TrimRight(o.SPMURL, "/")
	code, body, err := o.get(ctx, base+"/api/ready", nil)
	if err != nil {
		return []Check{{"secure-proxy-manager", Fail, "unreachable: " + err.Error() + " (setup-egress.sh verifies TLS the same way)"}}
	}
	var ready struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &ready)
	switch {
	case code == http.StatusOK && ready.Status == "ready":
	case code == http.StatusServiceUnavailable:
		return []Check{{"secure-proxy-manager", Fail, "not ready: " + ready.Reason}}
	default:
		return []Check{{"secure-proxy-manager", Fail, fmt.Sprintf("HTTP %d on /api/ready without {\"status\":\"ready\"}: is --spm-url the secure-proxy-manager web UI or API?", code)}}
	}
	checks := []Check{{"secure-proxy-manager", OK, "ready"}}
	if o.SPMToken == "" {
		return append(checks, Check{"secure-proxy-manager token", Warn, "SPM_TOKEN not set: setup-egress.sh needs an API token with write scope (unchecked)"})
	}
	code, body, err = o.get(ctx, base+"/api/session", map[string]string{"Authorization": "Bearer " + o.SPMToken})
	var sess struct {
		Data struct {
			Scope string `json:"scope"`
		} `json:"data"`
	}
	switch {
	case err != nil:
		return append(checks, Check{"secure-proxy-manager token", Fail, "unreachable: " + err.Error()})
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return append(checks, Check{"secure-proxy-manager token", Fail, fmt.Sprintf("SPM_TOKEN rejected (HTTP %d)", code)})
	case code != http.StatusOK || json.Unmarshal(body, &sess) != nil:
		return append(checks, Check{"secure-proxy-manager token", Fail, fmt.Sprintf("HTTP %d on /api/session", code)})
	case sess.Data.Scope != "write":
		return append(checks, Check{"secure-proxy-manager token", Fail, fmt.Sprintf("scope %q: setup-egress.sh changes settings and needs write", sess.Data.Scope)})
	}
	return append(checks, Check{"secure-proxy-manager token", OK, "write scope"})
}

func checkReachable(ctx context.Context, o Options, name, endpoint string) Check {
	// An unauthenticated GET to an S3 endpoint returns 400/403, which still
	// proves the service is up and speaking HTTP. Only a transport error is a fail.
	code, _, err := o.get(ctx, endpoint, nil)
	if err != nil {
		return Check{name, Fail, "unreachable: " + err.Error()}
	}
	return Check{name, OK, fmt.Sprintf("reachable (HTTP %d)", code)}
}

func checkTokenStrength(name, token string) Check {
	if n := len(token); n < 32 {
		return Check{name, Fail, fmt.Sprintf("%d chars: must be 32-512 (CertMate rejects shorter and falls back to UNAUTHENTICATED admin)", n)}
	} else if n > 512 {
		return Check{name, Fail, fmt.Sprintf("%d chars: exceeds the 512 limit", n)}
	}
	low := strings.ToLower(token)
	for _, w := range weakTokenPatterns {
		if strings.Contains(low, w) {
			return Check{name, Fail, fmt.Sprintf("contains weak pattern %q: CertMate rejects it on save", w)}
		}
	}
	return Check{name, OK, "length and content acceptable"}
}

func checkCaddyBuild() Check {
	caddy, err := exec.LookPath("caddy")
	if err != nil {
		return Check{"Caddy build", Warn, "caddy not on PATH: needed on the edge host"}
	}
	out, err := exec.Command(caddy, "list-modules").CombinedOutput() // #nosec G204: resolved via LookPath
	if err != nil {
		return Check{"Caddy build", Warn, "caddy present but `list-modules` failed"}
	}
	mods := string(out)
	waf := strings.Contains(mods, "waf")
	cache := strings.Contains(mods, "cache") || strings.Contains(mods, "souin")
	switch {
	case waf && cache:
		return Check{"Caddy build", OK, "custom build carries caddy-waf + souin"}
	case waf || cache:
		return Check{"Caddy build", Warn, "custom build missing one module (need both caddy-waf and souin)"}
	default:
		return Check{"Caddy build", Warn, "stock caddy: rebuild with caddy-waf + souin via xcaddy"}
	}
}
