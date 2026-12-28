// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package powerdns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/fabriziosalmi/flareover/internal/ir"
	"github.com/fabriziosalmi/flareover/internal/target/zonefile"
)

// Provisioner stands the zone up on a live PowerDNS via its Authoritative HTTP
// API: the step beyond emitting a zone file. It is idempotent: it creates the
// zone if absent, then REPLACEs every rrset, so re-running converges. DNSSEC is
// opt-in and returns the DS records the operator must publish at the registrar
// (flareover never touches the registrar; that stays an explicit human step).
type Provisioner struct {
	BaseURL string // e.g. http://127.0.0.1:8081
	APIKey  string
	Server  string // usually "localhost"
	HTTP    *http.Client
}

// NewProvisioner builds a provisioner with sane defaults.
func NewProvisioner(baseURL, apiKey string) *Provisioner {
	return &Provisioner{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		Server:  "localhost",
		HTTP:    &http.Client{Timeout: 20 * time.Second},
	}
}

func (p *Provisioner) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", p.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("powerdns %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// rrset is the PowerDNS rrset shape.
type rrset struct {
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	TTL        int       `json:"ttl"`
	ChangeType string    `json:"changetype,omitempty"`
	Records    []pdnsRec `json:"records"`
}

type pdnsRec struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

// Provision creates the zone if needed and REPLACEs every rrset the plan
// carries. It does not delete an rrset the plan no longer has: a record
// removed from the snapshot stays served until it is removed by hand.
// nameservers are the authoritative NS the zone should carry (the target
// PowerDNS servers).
func (p *Provisioner) Provision(ctx context.Context, z ir.DNSZone, nameservers []string) error {
	zoneID := zonefile.FQDN(z.Name)
	rrsets := buildRRSets(z, nameservers)

	// Does the zone already exist?
	err := p.do(ctx, http.MethodGet, "/api/v1/servers/"+p.Server+"/zones/"+zoneID, nil, nil)
	if err != nil {
		// Create it with the full rrset payload. The apex NS records are already
		// in rrsets (buildRRSets), so the "nameservers" field must be omitted:
		// PowerDNS rejects mixing the two.
		create := map[string]any{
			"name":   zoneID,
			"kind":   "Native",
			"rrsets": rrsets,
		}
		if err := p.do(ctx, http.MethodPost, "/api/v1/servers/"+p.Server+"/zones", create, nil); err != nil {
			return fmt.Errorf("create zone: %w", err)
		}
		return nil
	}

	// Exists → REPLACE all rrsets idempotently.
	for i := range rrsets {
		rrsets[i].ChangeType = "REPLACE"
	}
	patch := map[string]any{"rrsets": rrsets}
	if err := p.do(ctx, http.MethodPatch, "/api/v1/servers/"+p.Server+"/zones/"+zoneID, patch, nil); err != nil {
		return fmt.Errorf("patch rrsets: %w", err)
	}
	return nil
}

// EnableDNSSEC signs the zone and returns the DS records to publish. It is
// idempotent: an active key is reused, and a key is created only when the zone
// has none, so re-running provision never changes the DS at the registrar
// (each run used to add a CSK, and with it a new set of DS records). Only
// SHA-256 DS records (digest type 2) are returned: RFC 8624 says SHA-1 (type
// 1) MUST NOT be published, and one digest per key is all a registrar needs.
func (p *Provisioner) EnableDNSSEC(ctx context.Context, zone string) ([]string, error) {
	zoneID := zonefile.FQDN(zone)
	path := "/api/v1/servers/" + p.Server + "/zones/" + zoneID + "/cryptokeys"
	type cryptokey struct {
		Active bool     `json:"active"`
		DS     []string `json:"ds"`
	}
	list := func() ([]cryptokey, error) {
		var keys []cryptokey
		if err := p.do(ctx, http.MethodGet, path, nil, &keys); err != nil {
			return nil, fmt.Errorf("list signing keys: %w", err)
		}
		return keys, nil
	}
	keys, err := list()
	if err != nil {
		return nil, err
	}
	active := false
	for _, k := range keys {
		active = active || k.Active
	}
	if !active {
		key := map[string]any{"keytype": "csk", "active": true}
		if err := p.do(ctx, http.MethodPost, path, key, nil); err != nil {
			return nil, fmt.Errorf("create signing key: %w", err)
		}
		if keys, err = list(); err != nil {
			return nil, err
		}
	}
	var ds []string
	for _, k := range keys {
		if !k.Active {
			continue
		}
		for _, d := range k.DS {
			if f := strings.Fields(d); len(f) == 4 && f[2] == "2" {
				ds = append(ds, d)
			}
		}
	}
	if len(ds) == 0 {
		return nil, fmt.Errorf("zone %s has an active signing key but PowerDNS reported no SHA-256 DS record", zone)
	}
	return ds, nil
}

// buildRRSets turns the IR zone into PowerDNS rrsets, grouping records by
// (name,type) and adding the apex SOA/NS.
func buildRRSets(z ir.DNSZone, nameservers []string) []rrset {
	origin := zonefile.FQDN(z.Name)
	type key struct{ name, typ string }
	groups := map[key][]pdnsRec{}
	ttls := map[key]int{}
	order := []key{}

	add := func(name, typ, content string, ttl int) {
		k := key{zonefile.FQDN(name), strings.ToUpper(typ)}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
			ttls[k] = ttl
		}
		groups[k] = append(groups[k], pdnsRec{Content: content})
	}

	// SOA + NS at the apex.
	if len(nameservers) > 0 {
		add(z.Name, "SOA", fmt.Sprintf("%s hostmaster.%s 1 3600 600 1209600 300", zonefile.FQDN(nameservers[0]), origin), 300)
		for _, ns := range nameservers {
			add(z.Name, "NS", zonefile.FQDN(ns), 300)
		}
	}

	// The rrset content is the same BIND rdata the zone file carries (priority
	// embedded, FQDNs dotted, TXT quoted), shared with the Generator via zonefile.
	for _, r := range z.Records {
		add(r.Name, r.Type, zonefile.RData(r), zonefile.TTLOrDefault(r.TTL))
	}

	out := make([]rrset, 0, len(order))
	for _, k := range order {
		out = append(out, rrset{Name: k.name, Type: k.typ, TTL: ttls[k], Records: groups[k]})
	}
	return out
}

// staleSkip are the rrset types PowerDNS keeps on its own (SOA is rewritten,
// the DNSSEC types are derived from the keys): never stale.
var staleSkip = map[string]bool{"SOA": true, "DNSKEY": true, "CDS": true, "CDNSKEY": true, "RRSIG": true, "NSEC": true, "NSEC3": true, "NSEC3PARAM": true}

// StaleRRSets lists, sorted as "name type", the rrsets the live zone holds
// and the plan does not: records removed from the snapshot since the last
// provision, or added on the target by hand. Provision never deletes them.
// An _acme-challenge name is CertMate's DNS-01 and is left out.
func (p *Provisioner) StaleRRSets(ctx context.Context, z ir.DNSZone, nameservers []string) ([]string, error) {
	var live struct {
		RRSets []rrset `json:"rrsets"`
	}
	if err := p.do(ctx, http.MethodGet, "/api/v1/servers/"+p.Server+"/zones/"+zonefile.FQDN(z.Name), nil, &live); err != nil {
		return nil, err
	}
	planned := map[string]bool{}
	for _, rs := range buildRRSets(z, nameservers) {
		planned[strings.ToLower(rs.Name)+" "+rs.Type] = true
	}
	var stale []string
	for _, rs := range live.RRSets {
		name, typ := strings.ToLower(rs.Name), strings.ToUpper(rs.Type)
		// With no --nameservers the apex NS is not ours to judge.
		apexNS := typ == "NS" && name == strings.ToLower(zonefile.FQDN(z.Name)) && len(nameservers) == 0
		if staleSkip[typ] || apexNS || strings.HasPrefix(name, "_acme-challenge.") || planned[name+" "+typ] {
			continue
		}
		stale = append(stale, name+" "+typ)
	}
	sort.Strings(stale)
	return stale, nil
}
