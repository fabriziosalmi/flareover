// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package powerdns

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/ir"
)

func sampleZone() ir.DNSZone {
	prio := 10
	return ir.DNSZone{
		Name:   "example.com",
		DNSSEC: true,
		Records: []ir.DNSRecord{
			{Type: "A", Name: "example.com", Content: "5.9.1.1", TTL: 300},
			{Type: "A", Name: "www.example.com", Content: "5.9.1.1", TTL: 300},
			{Type: "MX", Name: "example.com", Content: "mail.example.com", TTL: 3600, Priority: &prio},
			{Type: "TXT", Name: "example.com", Content: "v=spf1 ~all", TTL: 3600},
		},
	}
}

func TestBuildRRSetsGroupsAndFormats(t *testing.T) {
	rr := buildRRSets(sampleZone(), []string{"ns1.eu-dns.net", "ns2.eu-dns.net"})
	byKey := map[string]rrset{}
	for _, r := range rr {
		byKey[r.Type+" "+r.Name] = r
	}
	// A example.com. is one rrset with one record; www is separate.
	if a := byKey["A example.com."]; len(a.Records) != 1 || a.Records[0].Content != "5.9.1.1" {
		t.Errorf("apex A = %+v", a)
	}
	if _, ok := byKey["A www.example.com."]; !ok {
		t.Error("missing www A rrset")
	}
	// MX carries the priority in content.
	if mx := byKey["MX example.com."]; mx.Records[0].Content != "10 mail.example.com." {
		t.Errorf("MX content = %q", mx.Records[0].Content)
	}
	// TXT is quoted; names and CNAME/MX targets are FQDN.
	if txt := byKey["TXT example.com."]; !strings.HasPrefix(txt.Records[0].Content, `"`) {
		t.Errorf("TXT not quoted: %q", txt.Records[0].Content)
	}
	// SOA + 2 NS at apex.
	if _, ok := byKey["SOA example.com."]; !ok {
		t.Error("missing SOA")
	}
	if ns := byKey["NS example.com."]; len(ns.Records) != 2 {
		t.Errorf("NS records = %d, want 2", len(ns.Records))
	}
}

func TestProvisionCreatesWhenAbsent(t *testing.T) {
	var gotCreate bool
	var createBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "secret" {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/zones/example.com."):
			w.WriteHeader(404) // absent → triggers create
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/zones"):
			gotCreate = true
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &createBody)
			w.WriteHeader(201)
		default:
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()

	p := NewProvisioner(srv.URL, "secret")
	if err := p.Provision(context.Background(), sampleZone(), []string{"ns1.eu-dns.net", "ns2.eu-dns.net"}); err != nil {
		t.Fatal(err)
	}
	if !gotCreate {
		t.Fatal("expected a zone create POST")
	}
	if createBody["kind"] != "Native" || createBody["name"] != "example.com." {
		t.Errorf("create body = %+v", createBody)
	}
}

func TestProvisionPatchesWhenPresent(t *testing.T) {
	var gotPatch bool
	var patchBody struct {
		RRSets []rrset `json:"rrsets"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			w.WriteHeader(200) // present
		case r.Method == http.MethodPatch:
			gotPatch = true
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &patchBody)
			w.WriteHeader(204)
		default:
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()

	p := NewProvisioner(srv.URL, "k")
	if err := p.Provision(context.Background(), sampleZone(), []string{"ns1.eu-dns.net"}); err != nil {
		t.Fatal(err)
	}
	if !gotPatch {
		t.Fatal("expected a PATCH when the zone exists")
	}
	for _, rr := range patchBody.RRSets {
		if rr.ChangeType != "REPLACE" {
			t.Errorf("rrset %s changetype = %q, want REPLACE", rr.Name, rr.ChangeType)
		}
	}
}

func TestEnableDNSSECReturnsDS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/cryptokeys") {
			_, _ = w.Write([]byte(`[{"active":true,"ds":["12345 13 2 abcdef"]}]`))
			return
		}
		w.WriteHeader(201)
	}))
	defer srv.Close()

	ds, err := NewProvisioner(srv.URL, "k").EnableDNSSEC(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 1 || !strings.Contains(ds[0], "12345") {
		t.Errorf("DS = %v", ds)
	}
}

// A fake PowerDNS cryptokeys endpoint that, like the real one, adds an active
// CSK on every POST. Measured on pdns-auth-49: two provision runs left two
// active CSKs and six DS records to publish (SHA-1, SHA-256, SHA-384 each).
type fakeKeys struct {
	posts int
	keys  []string // one JSON object per key
}

func (f *fakeKeys) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/cryptokeys") {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			return
		}
		switch r.Method {
		case http.MethodPost:
			f.posts++
			tag := 1000 + len(f.keys)
			f.keys = append(f.keys, fmt.Sprintf(`{"active":true,"ds":["%d 13 1 aa","%d 13 2 bb%d","%d 13 4 cc"]}`, tag, tag, tag, tag))
			w.WriteHeader(201)
		case http.MethodGet:
			_, _ = w.Write([]byte("[" + strings.Join(f.keys, ",") + "]"))
		}
	}
}

func TestEnableDNSSECIsIdempotentAndPublishesSHA256Only(t *testing.T) {
	f := &fakeKeys{}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	p := NewProvisioner(srv.URL, "k")
	var first []string
	for run := 1; run <= 3; run++ {
		ds, err := p.EnableDNSSEC(context.Background(), "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if len(ds) != 1 || !strings.Contains(ds[0], " 13 2 ") {
			t.Fatalf("run %d: DS = %v, want one SHA-256 record", run, ds)
		}
		if run == 1 {
			first = ds
		} else if ds[0] != first[0] {
			t.Errorf("run %d: DS changed from %s to %s", run, first[0], ds[0])
		}
	}
	if f.posts != 1 {
		t.Errorf("created %d signing keys over three runs, want 1", f.posts)
	}
}

func TestEnableDNSSECReportsAFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		http.Error(w, `{"error":"no backend supports DNSSEC"}`, http.StatusUnprocessableEntity)
	}))
	defer srv.Close()
	if _, err := NewProvisioner(srv.URL, "k").EnableDNSSEC(context.Background(), "example.com"); err == nil {
		t.Fatal("a failed key creation was reported as success")
	}
}

// D7: provision never deletes, so a record removed from the snapshot keeps
// answering. StaleRRSets must name it, and nothing PowerDNS or CertMate owns.
func TestStaleRRSetsNamesWhatThePlanNoLongerHas(t *testing.T) {
	live := `{"rrsets":[
		{"name":"example.com.","type":"SOA"},
		{"name":"example.com.","type":"NS"},
		{"name":"example.com.","type":"A"},
		{"name":"www.example.com.","type":"A"},
		{"name":"example.com.","type":"MX"},
		{"name":"example.com.","type":"TXT"},
		{"name":"example.com.","type":"DNSKEY"},
		{"name":"example.com.","type":"CDS"},
		{"name":"_acme-challenge.www.example.com.","type":"TXT"},
		{"name":"old.example.com.","type":"CNAME"},
		{"name":"www.example.com.","type":"AAAA"}
	]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("StaleRRSets sent %s %s: it must only read", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, live)
	}))
	defer srv.Close()

	p := NewProvisioner(srv.URL, "k")
	got, err := p.StaleRRSets(context.Background(), sampleZone(), []string{"ns1.eu-dns.net"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"old.example.com. CNAME", "www.example.com. AAAA"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stale = %v, want %v", got, want)
	}

	// Without nameservers flareover did not write the apex NS: not stale.
	got, err = p.StaleRRSets(context.Background(), sampleZone(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stale without nameservers = %v, want %v", got, want)
	}
}

func TestStaleRRSetsReportsAReadFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, err := NewProvisioner(srv.URL, "k").StaleRRSets(context.Background(), sampleZone(), nil); err == nil {
		t.Fatal("a failed read must be an error, not an empty stale list")
	}
}
