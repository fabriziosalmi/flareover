// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// D7: provision never deletes a record. A record removed from the snapshot
// since the last provision keeps answering on the target, so provision must
// name it, delete nothing, and still exit 0.
func TestProvisionNamesRecordsTheSnapshotNoLongerHas(t *testing.T) {
	var deletes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
		}
		if r.Method == http.MethodPatch {
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), `"DELETE"`) {
				deletes.Add(1)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/cryptokeys") {
			_, _ = io.WriteString(w, `[{"active":true,"ds":["12345 13 2 abcdef"]}]`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.com." {
			_, _ = io.WriteString(w, `{"rrsets":[{"name":"example.com.","type":"SOA"},{"name":"example.com.","type":"A"},`+
				`{"name":"gone.example.com.","type":"A"},{"name":"_acme-challenge.example.com.","type":"TXT"}]}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	t.Setenv("PDNS_API_KEY", strings.Repeat("k", 32))
	var rc int
	out := captureStderr(t, func() {
		rc = cmdProvision([]string{"--snapshot", fixture(t, "example.snapshot.json"), "--decisions", fixture(t, "example.decisions.json"),
			"--edge-ip", "5.9.1.1", "--pdns-url", srv.URL, "--nameservers", "ns1.example.net,ns2.example.net"})
	})
	if rc != 0 {
		t.Fatalf("provision: exit %d\n%s", rc, out)
	}
	if n := deletes.Load(); n != 0 {
		t.Errorf("provision sent %d delete(s): it must never delete", n)
	}
	for _, want := range []string{"1 rrset(s) in the live zone are not in the snapshot", "gone.example.com. A"} {
		if !strings.Contains(out, want) {
			t.Errorf("stderr lacks %q:\n%s", want, out)
		}
	}
	for _, not := range []string{"example.com. SOA", "_acme-challenge"} {
		if strings.Contains(out, not) {
			t.Errorf("stderr names %q, which flareover does not own:\n%s", not, out)
		}
	}
}
