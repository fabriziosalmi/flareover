// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Measured on PowerDNS 4.9.17 before this check: with the origins unanswered
// provision exited 0 and published example.com with MX, NS, SOA and TXT only,
// without the A of example.com or the CNAME of www. Now it refuses, before
// any request, and names the questions.
func TestProvisionRefusesUnansweredAsksBeforeAnyWrite(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	t.Setenv("PDNS_API_KEY", strings.Repeat("k", 32))
	noOrigins := writeJSON(t, "d.json", map[string]string{"dnssec-ds-update": "no", "flexible-origin-scheme": "http",
		"challenge-as-block:challenge country=RU": "no", "ua-challenge-as-block:challenge scanner": "no"})
	var rc int
	out := captureStderr(t, func() {
		rc = cmdProvision([]string{"--snapshot", fixture(t, "example.snapshot.json"), "--decisions", noOrigins,
			"--edge-ip", "5.9.1.1", "--pdns-url", srv.URL, "--nameservers", "ns1.example.net,ns2.example.net"})
	})
	if rc != exitAsk {
		t.Errorf("provision with unanswered origins: exit %d, want %d\n%s", rc, exitAsk, out)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("provision sent %d request(s) before refusing", n)
	}
	for _, want := range []string{"origin:example.com", "origin:www.example.com", "stops resolving", "nothing was done"} {
		if !strings.Contains(out, want) {
			t.Errorf("stderr lacks %q:\n%s", want, out)
		}
	}
}

// The gate verbs refuse too: an unanswered host is one the gate cannot probe.
func TestGateVerbsRefuseUnansweredAsks(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	if rc := cmdPresent([]string{"--snapshot", snap, "--after-addr", "127.0.0.1:1"}); rc != exitAsk {
		t.Errorf("present without decisions: exit %d, want %d", rc, exitAsk)
	}
	if rc := cmdExecute([]string{"--snapshot", snap, "--after-addr", "127.0.0.1:1", "--accept-manual"}); rc != exitAsk {
		t.Errorf("execute --accept-manual without decisions: exit %d, want %d", rc, exitAsk)
	}
}

// prepare exits 10 for MANUAL items and still lists the open questions: before,
// exit 10 printed only the MANUAL list, and the hosts missing from the zone
// were a "0 sites" count in a summary line.
func TestPrepareListsOpenAsksWithTheManualOnes(t *testing.T) {
	var rc int
	out := captureStderr(t, func() {
		rc = cmdPrepare([]string{fixture(t, "example.snapshot.json"), "--edge-ip", "5.9.1.1", "--out", t.TempDir()})
	})
	if rc != exitManual {
		t.Errorf("exit %d, want %d", rc, exitManual)
	}
	for _, want := range []string{"MANUAL item(s)", "origin:example.com", "stops resolving"} {
		if !strings.Contains(out, want) {
			t.Errorf("stderr lacks %q:\n%s", want, out)
		}
	}
}
