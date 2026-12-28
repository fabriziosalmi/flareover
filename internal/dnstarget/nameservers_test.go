// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package dnstarget

import "testing"

// Without --nameservers, provision created a PowerDNS zone with no apex NS
// and the SOA a.misconfigured.dns.server.invalid, and reported success
// (measured on PowerDNS 4.9.17). It is now refused before anything is sent.
func TestPowerDNSNeedsNameserverHostNames(t *testing.T) {
	t.Setenv("PDNS_API_KEY", "k")
	for _, ns := range [][]string{nil, {"203.0.113.1"}, {"ns1"}, {"*.example.net"}, {"ns1.example.net", "2001:db8::1"}, {"_ns.example.net"}} {
		if _, err := newPowerDNS(Opts{PDNSURL: "http://127.0.0.1:1", Nameservers: ns}); err == nil {
			t.Errorf("--nameservers %v accepted", ns)
		}
	}
	for _, ns := range [][]string{{"ns1.example.net"}, {"ns1.example.net.", "ns2.example.eu"}} {
		if _, err := newPowerDNS(Opts{PDNSURL: "http://127.0.0.1:1", Nameservers: ns}); err != nil {
			t.Errorf("--nameservers %v refused: %v", ns, err)
		}
	}
}
