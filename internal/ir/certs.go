// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package ir

import "strings"

// WildcardApex reports whether the plan is served by one wildcard certificate
// for the zone (`*.<zone>` plus the apex): a proxied `*.<zone>` site, or a site
// whose TLS asks for the wildcard.
func (p Plan) WildcardApex() bool {
	for _, s := range p.Sites {
		if s.Host == "*."+p.Zone || s.TLS.Wildcard {
			return true
		}
	}
	return false
}

// CertName is the name of the certificate that serves host: the name CertMate
// issues it under and the directory it stores it in (<cert_dir>/<name>/), which
// the Caddyfile reads. One function decides it for both, so the certificate
// requested and the file Caddy opens cannot disagree.
//
// A `*.<zone>` certificate covers the apex (as a SAN) and names exactly one
// label below it (RFC 6125: the wildcard matches a single label), so deeper
// hosts keep a certificate of their own.
func (p Plan) CertName(host string) string {
	if p.WildcardApex() && coveredByApexWildcard(p.Zone, host) {
		return "*." + p.Zone
	}
	return host
}

func coveredByApexWildcard(zone, host string) bool {
	if host == zone || host == "*."+zone {
		return true
	}
	label, ok := strings.CutSuffix(host, "."+zone)
	return ok && label != "" && !strings.Contains(label, ".") && label != "*"
}
