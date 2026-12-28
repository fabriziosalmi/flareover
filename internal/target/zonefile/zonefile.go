// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Package zonefile is the shared BIND rendering used by every DNS target. The
// per-record serialization is provider-independent: a de-proxied ir.DNSRecord
// becomes the same authoritative-DNS line whether it lands in a PowerDNS zone
// file or a bunny.net/Scaleway/OVH preview, so it lives here once. The pieces
// that genuinely differ per provider (structured API payloads, the empty-vs-"@"
// apex name, records-only-vs-full-zone headers) stay in each target package.
package zonefile

import (
	"fmt"
	"strings"

	"github.com/fabriziosalmi/flareover/internal/ir"
)

// FQDN ensures a trailing dot.
func FQDN(s string) string {
	if strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

// RecordName renders a record name relative to the zone origin ("@" for apex).
func RecordName(origin, name string) string {
	n := FQDN(name)
	if n == origin {
		return "@"
	}
	return strings.TrimSuffix(n, "."+origin)
}

// TTLOrDefault clamps a non-positive TTL to the 300s default.
func TTLOrDefault(ttl int) int {
	if ttl <= 0 {
		return 300
	}
	return ttl
}

// Priority returns the record's priority (0 when unset).
func Priority(r ir.DNSRecord) int {
	if r.Priority != nil {
		return *r.Priority
	}
	return 0
}

// SRVTargetFQDN dots the SRV target (the last field of "weight port target").
func SRVTargetFQDN(content string) string {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return content
	}
	fields[len(fields)-1] = FQDN(fields[len(fields)-1])
	return strings.Join(fields, " ")
}

// RData renders the BIND rdata for a record: the MX/SRV priority is embedded,
// FQDN targets are dotted, and TXT is BIND-quoted (see TXTStrings). This is exactly the value a
// PowerDNS rrset or an OVH record `target` carries (OVH aside for TXT, which it
// wants unquoted; that stays local).
func RData(r ir.DNSRecord) string {
	switch strings.ToUpper(r.Type) {
	case "MX":
		return fmt.Sprintf("%d %s", Priority(r), FQDN(r.Content))
	case "SRV":
		return fmt.Sprintf("%d %s", Priority(r), SRVTargetFQDN(r.Content))
	case "TXT":
		return QuoteTXT(TXTStrings(r.Content))
	case "CNAME", "NS":
		// NS/CNAME targets are hostnames and must be absolute; an undotted target
		// would be read relative to $ORIGIN (e.g. a delegation NS silently wrong).
		return FQDN(r.Content)
	default: // A, AAAA, CAA, and other address-like records
		return r.Content
	}
}

// RenderRecord serializes one de-proxied record as a BIND zone line.
func RenderRecord(origin string, r ir.DNSRecord) string {
	return fmt.Sprintf("%s\t%d\tIN\t%s\t%s\n", RecordName(origin, r.Name), TTLOrDefault(r.TTL), strings.ToUpper(r.Type), RData(r))
}

// APIValue renders the rdata the way most managed-DNS REST APIs want it: like
// RData (MX/SRV priority embedded, CNAME/NS dotted), except TXT and address
// records are the raw value: these APIs quote TXT themselves. Use this for a
// provider whose record `value`/`content` field is not a BIND zone-file line
// (OVH, Leaseweb); use RData for BIND-quoting providers (PowerDNS, Gandi).
func APIValue(r ir.DNSRecord) string {
	switch strings.ToUpper(r.Type) {
	case "MX":
		return fmt.Sprintf("%d %s", Priority(r), FQDN(r.Content))
	case "SRV":
		return fmt.Sprintf("%d %s", Priority(r), SRVTargetFQDN(r.Content))
	case "CNAME", "NS":
		return FQDN(r.Content)
	case "TXT":
		// The text itself: Cloudflare stores new TXT content quoted, and these
		// APIs add their own quotes.
		return strings.Join(TXTStrings(r.Content), "")
	default: // A, AAAA, CAA, ...: the raw value
		return r.Content
	}
}

// TXTStrings returns the character-strings of a Cloudflare TXT content value.
// Cloudflare stores new TXT content as quoted strings ("a" "b"), and older
// records may hold the bare text. Quoted content is parsed (\" \\ and \DDD
// escapes); bare text, or quoting that does not parse, is one text split into
// strings of at most 255 bytes, the RFC 1035 limit.
func TXTStrings(content string) []string {
	c := strings.TrimSpace(content)
	if strings.HasPrefix(c, `"`) {
		if parts, ok := parseQuoted(c); ok {
			return parts
		}
	}
	return splitTXT(content)
}

func parseQuoted(s string) ([]string, bool) {
	var parts []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i == len(s) {
			break
		}
		if s[i] != '"' {
			return nil, false
		}
		i++
		var b []byte
		closed := false
		for i < len(s) {
			ch := s[i]
			if ch == '"' {
				closed = true
				i++
				break
			}
			if ch == '\\' {
				if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
					n := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
					if n > 255 {
						return nil, false
					}
					b = append(b, byte(n))
					i += 4
					continue
				}
				if i+1 < len(s) {
					b = append(b, s[i+1])
					i += 2
					continue
				}
				return nil, false
			}
			b = append(b, ch)
			i++
		}
		if !closed {
			return nil, false
		}
		parts = append(parts, splitTXT(string(b))...)
	}
	if len(parts) == 0 {
		return []string{""}, true
	}
	return parts, true
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// splitTXT cuts a text into strings of at most 255 bytes.
func splitTXT(s string) []string {
	if len(s) <= 255 {
		return []string{s}
	}
	var out []string
	for len(s) > 255 {
		out = append(out, s[:255])
		s = s[255:]
	}
	return append(out, s)
}

// QuoteTXT renders character-strings as BIND TXT rdata: each string quoted,
// `"` and `\` escaped, bytes outside printable ASCII as \DDD.
func QuoteTXT(parts []string) string {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteByte('"')
		for j := 0; j < len(p); j++ {
			c := p[j]
			switch {
			case c == '"' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c < 0x20 || c > 0x7e:
				fmt.Fprintf(&b, "\\%03d", c)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
	}
	return b.String()
}
