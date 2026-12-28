// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Package validate proves that generated artifacts actually parse, turning
// "faithful by construction" into "faithful and checked". It only ever runs
// read-only checkers (a zone linter, `caddy adapt` on a staged copy), so it can
// report a problem but can never introduce one: it is incapable of affecting the
// 0% FP contract. Validation that cannot run (no `caddy` on PATH, or a build
// without the caddy-waf module) is reported as skipped, never as a silent pass
// and never as a false failure.
package validate

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CaddyResult describes what Caddy validation ran and how it went.
type CaddyResult struct {
	Ran    string // "adapt" | "" (nothing ran)
	OK     bool   // meaningful only when Ran != ""
	Detail string // human note, or the checker's error output on failure
}

// Skipped reports whether no check ran. A skipped check must not gate a
// pipeline as a failure.
func (r CaddyResult) Skipped() bool { return r.Ran == "" }

// deployRoot is where the generated Caddyfile expects its files on the edge.
const deployRoot = "/etc/caddy/"

// Caddyfile parses a generated Caddyfile with the caddy on PATH, which must
// carry the caddy-waf module the config uses.
//
// Measured on caddy v2.11.9 + caddy-waf v0.4.19: `caddy validate` on a correct
// Caddyfile fails away from the edge, because caddy-waf opens
// /etc/caddy/waf/ip_blacklist.txt while it parses and caddy then loads the
// certificates. So the copy that is parsed has every /etc/caddy/ path moved
// under a temporary directory holding the waf, certs and geoip folders, and is
// run through `caddy adapt`, which parses every directive, the waf block
// included, without loading certificates or GeoIP databases.
//
// A stock caddy cannot parse the waf directive at all, and `caddy fmt` is no
// substitute: measured on v2.11.9, it exits 1 on the correct generated
// Caddyfile and 1 on one with unbalanced braces (neither is fmt-formatted), so
// its exit code says nothing about validity. Without the module the check is
// skipped and says why.
func Caddyfile(content []byte) CaddyResult {
	caddy, err := exec.LookPath("caddy")
	if err != nil {
		return CaddyResult{Detail: "caddy not on PATH: validation skipped (install the caddy-waf build to validate)"}
	}
	if !hasWAFModule(caddy) {
		return CaddyResult{Detail: "the caddy on PATH has no caddy-waf module (http.handlers.waf), so it cannot parse the generated Caddyfile: validation skipped (install the caddy-waf build to validate)"}
	}

	dir, err := os.MkdirTemp("", "flareover-validate-")
	if err != nil {
		return CaddyResult{Detail: "could not stage Caddyfile for validation: " + err.Error()}
	}
	defer os.RemoveAll(dir)
	root := filepath.ToSlash(dir) + "/"
	// The staged paths become Caddyfile tokens: one that would need quoting
	// is not worth the risk of a false result.
	if strings.ContainsAny(root, " \t\"'{}\\#") {
		return CaddyResult{Detail: "the temporary directory " + dir + " needs quoting in a Caddyfile: validation skipped"}
	}
	for _, sub := range []string{"waf", "certs", "geoip"} {
		if err := os.MkdirAll(filepath.Join(dir, "etc", "caddy", sub), 0o700); err != nil {
			return CaddyResult{Detail: "could not stage Caddyfile for validation: " + err.Error()}
		}
	}
	staged := filepath.Join(dir, "Caddyfile")
	body := bytes.ReplaceAll(content, []byte(deployRoot), []byte(root+strings.TrimPrefix(deployRoot, "/")))
	if err := os.WriteFile(staged, body, 0o600); err != nil {
		return CaddyResult{Detail: "could not write staged Caddyfile: " + err.Error()}
	}

	cmd := exec.Command(caddy, "adapt", "--adapter", "caddyfile", "--config", staged) // #nosec G204: caddy resolved via LookPath, temp path we own
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = nil, &stderr
	if err := cmd.Run(); err != nil {
		return CaddyResult{Ran: "adapt", OK: false, Detail: strings.TrimSpace(stderr.String())}
	}
	return CaddyResult{Ran: "adapt", OK: true,
		Detail: "caddy adapt parsed every directive (caddy-waf build); certificates and GeoIP databases are loaded when caddy starts, not here"}
}

// hasWAFModule reports whether the caddy binary carries caddy-waf's handler.
func hasWAFModule(caddy string) bool {
	out, err := exec.Command(caddy, "list-modules").Output() // #nosec G204: caddy resolved via LookPath
	if err != nil {
		return false
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "http.handlers.waf" {
			return true
		}
	}
	return false
}

// Zone is a pure-Go structural lint of a generated BIND-style zone file: it
// verifies multi-line record parentheses balance and that every record line
// carries enough fields to be a record. It is deliberately lenient: it flags
// structural breakage, never style, so it cannot produce a false failure on
// valid output.
func Zone(content []byte) (ok bool, problems []string) {
	paren := 0
	for i, raw := range strings.Split(string(content), "\n") {
		line := raw
		if idx := strings.IndexByte(line, ';'); idx >= 0 { // strip comments
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		opens := strings.Count(trimmed, "(")
		closes := strings.Count(trimmed, ")")

		// Only lint standalone record lines: skip $ORIGIN/$TTL directives and any
		// line that is part of a parenthesised (multi-line) record like the SOA.
		if paren == 0 && !strings.HasPrefix(trimmed, "$") {
			// A continuation-free record needs at least owner + type + rdata.
			if opens == 0 && len(strings.Fields(trimmed)) < 3 {
				problems = append(problems, lineRef(i+1, raw)+": too few fields for a record")
			}
		}

		paren += opens - closes
		if paren < 0 {
			problems = append(problems, lineRef(i+1, raw)+": unbalanced ')' (closes more than it opens)")
			paren = 0
		}
	}
	if paren != 0 {
		problems = append(problems, "unterminated '(': a multi-line record (e.g. SOA) never closes")
	}
	return len(problems) == 0, problems
}

func lineRef(n int, raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 48 {
		s = s[:48] + "…"
	}
	return "line " + itoa(n) + " " + strings.TrimSpace(s)
}

// itoa avoids pulling strconv for one small use.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
