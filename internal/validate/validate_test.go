// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package validate

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestZoneAcceptsValidZone(t *testing.T) {
	zone := `; flareover zone
$ORIGIN example.com.
$TTL 300
@	IN	SOA	ns1.example.com. hostmaster.example.com. (
		1
		3600
		600
		1209600
		300 )
@	IN	NS	ns1.example.com.
www	300	IN	A	203.0.113.10
api	300	IN	CNAME	www.example.com.
`
	ok, problems := Zone([]byte(zone))
	if !ok {
		t.Errorf("valid zone flagged: %v", problems)
	}
}

func TestZoneCatchesUnterminatedParen(t *testing.T) {
	// SOA opens '(' but never closes: a real structural break.
	zone := "@\tIN\tSOA\tns1. host. (\n\t\t1\n\t\t3600\n"
	ok, problems := Zone([]byte(zone))
	if ok || len(problems) == 0 {
		t.Fatal("unterminated SOA paren must be flagged")
	}
}

func TestZoneCatchesTruncatedRecord(t *testing.T) {
	zone := "$ORIGIN example.com.\nwww\n" // a bare owner with no type/rdata
	ok, problems := Zone([]byte(zone))
	if ok || len(problems) == 0 {
		t.Fatal("truncated record must be flagged")
	}
}

func TestZoneCatchesStrayCloseParen(t *testing.T) {
	zone := "www 300 IN A 203.0.113.10 )\n"
	ok, _ := Zone([]byte(zone))
	if ok {
		t.Fatal("stray ')' must be flagged")
	}
}

func TestCaddyfileNeverFalseFails(t *testing.T) {
	// Whether or not caddy is installed, a graceful result comes back: either a
	// skip (caddy absent) or a ran check, never a panic, never a silent pass.
	r := Caddyfile([]byte("example.com {\n\treverse_proxy 203.0.113.10:80\n}\n"))
	if r.Ran == "" && !r.Skipped() {
		t.Error("a no-run result must report Skipped()")
	}
	if r.Ran != "" && r.Detail == "" {
		t.Error("a check that ran should explain its outcome")
	}
}

// fakeCaddy puts a caddy on PATH that lists the given modules and, on adapt,
// fails unless every /etc/caddy/ path was moved under the folder it runs in
// and the waf, certs and geoip folders exist there, the way caddy-waf needs
// them while it parses. adaptRC forces the adapt exit code once those hold.
func fakeCaddy(t *testing.T, modules string, adaptRC int) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake")
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	script := fmt.Sprintf(`#!/bin/sh
echo "$1" >> %q
case "$1" in
list-modules) printf '%%s\n' %s ;;
adapt)
  cfg="$5"
  grep -q ' /etc/caddy/' "$cfg" && { echo "unstaged /etc/caddy path" >&2; exit 3; }
  grep -q " $PWD/etc/caddy/waf/rules.json" "$cfg" || { echo "rules.json not under $PWD" >&2; exit 4; }
  for d in waf certs geoip; do test -d "$PWD/etc/caddy/$d" || { echo "no $d dir" >&2; exit 5; }; done
  [ %d -eq 0 ] || { echo "Error: adapt failed on purpose" >&2; exit %d; }
  echo '{}' ;;
*) echo "unexpected $1" >&2; exit 9 ;;
esac
`, log, modules, adaptRC, adaptRC)
	if err := os.WriteFile(filepath.Join(bin, "caddy"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+"/usr/bin:/bin")
	return log
}

const wafCaddyfile = "example.com {\n\twaf {\n\t\trule_file /etc/caddy/waf/rules.json\n\t}\n\ttls /etc/caddy/certs/a/fullchain.pem /etc/caddy/certs/a/privkey.pem\n}\n"

func TestCaddyfileAdaptsAStagedCopyWithTheWAFBuild(t *testing.T) {
	fakeCaddy(t, "'http.handlers.reverse_proxy' 'http.handlers.waf'", 0)
	r := Caddyfile([]byte(wafCaddyfile))
	if r.Ran != "adapt" || !r.OK {
		t.Fatalf("result %+v, want a passing adapt", r)
	}
}

func TestCaddyfileReportsAnAdaptFailure(t *testing.T) {
	fakeCaddy(t, "'http.handlers.waf'", 1)
	r := Caddyfile([]byte(wafCaddyfile))
	if r.Ran != "adapt" || r.OK || !strings.Contains(r.Detail, "adapt failed on purpose") {
		t.Fatalf("result %+v, want a failed adapt with caddy's message", r)
	}
}

// Without caddy-waf, caddy cannot parse the config and caddy fmt proves
// nothing (measured: the same exit code on a correct and on a broken
// Caddyfile): skipped, and nothing but list-modules runs.
func TestCaddyfileSkipsWithoutTheWAFModule(t *testing.T) {
	for _, mods := range []string{"'http.handlers.reverse_proxy' 'cache'", "'http.handlers.wafx' 'caddy.logging.waf'"} {
		log := fakeCaddy(t, mods, 0)
		r := Caddyfile([]byte(wafCaddyfile))
		if !r.Skipped() || !strings.Contains(r.Detail, "caddy-waf") {
			t.Errorf("modules %s: result %+v, want skipped naming caddy-waf", mods, r)
		}
		calls, _ := os.ReadFile(log)
		if strings.TrimSpace(string(calls)) != "list-modules" {
			t.Errorf("modules %s: caddy ran %q, want only list-modules", mods, calls)
		}
	}
}
