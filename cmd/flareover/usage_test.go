// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/dnstarget"
)

// Flags the parsers name on purpose but the help does not offer: refused
// (they put a secret on argv), deprecated and ignored, or the help itself.
var notInUsage = map[string]bool{
	"--pdns-key": true, "--certmate-token": true, "--blocklists": true,
	"--help": true, "--version": true,
}

// Every flag a phase parses is in the usage text: the help is written from
// the code, and a flag added to a parser without a line here fails.
func TestUsageListsEveryFlagThePhasesParse(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	// The usage text itself is in main.go: leave it out of the source scan.
	code := strings.Replace(string(src), usage, "", 1)
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`"(--[a-z0-9-]+)"`).FindAllStringSubmatch(code, -1) {
		seen[m[1]] = true
	}
	var missing []string
	for f := range seen {
		if !notInUsage[f] && !regexp.MustCompile(regexp.QuoteMeta(f)+`\b`).MatchString(usage) {
			missing = append(missing, f)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("flags parsed but missing from the usage text: %v", missing)
	}
	if len(seen) < 40 {
		t.Fatalf("found only %d flags in main.go: the scan is broken", len(seen))
	}
}

// The usage names every DNS target a phase accepts, and no retired one.
func TestUsageNamesTheDNSTargetsAndNoRetiredOne(t *testing.T) {
	for _, k := range dnstarget.Keys() {
		if !strings.Contains(usage, k) {
			t.Errorf("usage does not name the DNS target %q", k)
		}
	}
	for _, tg := range dnstarget.All() {
		if tg.Retired != "" && regexp.MustCompile(`(?m)(--dns|/|\|)\s*`+tg.Key+`\b`).MatchString(usage) {
			t.Errorf("usage offers the retired DNS target %q", tg.Key)
		}
	}
}

func TestEveryPhaseAnswersHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"snap.json", "--out", "x", "--help"}} {
		if !wantsHelp(args) {
			t.Errorf("wantsHelp(%q) = false", args)
		}
	}
	if wantsHelp([]string{"snap.json", "--out", "help"}) {
		t.Error("a value that merely reads help is not a request for help")
	}
}
