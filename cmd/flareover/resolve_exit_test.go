// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Measured before: `resolve --defaults` on the example exited 0 with the two
// origins unanswered. It still writes the lock, and now exits 11 naming them;
// with every question answered it exits 0.
func TestResolveExitsAskWhileAQuestionIsOpen(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "decisions.lock")
	var rc int
	out := captureStderr(t, func() {
		rc = cmdResolve([]string{fixture(t, "example.snapshot.json"), "--defaults", "--decisions", lock})
	})
	if rc != exitAsk {
		t.Errorf("resolve with open origins: exit %d, want %d\n%s", rc, exitAsk, out)
	}
	for _, want := range []string{"2 question(s) have no default", "origin:example.com", "origin:www.example.com", "stops resolving"} {
		if !strings.Contains(out, want) {
			t.Errorf("stderr lacks %q:\n%s", want, out)
		}
	}
	b, err := os.ReadFile(lock)
	if err != nil {
		t.Fatalf("the lock was not written: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(b, &got); err != nil || got["dnssec-ds-update"] != "no" || len(got) != 4 {
		t.Errorf("lock = %s (%v), want the 4 defaults", b, err)
	}

	rc = 0
	out = captureStderr(t, func() {
		rc = cmdResolve([]string{fixture(t, "example.snapshot.json"), "--defaults", "--merge", fixture(t, "example.decisions.json"), "--decisions", lock})
	})
	if rc != 0 {
		t.Errorf("resolve with every question answered: exit %d, want 0\n%s", rc, out)
	}
}
