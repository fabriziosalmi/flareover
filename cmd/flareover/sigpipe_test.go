// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Measured before the fix: `prepare ... --out o 2>&1 | head -2` exited 141
// (SIGPIPE) with only o/caddy/Caddyfile written, 1 of 5 artifacts. The child
// here runs main() with stdout and stderr on a pipe nobody reads; it must
// write every artifact and exit with its verdict, not die of the signal.
func TestPrepareFinishesWhenTheConsoleReaderGoesAway(t *testing.T) {
	if os.Getenv("FLO_SIGPIPE_CHILD") == "1" {
		os.Args = append([]string{"flareover"}, strings.Split(os.Getenv("FLO_ARGS"), "\n")...)
		main()
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("no SIGPIPE on Windows")
	}
	snap, dec := fixture(t, "example.snapshot.json"), fixture(t, "example.decisions.json")
	args := []string{"prepare", snap, "--decisions", dec, "--edge-ip", "192.0.2.1", "--out"}

	want := t.TempDir()
	silence(t)
	cmdPrepare(append(args[1:], want))

	got := filepath.Join(t.TempDir(), "out")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPrepareFinishesWhenTheConsoleReaderGoesAway$")
	cmd.Env = append(os.Environ(), "FLO_SIGPIPE_CHILD=1", "FLO_ARGS="+strings.Join(append(args, got), "\n"))
	cmd.Stdout, cmd.Stderr = w, w
	err = cmd.Run()
	w.Close()
	var ee *exec.ExitError
	if errors.As(err, &ee) && !ee.Exited() {
		t.Fatalf("prepare was killed (%v) when its console reader went away", ee)
	}
	if code := cmd.ProcessState.ExitCode(); code != exitManual {
		t.Errorf("prepare exit %d, want its verdict %d", code, exitManual)
	}
	if a, b := listFiles(t, want), listFiles(t, got); strings.Join(a, " ") != strings.Join(b, " ") {
		t.Errorf("with the reader gone prepare wrote %v, want %v", b, a)
	}
}

func listFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, rel)
		}
		return nil
	})
	return out
}
