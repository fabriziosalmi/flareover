// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package spm

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fabriziosalmi/flareover/internal/ir"
)

// fakeSPM answers like secure-proxy-manager v3.45.4: an allowlist entry that is
// already present is 400 "entry already in allowlist", settings are 200, and
// reload-config answers with the given status.
type fakeSPM struct {
	mu      sync.Mutex
	calls   []string
	entries map[string]bool
	reload  string
}

func (f *fakeSPM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tok" {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.calls = append(f.calls, r.URL.Path+" "+string(body))
	switch r.URL.Path {
	case "/api/egress-allowlist":
		var item struct{ Entry string }
		_ = json.Unmarshal(body, &item)
		if f.entries[item.Entry] {
			http.Error(w, `{"status":"error","detail":"entry already in allowlist"}`, http.StatusBadRequest)
			return
		}
		f.entries[item.Entry] = true
		_, _ = w.Write([]byte(`{"status":"success"}`))
	case "/api/settings":
		_, _ = w.Write([]byte(`{"status":"success"}`))
	case "/api/maintenance/reload-config":
		_, _ = w.Write([]byte(`{"message":"x","status":"` + f.reload + `"}`))
	default:
		http.NotFound(w, r)
	}
}

func runScript(t *testing.T, script, url string) (string, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "setup-egress.sh")
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", p)
	cmd.Env = append(os.Environ(), "SPM_URL="+url, "SPM_TOKEN=tok")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestEgressScriptAgainstSPM(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	f := &fakeSPM{entries: map[string]bool{}, reload: "success"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	pwned := filepath.Join(t.TempDir(), "pwned")
	evil := `x'; touch ` + pwned + `; echo '$(touch ` + pwned + `)`
	script := string(Generate(ir.EgressPolicy{DefaultDeny: true, Allow: []string{"api.example.com", "203.0.113.0/24", evil}})[0].Content)

	for run := 1; run <= 2; run++ {
		out, err := runScript(t, script, srv.URL)
		if err != nil {
			t.Fatalf("run %d failed: %v\n%s", run, err, out)
		}
		if !strings.Contains(out, "confirmed by the proxy") {
			t.Errorf("run %d did not report a confirmed reload:\n%s", run, out)
		}
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Fatal("an allowlist entry executed a shell command")
	}
	if !f.entries[evil] {
		t.Errorf("the entry did not reach SPM verbatim; got %v", f.entries)
	}
	// Order within each run: every allowlist entry, then default-deny, then reload.
	var order []string
	for _, c := range f.calls[:len(f.calls)/2] {
		order = append(order, strings.Fields(c)[0])
	}
	want := "/api/egress-allowlist /api/egress-allowlist /api/egress-allowlist /api/settings /api/maintenance/reload-config"
	if strings.Join(order, " ") != want {
		t.Errorf("call order\n got %s\nwant %s", strings.Join(order, " "), want)
	}

	f.reload = "pending"
	if out, err := runScript(t, script, srv.URL); err == nil {
		t.Errorf("a reload the proxy did not confirm was reported as success:\n%s", out)
	}
}

func TestValidEgressEntry(t *testing.T) {
	for _, ok := range []string{"api.example.com", "203.0.113.7", "203.0.113.0/24", "2001:db8::/32", "Sub-1.Example.COM"} {
		if err := ValidEgressEntry(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "localhost", "*.example.com", "a'b.com", "x.com; rm -rf /", "-x.example.com", "a..b.com", "$(id).example.com"} {
		if ValidEgressEntry(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
