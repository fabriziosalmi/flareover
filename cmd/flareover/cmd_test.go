// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/dnstarget"
)

// The audit found that no test anywhere invoked any cmd* function, so 39 flags,
// six exit codes and the two --dns dispatches were verified by nothing. These
// tests drive the verbs directly. They deliberately exercise only paths that
// touch no network and no credentials: argument parsing, the documented exit
// codes, and the vocabulary the two DNS-taking verbs must share.

func fixture(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join("..", "..", "testdata", "fixtures", name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return p
}

// captureStderr runs fn with os.Stderr (and os.Stdout, silenced) redirected
// and returns what fn wrote to stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, f
	fn()
	os.Stdout, os.Stderr = oldOut, oldErr
	devnull.Close()
	f.Close()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// silence sends the verbs' stdout/stderr to a temp file for the duration of a
// test: these functions write directly to os.Stdout, and a passing run should
// not bury the test output.
func silence(t *testing.T) {
	t.Helper()
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	t.Cleanup(func() {
		os.Stdout, os.Stderr = oldOut, oldErr
		devnull.Close()
	})
}

// --- exit codes ------------------------------------------------------------

// cli-reference.md presents these as a CI gate, so they are a contract.
func TestAssessExitCodesMatchTheDocumentedContract(t *testing.T) {
	silence(t)
	// The example fixture carries MANUAL items (workers, snippets, email
	// routing), which outrank ASK.
	if got := cmdAssess([]string{fixture(t, "example.snapshot.json")}); got != exitManual {
		t.Errorf("assess on a snapshot with MANUAL items = %d, want %d", got, exitManual)
	}
}

func TestAssessRejectsUnknownFlagsAndMissingArguments(t *testing.T) {
	silence(t)
	if got := cmdAssess([]string{"--nope", fixture(t, "example.snapshot.json")}); got != exitUsage {
		t.Errorf("unknown flag = %d, want %d", got, exitUsage)
	}
	if got := cmdAssess(nil); got != exitUsage {
		t.Errorf("no snapshot argument = %d, want %d", got, exitUsage)
	}
}

func TestAssessOnAMissingFileIsARuntimeErrorNotAUsageError(t *testing.T) {
	silence(t)
	if got := cmdAssess([]string{filepath.Join(t.TempDir(), "absent.json")}); got != exitRuntime {
		t.Errorf("missing file = %d, want %d", got, exitRuntime)
	}
}

// prepare now gates on verdicts like assess and storage. The artifacts must
// still be written: they are the AUTO plus answered-ASK surface and correct.
func TestPrepareExitsOnManualButStillWritesArtifacts(t *testing.T) {
	silence(t)
	out := t.TempDir()
	got := cmdPrepare([]string{
		fixture(t, "example.snapshot.json"),
		"--decisions", fixture(t, "example.decisions.json"),
		"--edge-ip", "5.9.1.1", "--out", out,
	})
	if got != exitManual {
		t.Errorf("prepare = %d, want %d", got, exitManual)
	}
	for _, want := range []string{"caddy/Caddyfile", "MIGRATION.md"} {
		if _, err := os.Stat(filepath.Join(out, want)); err != nil {
			t.Errorf("%s was not written: %v", want, err)
		}
	}
}

// --- the two verbs must share one --dns vocabulary -------------------------

// The defect: prepare accepted "bunny" and provision rejected it as unknown,
// mid-migration, with artifacts already on disk. Both now resolve through one
// registry, so no value can be valid for one verb and unknown to the other.
func TestPrepareAndProvisionAgreeOnEveryDNSValue(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")

	for _, dns := range []string{"powerdns", "bunny", "scaleway", "ovh", "gandi",
		"leaseweb", "route53", "clouddns", "azure"} {
		// prepare: stdout preview, no --out, so nothing is written.
		p := cmdPrepare([]string{snap, "--dns", dns})
		if p == exitUsage {
			t.Errorf("prepare --dns %s was rejected as a usage error", dns)
		}

		// provision: it must not reject the value as *unknown*. It may still
		// exit 2 for a missing credential or because the target is
		// generate-only, which is a different, informative refusal.
		v := cmdProvision([]string{"--snapshot", snap, "--dns", dns})
		if v == exitOK {
			t.Errorf("provision --dns %s unexpectedly succeeded with no credentials", dns)
		}
	}
}

func TestBothVerbsRejectTheSameUnknownDNSValue(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	if got := cmdPrepare([]string{snap, "--dns", "nonsense"}); got != exitUsage {
		t.Errorf("prepare --dns nonsense = %d, want %d", got, exitUsage)
	}
	if got := cmdProvision([]string{"--snapshot", snap, "--dns", "nonsense"}); got != exitUsage {
		t.Errorf("provision --dns nonsense = %d, want %d", got, exitUsage)
	}
}

// --- credentials are never accepted on argv --------------------------------

func TestSecretBearingFlagsAreRefused(t *testing.T) {
	silence(t)
	for _, flag := range []string{"--pdns-key", "--certmate-token"} {
		if got := cmdProvision([]string{"--snapshot", fixture(t, "example.snapshot.json"), flag, "s3cret"}); got != exitUsage {
			t.Errorf("provision %s = %d, want %d (a secret must never be accepted on argv)", flag, got, exitUsage)
		}
		if got := cmdDoctor([]string{flag, "s3cret"}); got != exitUsage {
			t.Errorf("doctor %s = %d, want %d", flag, got, exitUsage)
		}
	}
}

// --- guard flag parsing ----------------------------------------------------

func TestGuardRequiresAURL(t *testing.T) {
	silence(t)
	if got := cmdGuard(nil); got != exitUsage {
		t.Errorf("guard with no --url = %d, want %d", got, exitUsage)
	}
}

// A malformed numeric flag used to be swallowed by fmt.Sscanf, leaving the
// default silently in place — so a typo in --expect-status could arm an
// automatic rollback against a healthy site.
func TestGuardRejectsMalformedNumericFlags(t *testing.T) {
	silence(t)
	for _, args := range [][]string{
		{"--url", "https://example.com", "--expect-status", "3O1"},
		{"--url", "https://example.com", "--fails", "abc"},
		{"--url", "https://example.com", "--interval", "soon"},
	} {
		if got := cmdGuard(args); got != exitUsage {
			t.Errorf("guard %v = %d, want %d", args, got, exitUsage)
		}
	}
}

// --- shared helpers --------------------------------------------------------

func TestSplitCSVTrimsAndDropsEmpties(t *testing.T) {
	got := splitCSV(" ns1.example.com , ,ns2.example.com,")
	want := []string{"ns1.example.com", "ns2.example.com"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("splitCSV = %v, want %v", got, want)
	}
	if len(splitCSV("")) != 0 {
		t.Error("splitCSV(\"\") should be empty")
	}
}

// --- extraction is not silently partial ------------------------------------

// A partial capture used to exit 0, so `flareover extract … && deploy` carried
// on against a snapshot that might be missing the WAF rules or the Access apps
// — the warnings went to stderr, which a pipeline routinely discards.
func TestExtractExitsManualWhenSurfacesWereUnreadable(t *testing.T) {
	if got := extractExit(cf.Snapshot{Zone: cf.Zone{Name: "example.com"}}); got != exitOK {
		t.Errorf("a complete extraction = %d, want %d", got, exitOK)
	}
	partial := cf.Snapshot{
		Zone:           cf.Zone{Name: "example.com"},
		ExtractionGaps: []cf.Gap{{Surface: "ip access rules", Detail: "HTTP 403"}},
	}
	if got := extractExit(partial); got != exitManual {
		t.Errorf("a partial extraction = %d, want %d: a gap is a MANUAL item", got, exitManual)
	}
}

// --- flag values that used to be accepted and then quietly ignored ----------

// opts.edge() returns --edge-ip verbatim and buildDNS writes it as the content
// of every de-proxied A record, while ir.Plan.Validate checks a record's Name
// and not its Content. So a typo produced a zone file the operator was invited
// to review and then apply, failing at resolution time rather than at parse
// time.
func TestEdgeIPMustBeAnIPv4Address(t *testing.T) {
	for _, bad := range []string{"203.0.113", "not-an-ip", "203.0.113.10:443", "2001:db8::1"} {
		if err := checkEdgeIP("prepare", bad); err == nil {
			t.Errorf("--edge-ip %q was accepted; it would become the content of every A record", bad)
		}
	}
	for _, ok := range []string{"", "203.0.113.10", "198.51.100.7"} {
		if err := checkEdgeIP("prepare", ok); err != nil {
			t.Errorf("--edge-ip %q rejected: %v", ok, err)
		}
	}
}

// `--vps 12,50` is what a European operator types. It used to parse as 12
// through a Sscanf whose error was discarded; `--vps twelve` left the default 0
// and the cost report then compared against a stack that appeared free.
func TestCostRejectsAPriceItCannotParse(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	for _, bad := range []string{"12,50", "twelve", "€12", "-5"} {
		if got := cmdCost([]string{snap, "--vps", bad}); got != exitUsage {
			t.Errorf("cost --vps %q = %d, want %d", bad, got, exitUsage)
		}
	}
	if got := cmdCost([]string{snap, "--vps", "12.50"}); got == exitUsage {
		t.Error("cost --vps 12.50 was rejected")
	}
}

// --- execute: the verb that authorises a cutover ---------------------------
//
// Nothing invoked cmdExecute. It is the one verb that decides whether a
// migration may proceed to the DNS flip, and its refusals are the asymmetric
// kind: a gate that stops working does not fail loudly, it lets a cutover
// through that should have been blocked. These drive the decision points that
// need no network.

func TestExecuteRefusesWhenMANUALItemsAreOutstanding(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	got := cmdExecute([]string{"--snapshot", snap, "--after-addr", "127.0.0.1:1"})
	if got != exitManual {
		t.Fatalf("execute with MANUAL items = %d, want %d: it must not authorize a cutover "+
			"while a control the generated stack does not reproduce is outstanding", got, exitManual)
	}
}

// --accept-manual is the operator overriding that refusal explicitly. It must
// get past the MANUAL gate — and then fail for a different reason (there is no
// staged edge at 127.0.0.1:1), which is what distinguishes "the gate let it
// through" from "the gate never ran".
func TestExecuteAcceptManualGetsPastTheManualGate(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	got := cmdExecute([]string{"--snapshot", snap, "--after-addr", "127.0.0.1:1", "--accept-manual"})
	if got == exitManual {
		t.Error("--accept-manual did not override the MANUAL gate")
	}
}

func TestExecuteRejectsUnknownFlagsAndMissingArguments(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	for _, args := range [][]string{
		{},                                   // no --snapshot, no --after-addr
		{"--snapshot", snap},                 // no --after-addr
		{"--after-addr", "127.0.0.1:1"},      // no --snapshot
		{"--snapshot"},                       // flag without a value
		{"--snapshot", snap, "--nonesuch"},   // unknown flag
		{"--snapshot", snap, "--after-addr"}, // trailing flag without a value
	} {
		if got := cmdExecute(args); got != exitUsage {
			t.Errorf("execute %v = %d, want %d", args, got, exitUsage)
		}
	}
}

func TestExecuteOnAMissingSnapshotIsARuntimeErrorNotAUsageError(t *testing.T) {
	silence(t)
	got := cmdExecute([]string{"--snapshot", "/nonexistent/zone.json", "--after-addr", "127.0.0.1:1"})
	if got != exitRuntime {
		t.Errorf("execute on a missing snapshot = %d, want %d", got, exitRuntime)
	}
}

// --- the flag parser the verbs now share ------------------------------------

// Three verbs each carried their own copy of the same nested switch, which is
// most of why they measured CCN 55, 51 and 45. The behaviour it replaced is the
// behaviour that has to survive: an unknown flag and a flag missing its value
// both exit 2, and a bare argument becomes the positional.
func TestFlagSetKeepsTheUsageContract(t *testing.T) {
	silence(t)
	var s, pos string
	var b bool
	var l []string
	fs := func() *flagSet {
		s, pos, b, l = "", "", false, nil
		return newFlagSet("test").arg(&pos).str("--s", &s).bool_("--b", &b).list("--l", &l)
	}

	if !fs().parse([]string{"file.json", "--s", "v", "--b", "--l", "x", "--l", "y"}) {
		t.Fatal("a valid argument list was rejected")
	}
	if pos != "file.json" || s != "v" || !b || len(l) != 2 || l[0] != "x" || l[1] != "y" {
		t.Errorf("parsed wrongly: pos=%q s=%q b=%v l=%v", pos, s, b, l)
	}

	for _, args := range [][]string{
		{"--s"},        // value-taking flag at the end
		{"--l"},        // list flag at the end
		{"--nonesuch"}, // unknown flag
		{"-x"},         // unknown short flag
	} {
		if fs().parse(args) {
			t.Errorf("parse(%v) succeeded; want a usage error", args)
		}
	}

	// A verb that takes no positional must refuse one rather than ignore it.
	var only string
	if newFlagSet("test").str("--s", &only).parse([]string{"stray.json"}) {
		t.Error("a verb with no positional accepted a bare argument")
	}
}

// --- present: the gate whose exit code execute reads ------------------------

func TestPresentRejectsUnknownFlagsAndMissingArguments(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	for _, args := range [][]string{
		{},                              // no --after-addr
		{snap},                          // snapshot without --after-addr
		{snap, "--after-addr"},          // flag without a value
		{snap, "--nonesuch"},            // unknown flag
		{"--after-addr", "127.0.0.1:1"}, // no snapshot
	} {
		if got := cmdPresent(args); got != exitUsage {
			t.Errorf("present %v = %d, want %d", args, got, exitUsage)
		}
	}
}

func TestPresentOnAMissingSnapshotIsARuntimeErrorNotAUsageError(t *testing.T) {
	silence(t)
	got := cmdPresent([]string{"--snapshot", "/nonexistent/zone.json", "--after-addr", "127.0.0.1:1"})
	if got != exitRuntime {
		t.Errorf("present on a missing snapshot = %d, want %d", got, exitRuntime)
	}
}

// --- storage: the second most complex verb, and it emits shell --------------

func TestStorageRejectsUnknownFlagsAndMissingArguments(t *testing.T) {
	silence(t)
	for _, args := range [][]string{
		{},               // no snapshot and no --extract-*
		{"--out"},        // flag without a value
		{"--nonesuch"},   // unknown flag
		{"--extract-s3"}, // needs --s3-endpoint and credentials
	} {
		if got := cmdStorage(args); got != exitUsage {
			t.Errorf("storage %v = %d, want %d", args, got, exitUsage)
		}
	}
}

func TestStorageRejectsAnUnknownDestination(t *testing.T) {
	silence(t)
	snap := fixture(t, "storage.snapshot.json")
	if got := cmdStorage([]string{snap, "--out", t.TempDir(), "--dest", "nonesuch"}); got != exitUsage {
		t.Errorf("storage --dest nonesuch = %d, want %d", got, exitUsage)
	}
}

// A bucket snapshot used to enter through a bare json.Unmarshal, twenty lines
// from a loader that decodes strictly, checks a schema version and validates.
func TestStorageRefusesAMalformedBucketSnapshot(t *testing.T) {
	silence(t)
	dir := t.TempDir()
	for name, body := range map[string]string{
		"unknown-field.json": `{"schema_version":2,"source":"s3","nonesuch":1,"buckets":[]}`,
		"future.json":        `{"schema_version":99,"source":"s3","buckets":[]}`,
		"bad-name.json":      `{"schema_version":2,"source":"s3","buckets":[{"name":"Has Space"}]}`,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := cmdStorage([]string{p}); got != exitRuntime {
			t.Errorf("storage on %s = %d, want %d", name, got, exitRuntime)
		}
	}
}

// --blocklists is deprecated and ignored. The domain feed only matched the Host
// header, which blocks nothing inbound, and the IP feed is not published. The
// flag must still parse (scripts pass it), warn, and change nothing: same exit
// code and the same files as a run without it.
func TestPrepareBlocklistsIsIgnored(t *testing.T) {
	silence(t)
	run := func(extra ...string) (int, map[string]string) {
		out := t.TempDir()
		args := append([]string{fixture(t, "example.snapshot.json"),
			"--decisions", fixture(t, "example.decisions.json"),
			"--edge-ip", "5.9.1.1", "--out", out}, extra...)
		rc := cmdPrepare(args)
		files := map[string]string{}
		_ = filepath.WalkDir(out, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(out, p)
				files[rel] = string(b)
			}
			return nil
		})
		return rc, files
	}
	rc0, base := run()
	rc1, with := run("--blocklists", "domain,ip")
	if rc0 != rc1 {
		t.Errorf("exit %d with --blocklists, %d without", rc1, rc0)
	}
	if len(base) != len(with) {
		t.Errorf("%d files with --blocklists, %d without", len(with), len(base))
	}
	for p, c := range base {
		if with[p] != c {
			t.Errorf("%s differs with --blocklists", p)
		}
	}
	if _, ok := with[filepath.Join("caddy-waf", "update-blocklists.sh")]; ok {
		t.Error("update-blocklists.sh is still generated")
	}
}

// Hetzner retired the DNS Console API the hetzner backend called
// (dns.hetzner.com/api/v1 redirects to the console). Both verbs must refuse it
// as a usage error and say why, under every spelling, instead of generating a
// zone for an API that no longer exists.
func TestHetznerDNSIsRefusedByBothVerbs(t *testing.T) {
	snap := fixture(t, "example.snapshot.json")
	for _, v := range []string{"hetzner", "hetzner-dns", "HetznerDNS"} {
		var p, q int
		errP := captureStderr(t, func() { p = cmdPrepare([]string{snap, "--dns", v}) })
		errQ := captureStderr(t, func() { q = cmdProvision([]string{"--snapshot", snap, "--dns", v}) })
		if p != exitUsage || q != exitUsage {
			t.Errorf("--dns %s: prepare %d, provision %d, want %d for both", v, p, q, exitUsage)
		}
		for verb, msg := range map[string]string{"prepare": errP, "provision": errQ} {
			if !strings.Contains(msg, "no longer supported") || !strings.Contains(msg, "Hetzner Cloud API") {
				t.Errorf("%s --dns %s: stderr does not say why:\n%s", verb, v, msg)
			}
		}
	}
	if strings.Contains(dnstarget.UnknownError("prepare", "x").Error(), "hetzner") {
		t.Error("the list of valid --dns values still offers hetzner")
	}
}

// provision --cert-out writes every issued certificate where the Caddyfile
// reads it: <dir>/<CertName>/fullchain.pem and privkey.pem, key 0600. Before,
// provision only sent the create requests and nothing reached an edge that
// does not share CertMate's volume.
func TestProvisionCertOutWritesWhatTheCaddyfileReads(t *testing.T) {
	silence(t)
	var created []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/certificates/create":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			created = append(created, body["domain"].(string))
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/download"):
			d := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/certificates/"), "/download")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"fullchain_pem": "CHAIN " + d, "private_key_pem": "KEY " + d})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("CERTMATE_TOKEN", strings.Repeat("t", 40))
	out := t.TempDir()
	snap := fixture(t, "example.snapshot.json")
	if rc := cmdProvision([]string{"--snapshot", snap, "--decisions", fixture(t, "example.decisions.json"),
		"--edge-ip", "5.9.1.1", "--certmate-url", srv.URL, "--cert-out", out}); rc != 0 {
		t.Fatalf("provision exit %d", rc)
	}
	if len(created) == 0 {
		t.Fatal("no certificate was requested")
	}
	gen := t.TempDir()
	cmdPrepare([]string{snap, "--decisions", fixture(t, "example.decisions.json"), "--edge-ip", "5.9.1.1", "--out", gen})
	cfile, err := os.ReadFile(filepath.Join(gen, "caddy", "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	dirs := regexp.MustCompile(`/etc/caddy/certs/([^/]+)/`).FindAllStringSubmatch(string(cfile), -1)
	if len(dirs) == 0 {
		t.Fatal("no certificate path in the Caddyfile")
	}
	for _, m := range dirs {
		key := filepath.Join(out, m[1], "privkey.pem")
		st, err := os.Stat(key)
		if err != nil {
			t.Errorf("Caddyfile reads %s, not written by --cert-out: %v", m[1], err)
			continue
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %o, want 600", key, st.Mode().Perm())
		}
		if b, _ := os.ReadFile(filepath.Join(out, m[1], "fullchain.pem")); string(b) != "CHAIN "+m[1] {
			t.Errorf("%s fullchain = %q", m[1], b)
		}
	}
}

// A DNSSEC failure must fail provision. Before, the error from EnableDNSSEC was
// dropped and provision exited 0, reporting a signed zone it never signed.
func TestProvisionFailsWhenDNSSECFails(t *testing.T) {
	silence(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/cryptokeys") && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[]`))
		case strings.HasSuffix(r.URL.Path, "/cryptokeys"):
			http.Error(w, `{"error":"signing failed"}`, http.StatusUnprocessableEntity)
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	dec := filepath.Join(dir, "dec.json")
	b, err := os.ReadFile(fixture(t, "example.snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	s["settings"].(map[string]any)["dnssec"] = "active"
	b, _ = json.Marshal(s)
	if err := os.WriteFile(snap, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dec, []byte(`{"dnssec-ds-update":"yes"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PDNS_API_KEY", "k")
	rc := cmdProvision([]string{"--snapshot", snap, "--decisions", dec, "--edge-ip", "5.9.1.1",
		"--pdns-url", srv.URL, "--nameservers", "ns1.example.net,ns2.example.net"})
	if rc == 0 {
		t.Fatal("provision exited 0 although DNSSEC signing failed")
	}
}

// An --egress-allow entry that is not an IP, a CIDR or a domain is refused at
// prepare time. Before, it was pasted inside single quotes in the generated
// script, so a quote in it ran shell commands.
func TestPrepareRefusesAnUnsafeEgressEntry(t *testing.T) {
	silence(t)
	snap := fixture(t, "example.snapshot.json")
	for _, bad := range []string{"x'; touch /tmp/pwned; echo '", "*.example.com", "localhost"} {
		if rc := cmdPrepare([]string{snap, "--egress-deny", "--egress-allow", "api.example.com," + bad}); rc != exitUsage {
			t.Errorf("--egress-allow %q: exit %d, want %d", bad, rc, exitUsage)
		}
	}
	if rc := cmdPrepare([]string{snap, "--egress-deny", "--egress-allow", "api.example.com,203.0.113.0/24"}); rc == exitUsage {
		t.Error("valid entries were refused")
	}
}

// writeJSON marshals v into a file under t.TempDir and returns its path.
func writeJSON(t *testing.T, name string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// askOnlySnapshot is a zone whose report holds two ASKs (dnssec-ds-update,
// min-tls-floor) and no MANUAL: no proxied host, so no edge-cache item.
func askOnlySnapshot(t *testing.T) string {
	t.Helper()
	s := cf.Snapshot{SchemaVersion: 2}
	s.Zone.Name = "ask.test"
	s.Settings.DNSSEC = "active"
	s.Settings.SSL = "full"
	s.Settings.MinTLSVersion = "1.0"
	s.DNSRecords = []cf.DNSRecord{{Type: "A", Name: "www.ask.test", Content: "192.0.2.80", TTL: 300}}
	return writeJSON(t, "snapshot.json", s)
}

// prepare exits 11 only for an ASK that --decisions leaves open, and names it.
// Before, any ASK in the report gave 11, answered or not, and nothing said
// which question was open.
func TestPrepareExitCountsOnlyUnansweredAsks(t *testing.T) {
	snap := askOnlySnapshot(t)
	all := writeJSON(t, "all.json", map[string]string{"dnssec-ds-update": "yes", "min-tls-floor": "1.2"})
	one := writeJSON(t, "one.json", map[string]string{"min-tls-floor": "1.2"})

	var rc int
	out := captureStderr(t, func() { rc = cmdPrepare([]string{snap, "--decisions", all, "--out", t.TempDir()}) })
	if rc != 0 {
		t.Errorf("every ASK answered: exit %d, want 0\n%s", rc, out)
	}
	out = captureStderr(t, func() { rc = cmdPrepare([]string{snap, "--decisions", one, "--out", t.TempDir()}) })
	if rc != exitAsk {
		t.Errorf("dnssec-ds-update unanswered: exit %d, want %d", rc, exitAsk)
	}
	if !strings.Contains(out, "dnssec-ds-update") || strings.Contains(out, "min-tls-floor") {
		t.Errorf("stderr must name the open question and only it:\n%s", out)
	}
	// Preview (no --out) ends on the same gate.
	captureStderr(t, func() { rc = cmdPrepare([]string{snap, "--decisions", one}) })
	if rc != exitAsk {
		t.Errorf("preview with an open ASK: exit %d, want %d", rc, exitAsk)
	}
}

// Preview mode used to return 0 whatever the report said.
func TestPreparePreviewExitsOnManual(t *testing.T) {
	silence(t)
	if rc := cmdPrepare([]string{fixture(t, "example.snapshot.json"), "--decisions", fixture(t, "example.decisions.json")}); rc != exitManual {
		t.Errorf("preview of a zone with MANUAL items: exit %d, want %d", rc, exitManual)
	}
}

// An answer outside its question's options is refused. Before, "Yes" was read
// as "no": provision left the zone unsigned and said nothing.
func TestAnswersOutsideTheOptionsAreRefused(t *testing.T) {
	t.Setenv("PDNS_API_KEY", "test")
	snap := askOnlySnapshot(t)
	for _, v := range []string{"Yes", " yes", "true"} {
		dec := writeJSON(t, "bad.json", map[string]string{"dnssec-ds-update": v, "min-tls-floor": "1.2"})
		var rc int
		out := captureStderr(t, func() { rc = cmdPrepare([]string{snap, "--decisions", dec, "--out", t.TempDir()}) })
		if rc != exitUsage || !strings.Contains(out, "is not one of: yes, no") {
			t.Errorf("dnssec-ds-update=%q: exit %d, want %d with the options named\n%s", v, rc, exitUsage, out)
		}
		captureStderr(t, func() {
			rc = cmdProvision([]string{"--snapshot", snap, "--decisions", dec, "--pdns-url", "http://127.0.0.1:1", "--nameservers", "ns1.example.net"})
		})
		if rc != exitUsage {
			t.Errorf("provision with dnssec-ds-update=%q: exit %d, want %d", v, rc, exitUsage)
		}
	}
}

// doctor checks the CA provision will use, so an unknown --ca is refused the
// way provision refuses it.
func TestDoctorRefusesAnUnknownCA(t *testing.T) {
	silence(t)
	if rc := cmdDoctor([]string{"--certmate-url", "http://127.0.0.1:1", "--ca", "zerossl"}); rc != exitUsage {
		t.Errorf("doctor --ca zerossl: exit %d, want %d", rc, exitUsage)
	}
}

// prepare and provision refuse --ca actalis for a zone that needs a wildcard,
// before provision touches DNS (the PowerDNS URL here is unreachable: reaching
// it would be exit 1, not 2).
func TestActalisWithAWildcardSiteIsRefused(t *testing.T) {
	silence(t)
	t.Setenv("PDNS_API_KEY", "test")
	snap, dec := fixture(t, "conformance.snapshot.json"), fixture(t, "conformance.decisions.json")
	if rc := cmdPrepare([]string{snap, "--decisions", dec, "--ca", "actalis", "--out", t.TempDir()}); rc != exitUsage {
		t.Errorf("prepare --ca actalis: exit %d, want %d", rc, exitUsage)
	}
	if rc := cmdProvision([]string{"--snapshot", snap, "--decisions", dec, "--ca", "Actalis", "--pdns-url", "http://127.0.0.1:1", "--nameservers", "ns1.example.net"}); rc != exitUsage {
		t.Errorf("provision --ca Actalis: exit %d, want %d", rc, exitUsage)
	}
}

// provision sends CertMate the lower-case CA id it accepts ("Actalis" is a
// 400 there, measured on v2.61.1), and with Actalis one certificate per host.
func TestProvisionAsksCertMateForWhatActalisIssues(t *testing.T) {
	silence(t)
	var cas, domains []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/certificates/create" {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			cas = append(cas, body["ca_provider"].(string))
			domains = append(domains, body["domain"].(string))
			if sans, _ := body["san_domains"].([]any); len(sans) > 0 {
				t.Errorf("%s requested with SANs %v", body["domain"], sans)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	t.Setenv("CERTMATE_TOKEN", strings.Repeat("t", 40))
	if rc := cmdProvision([]string{"--snapshot", fixture(t, "example.snapshot.json"), "--decisions", fixture(t, "example.decisions.json"),
		"--edge-ip", "5.9.1.1", "--certmate-url", srv.URL, "--ca", "Actalis"}); rc != 0 {
		t.Fatalf("provision exit %d", rc)
	}
	if strings.Join(domains, ",") != "example.com,www.example.com" {
		t.Errorf("domains requested = %v, want example.com and www.example.com", domains)
	}
	for _, ca := range cas {
		if ca != "actalis" {
			t.Errorf("ca_provider = %q, want actalis", ca)
		}
	}
}

// --edge-ip6 must be an IPv6 address (it becomes the content of an AAAA),
// and without it prepare says the proxied hosts lose IPv6.
func TestEdgeIPv6IsCheckedAndItsAbsenceIsSaid(t *testing.T) {
	snap, dec := fixture(t, "example.snapshot.json"), fixture(t, "example.decisions.json")
	for _, bad := range []string{"203.0.113.10", "fe80::1%en0", "::ffff:192.0.2.1", "nope"} {
		silence(t)
		if rc := cmdPrepare([]string{snap, "--decisions", dec, "--edge-ip6", bad}); rc != exitUsage {
			t.Errorf("--edge-ip6 %q: exit %d, want %d", bad, rc, exitUsage)
		}
	}
	out := captureStderr(t, func() { cmdPrepare([]string{snap, "--decisions", dec, "--out", t.TempDir()}) })
	if !strings.Contains(out, "IPv4 only") {
		t.Errorf("no IPv4-only note without --edge-ip6:\n%s", out)
	}
	out = captureStderr(t, func() {
		cmdPrepare([]string{snap, "--decisions", dec, "--edge-ip6", "2001:db8::10", "--out", t.TempDir()})
	})
	if strings.Contains(out, "IPv4 only") {
		t.Errorf("IPv4-only note printed with --edge-ip6 set:\n%s", out)
	}
}
