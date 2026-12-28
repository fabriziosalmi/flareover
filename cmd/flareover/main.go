// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

// Command flareover is the CLI for the deterministic Cloudflare → EU-self-hosted
// migration engine. Its verbs walk the migration end to end:
//
//	assess   read-only: classify a Cloudflare zone snapshot (AUTO/ASK/MANUAL)
//	prepare  generate artifacts (Caddyfile, WAF, PowerDNS zone, egress, mesh); --validate
//	doctor   read-only pre-flight: is every target reachable/authorized/configured?
//	provision  stand the target up via APIs (PowerDNS zone + DNSSEC, CertMate DNS-01)
//	present  parity gate: probe the live edge vs the staged edge
//	execute  orchestrate the phases live up to the gated cutover
//	guard    failguards: health monitoring + rollback/failover trigger
//
// Plus zones/extract (live Cloudflare read), resolve (ASK → decisions.lock),
// cost, and storage (R2/S3 → Garage). Every target adapter has been exercised
// against a real running service, not just mocks.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fabriziosalmi/flareover/internal/classify"
	cf "github.com/fabriziosalmi/flareover/internal/cloudflare"
	"github.com/fabriziosalmi/flareover/internal/cost"
	"github.com/fabriziosalmi/flareover/internal/dnstarget"
	"github.com/fabriziosalmi/flareover/internal/doctor"
	"github.com/fabriziosalmi/flareover/internal/guard"
	"github.com/fabriziosalmi/flareover/internal/ir"
	"github.com/fabriziosalmi/flareover/internal/objstore"
	"github.com/fabriziosalmi/flareover/internal/parity"
	"github.com/fabriziosalmi/flareover/internal/plan"
	"github.com/fabriziosalmi/flareover/internal/provider"
	"github.com/fabriziosalmi/flareover/internal/render"
	"github.com/fabriziosalmi/flareover/internal/report"
	"github.com/fabriziosalmi/flareover/internal/runbook"
	"github.com/fabriziosalmi/flareover/internal/safeio"
	"github.com/fabriziosalmi/flareover/internal/stack"
	"github.com/fabriziosalmi/flareover/internal/target"
	"github.com/fabriziosalmi/flareover/internal/target/certmate"
	"github.com/fabriziosalmi/flareover/internal/target/mesh"
	"github.com/fabriziosalmi/flareover/internal/target/spm"
	"github.com/fabriziosalmi/flareover/internal/validate"
)

const usage = `flareover: escape Cloudflare, deterministically, toward EU-sovereign infrastructure.

USAGE
  flareover <phase> [args]
  flareover version           Print the build version.

PHASES
  zones                     List every zone the token can see (account-scoped
                            read-only token migrates any/all of them).
  extract <domain|zone-id>  Read a live Cloudflare zone (read-only API) into a
                            snapshot JSON. Needs CLOUDFLARE_API_TOKEN in the env.
  assess <snapshot.json>    Classify a Cloudflare zone snapshot into an honest
                            AUTO/ASK/MANUAL coverage report.
  resolve <snapshot.json>   Walk the ASK questions into a decisions.lock
                            (interactive on a tty; --defaults / --merge <file>).
  cost <snapshot.json>      Estimate Cloudflare tier/add-on cost vs a flat EU
                            sovereign stack (--vps <eur/mo> to override).
  prepare <snapshot.json>   Generate the target-stack artifacts (Caddyfile,
                            caddy-waf rules, PowerDNS zone) for the AUTO plus
                            answered-ASK surface.
  provision ...             Stand up the target via APIs (DNS zone + DNSSEC,
                            CertMate DNS-01 certs). --pdns-url (PowerDNS), or
                            --dns scaleway|ovh|gandi|leaseweb|route53|clouddns|
                            azure / --certmate-url. See PROVISION FLAGS.
  present ...               Parity gate: live edge vs staged edge (--after-addr).
                            See PRESENT AND EXECUTE FLAGS.
  execute ...               Orchestrate the phases live up to the gated cutover.
                            Stops on MANUAL items unless --accept-manual.
  storage <buckets.json>    Migrate object storage (R2/S3) → self-hosted Garage
                            (default), an existing MinIO (--dest minio), or managed
                            EU S3: --dest scaleway [--region fr-par|nl-ams|pl-waw|
                            it-mil] / --dest ovh [--region gra|sbg|de|waw] / --dest
                            contabo [--region eu2] / --dest aruba --minio-endpoint
                            <service-point-url>. --minio-endpoint sets the S3
                            endpoint for any destination. The generated scripts use
                            the AWS CLI (Garage also its own CLI). Emits an rclone
                            data-copy plan too. See STORAGE FLAGS.
  guard --url ...           Failguards watchdog: health-watch + rollback/failover
                            trigger. See GUARD FLAGS.
  doctor ...                Read-only pre-flight: is every target reachable,
                            authorized, and configured? GO/NO-GO before provision.
  providers                 List EU edge providers with their honest sovereignty
                            tier (EU-owned vs US-operator/EU-region).

Every phase prints this text with -h or --help.

RESOLVE FLAGS
  --defaults         accept the safe default for every ASK
  --merge <file>     layer answers onto an existing lock
  --decisions <file> write the lock to <file> instead of stdout

DOCTOR FLAGS
  --pdns-url  (+ PDNS_API_KEY env)   probe the PowerDNS API + auth
  --certmate-url (+ CERTMATE_TOKEN)  probe CertMate health, token, DNS provider, CA account
  --certmate-dns <provider>          the provider provision will use (default powerdns)
  --certmate-account <id>            the account provision will use (default: any configured)
  --ca <name>                        the CA provision will use: email, and EAB for actalis
  --minio-endpoint <url>             probe object-storage (S3) reachability
  --spm-url <url> (+ SPM_TOKEN env)  probe secure-proxy-manager readiness, and the
                                     token's write scope when SPM_TOKEN is set
  --check-caddy                      check the local caddy build (caddy-waf + souin)

PROVISION FLAGS (secrets only from the env: PDNS_API_KEY, CERTMATE_TOKEN)
  --snapshot <file> / --decisions <file>  inputs
  --dns <id>                 DNS target (default powerdns, with --pdns-url)
  --pdns-url <url>           PowerDNS API
  --nameservers a,b          the zone's apex NS, host names; required with powerdns
  --edge-ip <ip> / --edge-ip6 <ip>  the edge proxied records repoint to
  --certmate-url <url>       CertMate API: one DNS-01 certificate per site
  --certmate-dns <provider>  DNS provider CertMate solves DNS-01 against
  --certmate-account <id>    CertMate account for that provider
  --ca <name>                letsencrypt (default) | actalis (no wildcard)
  --origin-ca <path>         as for prepare
  --cert-out <dir>           also download each certificate to <dir>/<name>/

PRESENT AND EXECUTE FLAGS
  --snapshot <file> / --decisions <file>  inputs
  --after-addr <host:port>   the staged edge to compare against (required)
  --before-scheme <s>        scheme for the live edge (default https)
  --after-scheme <s>         scheme for the staged edge (default https)
  --insecure-after           skip TLS verification of the staged edge (internal CA)
  --accept-manual            execute only: proceed although MANUAL items remain

STORAGE FLAGS
  --dest <id> / --region <r>  destination and its region (see PHASES)
  --minio-endpoint <url>     S3 endpoint for any destination
  --minio-alias <name>       rclone remote name for the destination
  --extract-r2               extract the buckets from R2 first (CLOUDFLARE_API_TOKEN,
                             CLOUDFLARE_ACCOUNT_ID)
  --extract-s3               extract them from S3 first: --s3-endpoint <url>
                             [--s3-region <r>], AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
  --decisions <file> / --out <dir>

ASSESS FLAGS
  --md      emit the report as Markdown (migration-report fragment)
  --json    emit the raw findings as JSON
  --html    emit a self-contained, shareable HTML coverage report

GUARD FLAGS
  --url <url>            the migrated endpoint to health-check (required)
  --expect-status <code> HTTP status that means healthy (default 200)
  --interval <dur>       time between checks (default 30s)
  --fails <n>            consecutive failures before the trigger fires (default 3)
  --on-unhealthy "<cmd>" the rollback/failover command; runs in its own process
                         group, so stopping the watch never interrupts it
  --once                 run a single check and exit (CI health gate)
  --keep-watching        keep watching after the trigger fires, instead of exiting
  --log-json             one JSON record per event, for shipping to a log system

PREPARE FLAGS
  --decisions <file>   JSON map of ASK question id -> answer (decisions.lock)
  --edge-ip <ip>       public IPv4 of the new Caddy edge (proxied records repoint here)
  --edge-ip6 <ip>      public IPv6 of the edge: proxied records also get an AAAA here
  --ca <name>          default cert CA: letsencrypt (default) | actalis (no wildcard: one cert per host)
  --origin-ca <path>   PEM CA Caddy trusts to verify the origin when SSL was
                       Full (strict) and you answered origin-verify=verify with a
                       private replacement origin cert (→ tls_trusted_ca_certs).
                       Omit if the replacement origin cert is publicly trusted.
  --stack <id>         target stack profile (default: caddy)
  --dns <id>           authoritative DNS target: powerdns (default, self-hosted),
                       bunny, or managed scaleway / ovh / gandi / leaseweb
                       (EU-owned) · route53 / clouddns / azure (AWS/Google/Microsoft,
                       US-operated, NOT sovereign). Apply live: "provision --dns
                       <id>", creds in env.
  --out <dir>          write artifacts under <dir> (default: stdout preview)
  --egress-deny        outbound shield (secure-proxy-manager): deny by default
  --egress-allow a,b   destinations the shield allows: IP addresses, CIDRs or
                       domain names (no wildcard)
  --egress-ssl-bump    TLS inspection in the shield: installs a MITM CA on clients
  --validate           parse the generated Caddyfile (caddy adapt, needs the caddy-waf
                       build on PATH, else skipped) and lint the zone
  --rotate-mesh-keys   mint NEW WireGuard keys instead of reusing the ones already
                       under <out>/mesh. Breaks a deployed tunnel until BOTH ends
                       are redeployed; without it a re-run is byte-identical.
  --mesh-edge [name=]<host:port>  sovereign WireGuard tunnel to keep an existing
                       (e.g. on-prem) origin unchanged. Repeat for an HA edge
                       front: --mesh-edge hetzner=5.9.1.1:51820 --mesh-edge aws=18.2.3.4:51820
  --edge-provider <key>  emit a cloud-init per edge to boot it on that provider
                       (see "flareover providers"); requires --mesh-edge
`

// wantsHelp reports a -h or --help among a phase's arguments. No phase takes
// either as a value, so it is always a request for help.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

// version is stamped at build time via -ldflags "-X main.version=…" (goreleaser
// sets it from the git tag). It stays "dev" for `go run` and local builds.
// versionLine reports the version and the commit it was built from.
//
// The compiler stamps vcs.revision, vcs.time and vcs.modified into every binary
// built from a checkout, so the commit was always in there — but nothing read
// it, and `flareover version` printed the tag alone. An operator on an edge host
// could say "v0.3.0" and no more, which is ambiguous across a re-cut tag and
// says nothing about whether the build came from a dirty tree; recovering that
// needed `go version -m` and therefore a Go toolchain on the machine holding the
// binary.
func versionLine() string {
	var rev, when string
	dirty := false
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.time":
				when = s.Value
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
	}
	out := "flareover " + version
	if rev != "" {
		if len(rev) > 12 {
			rev = rev[:12]
		}
		out += " (" + rev
		if dirty {
			out += ", dirty"
		}
		if when != "" {
			out += ", " + when
		}
		out += ")"
	}
	return out + "\n"
}

// Exit codes. These are a documented part of the CLI contract — CI and shell
// chains branch on them — so they live here as named constants rather than as
// literals scattered through thirteen verbs. The table in the CLI reference is
// asserted against this vocabulary by cmd_test.go.
const (
	exitOK       = 0  // clean: everything is AUTO
	exitRuntime  = 1  // something failed while running
	exitUsage    = 2  // the command line was wrong
	exitManual   = 10 // MANUAL items outstanding (an extraction gap is one)
	exitAsk      = 11 // ASK questions unanswered
	exitDiverged = 12 // the parity gate found a HARD divergence
	exitGuard    = 20 // the guard fired: rollback/failover triggered
)

var version = "dev"

// rootCtx is cancelled when the process is asked to stop. Every phase takes a
// context and honours it — extractors, provisioners, the parity prober, the
// guard loop — but until this existed the CLI handed them all
// context.Background(), so the cancellation path each of them implements was
// unreachable and a signal killed the process mid-operation instead of
// unwinding it. guard.Watch's ctx.Done() branch was, literally, dead code.
var rootCtx = context.Background()

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rootCtx = ctx
	// A console reader that goes away (`prepare ... 2>&1 | head`) must not
	// kill a phase between two artifacts: measured, prepare died of SIGPIPE
	// after the Caddyfile, leaving 1 of 5 files beside an older run's. With
	// SIGPIPE ignored a write to the closed pipe fails and is dropped, and the
	// phase finishes its files and its exit code.
	signal.Ignore(syscall.SIGPIPE)
	// "<phase> --help" printed "unknown flag" and exited 2 on every phase.
	if wantsHelp(os.Args[2:]) {
		fmt.Print(usage)
		return
	}
	switch os.Args[1] {
	case "version", "--version", "-v":
		fmt.Print(versionLine())
		return
	case "zones":
		os.Exit(cmdZones(os.Args[2:]))
	case "extract":
		os.Exit(cmdExtract(os.Args[2:]))
	case "assess":
		os.Exit(cmdAssess(os.Args[2:]))
	case "resolve":
		os.Exit(cmdResolve(os.Args[2:]))
	case "cost":
		os.Exit(cmdCost(os.Args[2:]))
	case "storage":
		os.Exit(cmdStorage(os.Args[2:]))
	case "prepare":
		os.Exit(cmdPrepare(os.Args[2:]))
	case "provision":
		os.Exit(cmdProvision(os.Args[2:]))
	case "present":
		os.Exit(cmdPresent(os.Args[2:]))
	case "execute":
		os.Exit(cmdExecute(os.Args[2:]))
	case "guard":
		os.Exit(cmdGuard(os.Args[2:]))
	case "doctor":
		os.Exit(cmdDoctor(os.Args[2:]))
	case "providers":
		os.Exit(cmdProviders(os.Args[2:]))
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "flareover: unknown phase %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

func cmdAssess(args []string) int {
	var path string
	var asMarkdown, asJSON, asHTML bool
	for _, a := range args {
		switch a {
		case "--md":
			asMarkdown = true
		case "--json":
			asJSON = true
		case "--html":
			asHTML = true
		default:
			if len(a) > 0 && a[0] == '-' {
				fmt.Fprintf(os.Stderr, "flareover assess: unknown flag %q\n", a)
				return 2
			}
			path = a
		}
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "flareover assess: need a snapshot JSON path")
		return 2
	}

	snap, err := loadSnapshot(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover assess: %v\n", err)
		return 1
	}

	rep := classify.Classify(snap)

	switch {
	case asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(os.Stderr, "flareover assess: %v\n", err)
			return 1
		}
	case asHTML:
		fmt.Print(rep.HTML())
	case asMarkdown:
		fmt.Print(rep.Markdown())
	default:
		fmt.Print(render.Assess(rep, render.Enabled(os.Stdout)))
	}

	// Exit non-zero when human attention is required, so CI/automation can gate.
	c := rep.Counts()
	if c[report.Manual] > 0 {
		return exitManual
	}
	if c[report.Ask] > 0 {
		return exitAsk
	}
	return 0
}

// cmdResolve walks the ASK findings and records a decision for each, producing a
// decisions.lock. Interactive on a terminal (prompts one bounded yes/no or value
// at a time); non-interactive it applies the conservative default. Merges an
// existing decisions file so it is re-runnable and reviewable in git.
func cmdResolve(args []string) int {
	var snapPath, outPath, mergePath string
	var useDefaults bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--defaults":
			useDefaults = true
		case "--decisions", "--merge":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "flareover resolve: %s needs a value\n", a)
				return 2
			}
			i++
			if a == "--decisions" {
				outPath = args[i]
			} else {
				mergePath = args[i]
			}
		default:
			if len(a) > 0 && a[0] == '-' {
				fmt.Fprintf(os.Stderr, "flareover resolve: unknown flag %q\n", a)
				return 2
			}
			snapPath = a
		}
	}
	if snapPath == "" {
		fmt.Fprintln(os.Stderr, "flareover resolve: need a snapshot JSON path")
		return 2
	}
	snap, err := loadSnapshot(snapPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover resolve: %v\n", err)
		return 1
	}
	decisions, err := loadDecisions(mergePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover resolve: %v\n", err)
		return 1
	}

	rep := classify.Classify(snap)
	interactive := render.IsTTY(os.Stdin) && !useDefaults
	reader := bufio.NewReader(os.Stdin)
	answered := 0
	var pending []report.Finding

	for _, f := range rep.Sorted() {
		if f.Verdict != report.Ask || f.Question == nil {
			continue
		}
		q := f.Question
		if v, ok := decisions[q.ID]; ok && strings.TrimSpace(v) != "" {
			continue // already decided (merge)
		}
		var ans string
		if interactive {
			hint := ""
			if q.Default != "" {
				hint = " (default " + q.Default + ")"
			}
			fmt.Fprintf(os.Stderr, "\n%s %s\n  %s [%s]%s: ", f.Kind, f.Name, q.Prompt, strings.Join(q.Options, "/"), hint)
			fixed := len(q.Options) > 0 && !strings.HasPrefix(q.Options[0], "<")
			for {
				line, err := reader.ReadString('\n')
				ans = strings.TrimSpace(line)
				if ans == "" {
					ans = q.Default
				}
				// prepare refuses an answer outside the options, so it is
				// asked again here rather than written into the lock.
				if !fixed || ans == "" || slices.Contains(q.Options, ans) {
					break
				}
				if err != nil {
					ans = ""
					break
				}
				fmt.Fprintf(os.Stderr, "  %q is not one of %s: ", ans, strings.Join(q.Options, "/"))
			}
		} else {
			ans = q.Default
		}
		if strings.TrimSpace(ans) == "" {
			pending = append(pending, f) // no default and no answer (e.g. an origin) → stays ASK
			continue
		}
		decisions[q.ID] = ans
		answered++
	}

	body, _ := json.MarshalIndent(decisions, "", "  ")
	body = append(body, '\n')
	fmt.Fprintf(os.Stderr, "resolved %d, %d still pending (need a value)\n", answered, len(pending))
	if outPath == "" {
		if _, err := os.Stdout.Write(body); err != nil {
			fmt.Fprintf(os.Stderr, "flareover resolve: writing to stdout: %v\n", err)
			return 1
		}
	} else {
		if err := safeio.WriteFile(outPath, body, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "flareover resolve: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", outPath)
	}
	// The lock is written either way, but it is not complete: exit 0 here let
	// `resolve --defaults && provision` reach a refusal (or, before, a zone
	// without the hosts whose origin was open) with nothing said.
	if len(pending) > 0 {
		fmt.Fprintf(os.Stderr, "flareover resolve: %d question(s) have no default and no answer; add them to the lock (or answer them on a terminal with --merge):\n", len(pending))
		printOpenAsks(pending)
		return exitAsk
	}
	return 0
}

func cmdZones(args []string) int {
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "flareover zones: set CLOUDFLARE_API_TOKEN (account-scoped read-only)")
		return 2
	}
	client := cf.NewClient(token)
	zones, err := client.ListZones(rootCtx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover zones: %v\n", err)
		return 1
	}
	if len(zones) == 0 {
		fmt.Fprintln(os.Stderr, "flareover zones: token sees no zones (scope too narrow?)")
		return 1
	}
	fmt.Fprintf(os.Stderr, "%d zone(s) visible to this token:\n", len(zones))
	for _, z := range zones {
		fmt.Printf("  %-30s %-10s %s  (%s)\n", z.Name, z.Status, z.ID, z.Account.Name)
	}
	return 0
}

func cmdExtract(args []string) int {
	var zoneRef, outPath string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--out":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "flareover extract: --out needs a value")
				return 2
			}
			i++
			outPath = args[i]
		default:
			if len(a) > 0 && a[0] == '-' {
				fmt.Fprintf(os.Stderr, "flareover extract: unknown flag %q\n", a)
				return 2
			}
			zoneRef = a
		}
	}
	if zoneRef == "" {
		fmt.Fprintln(os.Stderr, "flareover extract: need a domain or zone id")
		return 2
	}
	token := os.Getenv("CLOUDFLARE_API_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "flareover extract: set CLOUDFLARE_API_TOKEN (scoped Zone:Read, DNS:Read, WAF:Read)")
		return 2
	}

	client := cf.NewClient(token)
	client.AccountID = os.Getenv("CLOUDFLARE_ACCOUNT_ID")
	// Time it. The phases that dominate wall time are network-bound and print
	// nothing while they run, so a slow zone and a stalled command looked the
	// same — and nobody had a baseline against which a regression, or the
	// bounded fan-outs added for exactly this reason, would be visible.
	started := time.Now()
	snap, err := client.Extract(rootCtx, zoneRef)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover extract: %v\n", err)
		return 1
	}

	body, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover extract: %v\n", err)
		return 1
	}
	body = append(body, '\n')

	for _, w := range client.Warnings {
		fmt.Fprintf(os.Stderr, "  warning: %s\n", w)
	}
	fmt.Fprintf(os.Stderr, "flareover extract (%s): %d DNS, %d rulesets, %d managed, %d page rules, %d workers in %s\n",
		snap.Zone.Name, len(snap.DNSRecords), len(snap.Rulesets), len(snap.ManagedRules), len(snap.PageRules), len(snap.Workers),
		took(started))

	if outPath == "" || outPath == "-" {
		if _, err := os.Stdout.Write(body); err != nil {
			fmt.Fprintf(os.Stderr, "flareover extract: writing to stdout: %v\n", err)
			return 1
		}
		return 0
	}
	if err := safeio.WriteFile(outPath, body, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "flareover extract: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", outPath)
	return extractExit(snap)
}

// extractExit reports the exit code for a completed extraction.
//
// A partial capture used to exit 0: the warnings went to stderr, which a shell
// pipeline routinely discards, so `flareover extract … > zone.json && deploy`
// carried on against a snapshot that might be missing the WAF rules or the
// Access apps. The degradation did reach the exit-code channel eventually,
// because each gap becomes a MANUAL and assess/prepare then exit 10 — but one
// step too late, and named as a coverage problem rather than an extraction one.
// Exit 10 here is the same code for the same reason: a gap IS a MANUAL item.
func extractExit(snap cf.Snapshot) int {
	if len(snap.ExtractionGaps) == 0 {
		return 0
	}
	fmt.Fprintf(os.Stderr, "flareover extract: %d surface(s) could not be read; the snapshot is a PARTIAL capture (exit %d)\n",
		len(snap.ExtractionGaps), exitManual)
	return exitManual
}

func cmdCost(args []string) int {
	var path string
	var vps float64
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--vps":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "flareover cost: --vps needs a value")
				return 2
			}
			i++
			// Parsed strictly. Sscanf discarded its error, so `--vps 12,50`
			// (the European decimal separator) silently became 12 and
			// `--vps twelve` silently left 0 — and the cost report then
			// compared the managed edge against a self-hosted stack that
			// appeared to cost nothing, with a confident number and no warning.
			v, err := strconv.ParseFloat(args[i], 64)
			if err != nil || v < 0 {
				fmt.Fprintf(os.Stderr, "flareover cost: --vps %q is not a non-negative monthly price (e.g. 12 or 12.50)\n", args[i])
				return exitUsage
			}
			vps = v
		default:
			if len(a) > 0 && a[0] == '-' {
				fmt.Fprintf(os.Stderr, "flareover cost: unknown flag %q\n", a)
				return 2
			}
			path = a
		}
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "flareover cost: need a snapshot JSON path")
		return 2
	}
	snap, err := loadSnapshot(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover cost: %v\n", err)
		return 1
	}
	rep := cost.Estimate(snap, cost.Options{EUStackVPSMonthly: vps})
	fmt.Print(render.Cost(rep, render.Enabled(os.Stdout)))
	return 0
}

func cmdStorage(args []string) int {
	var path, decisionsPath, outDir, endpoint, alias, s3Endpoint, s3Region, dest, region string
	var extractR2, extractS3 bool
	if !newFlagSet("storage").
		arg(&path).
		str("--decisions", &decisionsPath).
		str("--out", &outDir).
		str("--minio-endpoint", &endpoint).
		str("--minio-alias", &alias).
		str("--s3-endpoint", &s3Endpoint).
		str("--s3-region", &s3Region).
		str("--dest", &dest).
		str("--region", &region).
		bool_("--extract-r2", &extractR2).
		bool_("--extract-s3", &extractS3).
		parse(args) {
		return exitUsage
	}
	var snap objstore.Snapshot
	if extractS3 {
		ak, sk := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY")
		if ak == "" || sk == "" || s3Endpoint == "" {
			fmt.Fprintln(os.Stderr, "flareover storage --extract-s3: set --s3-endpoint (+ --s3-region) and AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY")
			return 2
		}
		var err error
		snap, err = objstore.ExtractS3(rootCtx, objstore.S3Config{
			Endpoint: s3Endpoint, Region: s3Region, AccessKey: ak, SecretKey: sk,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "flareover storage: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "extracted %d S3 bucket(s)\n", len(snap.Buckets))
	} else if extractR2 {
		token := os.Getenv("CLOUDFLARE_API_TOKEN")
		acct := os.Getenv("CLOUDFLARE_ACCOUNT_ID")
		if token == "" || acct == "" {
			fmt.Fprintln(os.Stderr, "flareover storage --extract-r2: set CLOUDFLARE_API_TOKEN (R2 Storage:Read) + CLOUDFLARE_ACCOUNT_ID")
			return 2
		}
		var err error
		snap, err = objstore.ExtractR2(rootCtx, token, acct)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flareover storage: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "extracted %d R2 bucket(s)\n", len(snap.Buckets))
	} else {
		if path == "" {
			fmt.Fprintln(os.Stderr, "flareover storage: need a snapshot JSON, or --extract-r2 for a live R2 account")
			return 2
		}
		var err error
		snap, err = loadBuckets(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flareover storage: %v\n", err)
			return 1
		}
	}
	// The destination is validated before classification: what is AUTO depends
	// on what the destination implements (Garage has no S3 versioning).
	if !objstore.ValidDest(dest) {
		fmt.Fprintf(os.Stderr, "flareover storage: unknown --dest %q (want: %s)\n", dest, strings.Join(objstore.Dests, " | "))
		return 2
	}
	opts := objstore.GenOptions{MinIOAlias: alias, MinIOEndpoint: endpoint, Dest: dest, Region: region}
	rep := objstore.ClassifyFor(snap, opts)
	storageDecisions, err := loadDecisions(decisionsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover storage: %v\n", err)
		return 1
	}
	if code := checkDecisions("storage", storageDecisions, rep); code != 0 {
		return code
	}
	fmt.Print(rep.Text())

	if outDir != "" {
		decisions := storageDecisions
		if dest == "aruba" && endpoint == "" {
			fmt.Fprintln(os.Stderr, "flareover storage: --dest aruba needs --minio-endpoint <your Aruba Service Point URL> (Aruba's S3 endpoint is account-specific: copy it from the Object Storage account page; it is never guessed)")
			return 2
		}
		if dest == "scaleway" && region != "" && !objstore.ValidScalewayRegion(region) {
			fmt.Fprintf(os.Stderr, "flareover storage: unknown Scaleway --region %q (want one of: %s)\n", region, strings.Join(objstore.ScalewayRegions, ", "))
			return 2
		}
		if dest == "ovh" && region != "" && !objstore.ValidOVHStorageRegion(region) {
			fmt.Fprintf(os.Stderr, "flareover storage: unknown OVH --region %q (EU regions: %s)\n", region, strings.Join(objstore.OVHStorageRegions, ", "))
			return 2
		}
		if dest == "contabo" && region != "" && !objstore.ValidContaboStorageRegion(region) {
			fmt.Fprintf(os.Stderr, "flareover storage: unknown Contabo --region %q (EU regions: %s)\n", region, strings.Join(objstore.ContaboStorageRegions, ", "))
			return 2
		}
		opts.Decisions = decisions
		arts := objstore.Generate(snap, opts)
		// objstore.Artifact carries no Mode (its outputs have always been 0644);
		// widen it to the common shape so both phases share one writer.
		files := make([]target.Artifact, len(arts))
		for i, a := range arts {
			files[i] = target.Artifact{Path: a.Path, Content: a.Content, Mode: 0o644, Note: a.Note}
		}
		if err := writeArtifacts(outDir, files); err != nil {
			fmt.Fprintf(os.Stderr, "flareover storage: %v\n", err)
			return 1
		}
	}
	return verdictExit(rep, storageDecisions, "storage")
}

// cmdExecute orchestrates the migration phases with a live progress display,
// up to and including the parity gate. The DNS flip itself is intentionally NOT
// performed here (it is your explicit, outward action) so execute runs the
// deterministic, safe phases live, proves the gate, and hands you the go/no-go.
func cmdExecute(args []string) int {
	var snapPath, decisionsPath, afterAddr string
	beforeScheme, afterScheme := "https", "https"
	var insecureAfter, acceptManual bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--insecure-after":
			insecureAfter = true
		case "--accept-manual":
			acceptManual = true
		case "--snapshot", "--decisions", "--after-addr", "--before-scheme", "--after-scheme":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "flareover execute: %s needs a value\n", a)
				return 2
			}
			i++
			switch a {
			case "--snapshot":
				snapPath = args[i]
			case "--decisions":
				decisionsPath = args[i]
			case "--after-addr":
				afterAddr = args[i]
			case "--before-scheme":
				beforeScheme = args[i]
			case "--after-scheme":
				afterScheme = args[i]
			}
		default:
			fmt.Fprintf(os.Stderr, "flareover execute: unknown arg %q\n", a)
			return 2
		}
	}
	if snapPath == "" || afterAddr == "" {
		fmt.Fprintln(os.Stderr, "flareover execute: need --snapshot and --after-addr <host:port> (staged edge); --decisions recommended")
		return 2
	}
	snap, err := loadSnapshot(snapPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover execute: %v\n", err)
		return 1
	}
	decisions, err := loadDecisions(decisionsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover execute: %v\n", err)
		return 1
	}
	if code := checkDecisions("execute", decisions, classify.Classify(snap)); code != 0 {
		return code
	}

	color := render.Enabled(os.Stdout)
	tty := render.IsTTY(os.Stdout)
	pr := render.NewProgress(os.Stdout, []string{
		"Assess", "Prepare", "Present · parity gate", "Cutover", "Failguards",
	}, color, tty)

	pr.Start(0)
	rep := classify.Classify(snap)
	c := rep.Counts()
	pr.Done(0, fmt.Sprintf("%d elements · %d AUTO / %d ASK / %d MANUAL",
		len(rep.Findings), c[report.Auto], c[report.Ask], c[report.Manual]))

	// A MANUAL item is a control the generated stack does not reproduce. This
	// verb orchestrates a cutover, so it stops here rather than counting them
	// into a progress line and carrying on: authorising a flip while an
	// unmigrated Zero-Trust policy or Worker is outstanding is the decision a
	// human has to make explicitly, with the list in front of them.
	if c[report.Manual] > 0 && !acceptManual {
		pr.Fail(0, fmt.Sprintf("%d MANUAL item(s): cutover not authorized", c[report.Manual]))
		printManual(rep, "execute")
		fmt.Fprintln(os.Stderr, "\n  Handle these by hand, or re-run with --accept-manual to proceed anyway.")
		return exitManual
	}
	// An unanswered origin is a host the gate cannot probe and the zone does
	// not carry: no cutover is authorised over it.
	if open := rep.Unanswered(decisions); len(open) > 0 {
		pr.Fail(0, fmt.Sprintf("%d ASK item(s) unanswered: cutover not authorized", len(open)))
		return refuseOpenAsks("execute", decisions, rep)
	}

	pr.Start(1)
	built, err := plan.Build(snap, plan.Options{Decisions: decisions})
	if err != nil {
		pr.Fail(1, err.Error())
		return 1
	}
	profile, _ := stack.Profile("caddy")
	arts, _ := profile.Generate(built)
	pr.Done(1, fmt.Sprintf("%d sites · %d artifacts (caddy stack)", len(built.Sites), len(arts)))

	pr.Start(2)
	probes := parity.ProbesFromPlan(built)
	if len(probes) == 0 {
		pr.Fail(2, "no probes (answer origin ASK items in --decisions)")
		return 2
	}
	before := parity.Endpoint{Scheme: beforeScheme}
	after := parity.Endpoint{Scheme: afterScheme, DialOverride: afterAddr, Insecure: insecureAfter}
	prep, err := parity.NewComparer().Compare(rootCtx, before, after, probes)
	if err != nil {
		pr.Fail(2, err.Error())
		return 1
	}
	if !prep.Gate() {
		pr.Fail(2, fmt.Sprintf("%d probes · GATE FAIL: cutover blocked", len(prep.Results)))
		pr.PrintLine("")
		fmt.Print(render.Parity(prep, color))
		return exitDiverged
	}
	pr.Done(2, fmt.Sprintf("%d probes · GATE PASS", len(prep.Results)))

	pr.Start(3)
	pr.Done(3, "authorized: flip DNS to the EU edge (your explicit step)")

	pr.Start(4)
	pr.Done(4, "rollback armed: one command back to the source")

	pr.PrintLine("")
	pr.PrintLine("  Cutover is authorized by the gate. Flip DNS with your write-token script,")
	pr.PrintLine("  then re-run `present` against the live domain to confirm. Rollback stays ready.")
	return 0
}

func cmdPresent(args []string) int {
	var snapPath, decisionsPath, afterAddr string
	beforeScheme, afterScheme := "https", "https"
	var insecureAfter bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--insecure-after":
			insecureAfter = true
		case "--snapshot", "--decisions", "--after-addr", "--before-scheme", "--after-scheme":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "flareover present: %s needs a value\n", a)
				return 2
			}
			i++
			switch a {
			case "--snapshot":
				snapPath = args[i]
			case "--decisions":
				decisionsPath = args[i]
			case "--after-addr":
				afterAddr = args[i]
			case "--before-scheme":
				beforeScheme = args[i]
			case "--after-scheme":
				afterScheme = args[i]
			}
		default:
			fmt.Fprintf(os.Stderr, "flareover present: unknown arg %q\n", a)
			return 2
		}
	}
	if snapPath == "" || afterAddr == "" {
		fmt.Fprintln(os.Stderr, "flareover present: need --snapshot and --after-addr <host:port> (staged edge).")
		fmt.Fprintln(os.Stderr, "The live edge (before) is reached via DNS for each host; the staged edge is dialed at --after-addr with the host's SNI.")
		return 2
	}

	snap, err := loadSnapshot(snapPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover present: %v\n", err)
		return 1
	}
	decisions, err := loadDecisions(decisionsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover present: %v\n", err)
		return 1
	}
	presRep := classify.Classify(snap)
	if code := checkDecisions("present", decisions, presRep); code != 0 {
		return code
	}
	if code := refuseOpenAsks("present", decisions, presRep); code != 0 {
		return code
	}
	built, err := plan.Build(snap, plan.Options{Decisions: decisions})
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover present: %v\n", err)
		return 1
	}
	probes := parity.ProbesFromPlan(built)
	if len(probes) == 0 {
		fmt.Fprintln(os.Stderr, "flareover present: no probes (answer origin ASK questions in --decisions)")
		return 2
	}
	before := parity.Endpoint{Scheme: beforeScheme}
	after := parity.Endpoint{Scheme: afterScheme, DialOverride: afterAddr, Insecure: insecureAfter}
	rep, err := parity.NewComparer().Compare(rootCtx, before, after, probes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover present: %v\n", err)
		return 1
	}
	fmt.Print(render.Parity(rep, render.Enabled(os.Stdout)))
	if !rep.Gate() {
		return 12 // cutover blocked
	}
	return 0
}

// cmdProvision stands up the target infrastructure the plan describes (the
// PowerDNS zone and the CertMate certificates) via their APIs, with a live
// progress display. It writes only to your own target services (with your
// target credentials); it never touches the source or the registrar. This is
// the auto-provision step that closes the gap between "generate" and "done".
func cmdProvision(args []string) int {
	var snapPath, decisionsPath, nsList, edgeIP, edgeIP6 string
	var pdnsURL, cmURL, cmToken, ca, originCA, cmAccount, cmDNS, dnsTarget, certOut string

	// The refusal comes first and by name: these two used to be accepted, and a
	// script carrying them must fail loudly rather than have the flag parser
	// report it as merely unknown.
	for _, a := range args {
		if a == "--pdns-key" || a == "--certmate-token" {
			fmt.Fprintf(os.Stderr, "flareover provision: %s is no longer accepted (it would expose the secret on argv). Set PDNS_API_KEY / CERTMATE_TOKEN in the environment instead\n", a)
			return exitUsage
		}
	}
	if !newFlagSet("provision").
		str("--snapshot", &snapPath).
		str("--decisions", &decisionsPath).
		str("--edge-ip", &edgeIP).
		str("--edge-ip6", &edgeIP6).
		str("--nameservers", &nsList).
		str("--dns", &dnsTarget).
		str("--pdns-url", &pdnsURL).
		str("--certmate-url", &cmURL).
		str("--certmate-account", &cmAccount).
		str("--certmate-dns", &cmDNS).
		str("--cert-out", &certOut).
		str("--ca", &ca).
		str("--origin-ca", &originCA).
		parse(args) {
		return exitUsage
	}

	// PowerDNS/CertMate secrets come from the environment only, never argv, like
	// every other backend, so they never leak via ps / /proc / shell history.
	cmToken = os.Getenv("CERTMATE_TOKEN")

	// DNS backend selection, resolved through the one registry `prepare` also
	// uses. Credential loading, presence checking and construction live beside
	// each provider in internal/dnstarget; this used to be eight providers'
	// worth of inline environment reading and validation, and it is most of why
	// this function measured cyclomatic complexity 131.
	dnsT, ok := dnstarget.Lookup(dnsTarget)
	if !ok {
		fmt.Fprintf(os.Stderr, "%v\n", dnstarget.UnknownError("provision", dnsTarget))
		return 2
	}
	if dnsT.Retired != "" {
		fmt.Fprintf(os.Stderr, "flareover provision: --dns %s is no longer supported: %s\n", dnsT.Key, dnsT.Retired)
		return 2
	}
	// An explicit --dns naming a generate-only backend is a real request the
	// tool cannot honour; say so, rather than reporting it as unknown.
	if dnsTarget != "" && dnsT.GenerateOnly() {
		fmt.Fprintf(os.Stderr, "flareover provision: --dns %s is generate-only (%s has no mapped record API).\n"+
			"  Run `flareover prepare --dns %s --out <dir>` and apply the emitted script yourself.\n",
			dnsT.Key, dnsT.Label, dnsT.Key)
		return 2
	}

	wantDNS := dnsTarget != "" || pdnsURL != ""
	if snapPath == "" || (!wantDNS && cmURL == "") {
		fmt.Fprintf(os.Stderr, "flareover provision: need --snapshot and at least one of --pdns-url / --certmate-url / --dns %s\n",
			strings.Join(dnstarget.Keys(), "|"))
		return 2
	}
	if !dnsT.Sovereign {
		// Honest tier: never let a US-operated target pass as sovereign.
		fmt.Fprintf(os.Stderr, "flareover provision: NOTE: %s. For EU sovereignty: --dns scaleway|ovh|gandi|leaseweb (or bunny via `prepare --dns bunny` + apply.sh).\n", dnsT.Label)
	}

	if ca == "" {
		ca = "letsencrypt"
	}
	snap, err := loadSnapshot(snapPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover provision: %v\n", err)
		return 1
	}
	decisions, err := loadDecisions(decisionsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover provision: %v\n", err)
		return 1
	}
	if err := checkEdgeIP("provision", edgeIP); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitUsage
	}
	if err := checkEdgeIP6("provision", edgeIP6); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitUsage
	}
	ca = strings.ToLower(strings.TrimSpace(ca))
	if err := checkCA("provision", ca); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitUsage
	}
	warnPlaintextTarget("provision", "--pdns-url", pdnsURL)
	warnPlaintextTarget("provision", "--certmate-url", cmURL)
	provRep := classify.Classify(snap)
	if code := checkDecisions("provision", decisions, provRep); code != 0 {
		return code
	}
	if code := refuseOpenAsks("provision", decisions, provRep); code != 0 {
		return code
	}
	built, err := plan.Build(snap, plan.Options{Decisions: decisions, CA: ca, OriginCA: originCA, EdgeIP: edgeIP, EdgeIP6: edgeIP6})
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover provision: %v\n", err)
		return buildExit(err)
	}
	noteIPv4Only("provision", built, edgeIP6)

	pr := render.NewProgress(os.Stdout, []string{"DNS zone", "Certificates (DNS-01)"},
		render.Enabled(os.Stdout), render.IsTTY(os.Stdout))
	ctx := rootCtx
	var dsRecords []string

	// DNS zone. One path for every backend: the registry hands back a
	// provisioner or an error naming exactly what is missing, and the optional
	// interfaces cover what only some backends can do.
	pr.Start(0)
	if !wantDNS {
		pr.Done(0, fmt.Sprintf("skipped (no --pdns-url / --dns %s)", strings.Join(dnstarget.Keys(), "|")))
	} else {
		dp, err := dnsT.NewProvisioner(dnstarget.Opts{PDNSURL: pdnsURL, Nameservers: splitCSV(nsList)})
		if err != nil {
			pr.Fail(0, fmt.Sprintf("--dns %s: %v", dnsT.Key, err))
			return 2
		}
		if err := dp.Provision(ctx, built.DNS); err != nil {
			// The error names the rrset it failed on; what the operator asks
			// next is how much of the zone preceded it and whether re-running
			// is safe. The first half we cannot answer without a per-backend
			// transcript; the second we can, because the backend's write
			// semantics are known.
			msg := err.Error()
			if dnsT.Idempotent {
				msg += fmt.Sprintf(" — records before it may already be applied; re-running `provision --dns %s` is safe (this backend upserts)", dnsT.Key)
			} else {
				msg += fmt.Sprintf(" — records before it may already be applied; %s replaces by delete-then-create, so a re-run briefly removes records that are already correct", dnsT.Label)
			}
			pr.Fail(0, msg)
			return 1
		}
		detail := fmt.Sprintf("%d records (%s)", len(built.DNS.Records), dnsT.Label)
		if l, ok := dp.(dnstarget.NameserverLister); ok {
			if ns, err := l.Nameservers(ctx, built.DNS.Name); err == nil && len(ns) > 0 {
				detail += " · delegate NS at registrar: " + strings.Join(ns, ", ")
			}
		}
		if built.DNS.DNSSEC {
			if e, ok := dp.(dnstarget.DNSSECEnabler); ok {
				ds, err := e.EnableDNSSEC(ctx, built.DNS.Name)
				if err != nil {
					// The records are in place but the zone is not signed: the DS
					// at the registrar, if any, would make it fail validation.
					pr.Fail(0, fmt.Sprintf("DNSSEC: %v", err))
					return 1
				}
				dsRecords = ds
				detail += fmt.Sprintf(", DNSSEC signed (%d DS)", len(ds))
			} else if dnsT.DNSSECNote != "" {
				detail += " · DNSSEC: " + dnsT.DNSSECNote
			}
		}
		pr.Done(0, detail)
		// D7: records are never deleted. Name the ones the plan no longer has,
		// or say that this backend cannot list them.
		if l, ok := dp.(dnstarget.StaleLister); ok {
			stale, err := l.StaleRRSets(ctx, built.DNS)
			switch {
			case err != nil:
				fmt.Fprintf(os.Stderr, "  ! could not list the live zone to find records the snapshot no longer has: %v\n", err)
			case len(stale) > 0:
				fmt.Fprintf(os.Stderr, "  ! %d rrset(s) in the live zone are not in the snapshot; provision never deletes, so they still answer. Remove them by hand if they are gone at the source:\n", len(stale))
				for _, s := range stale {
					fmt.Fprintf(os.Stderr, "      %s\n", s)
				}
			}
		} else {
			fmt.Fprintf(os.Stderr, "  · %s: provision never deletes records, and this backend cannot list them: check by hand for records removed from the snapshot\n", dnsT.Label)
		}
	}

	// CertMate
	pr.Start(1)
	if cmURL == "" {
		pr.Done(1, "skipped (no --certmate-url)")
	} else {
		reqs := certmate.PlanCerts(built, ca, cmAccount, cmDNS)
		c := certmate.NewClient(cmURL, cmToken)
		for _, rq := range reqs {
			if err := c.Issue(ctx, rq); err != nil {
				pr.Fail(1, fmt.Sprintf("%s: %v", rq.Domain, err))
				return 1
			}
			// --cert-out delivers the material in the layout the Caddyfile
			// reads, for an edge that does not share CertMate's volume.
			if certOut != "" {
				m, err := c.Download(ctx, rq.Domain)
				if err == nil {
					err = certmate.WriteMaterial(certOut, rq.Domain, m)
				}
				if err != nil {
					pr.Fail(1, fmt.Sprintf("%s: download to %s: %v", rq.Domain, certOut, err))
					return 1
				}
			}
		}
		detail := fmt.Sprintf("%d certificate(s) issued via DNS-01 · CA %s", len(reqs), ca)
		if certOut != "" {
			detail += " · written to " + certOut + "/<name>/"
		}
		pr.Done(1, detail)
	}

	if len(dsRecords) > 0 {
		pr.PrintLine("")
		pr.PrintLine("  Publish these DS records at your registrar to complete DNSSEC:")
		for _, ds := range dsRecords {
			pr.PrintLine("    " + ds)
		}
	}
	return 0
}

// cmdGuard is the Failguards watchdog: it health-checks the migrated edge on an
// interval and, past a failure threshold, runs a trigger: typically the
// rollback (back to the source), or a flip to a warm standby (failover). The
// trigger is a shell command you supply, so the outward DNS write stays your
// explicit hook.
func cmdGuard(args []string) int {
	var url, onUnhealthy string
	expectStatus, fails := 200, 3
	interval := 30 * time.Second
	var once, logJSON, keepWatching bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--once":
			once = true
			continue
		case "--log-json":
			logJSON = true
			continue
		case "--keep-watching":
			keepWatching = true
			continue
		}
		if i+1 >= len(args) {
			fmt.Fprintf(os.Stderr, "flareover guard: %s needs a value\n", a)
			return 2
		}
		i++
		switch a {
		case "--url":
			url = args[i]
		case "--expect-status":
			// Parsed strictly. These used to go through fmt.Sscanf with the
			// error discarded, so `--expect-status 3O1` silently left the 200
			// default in place — and the guard then reported a healthy 301 site
			// as failing and ran the rollback trigger against it.
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 100 || n > 599 {
				fmt.Fprintf(os.Stderr, "flareover guard: --expect-status %q is not an HTTP status code (100-599)\n", args[i])
				return 2
			}
			expectStatus = n
		case "--interval":
			d, err := time.ParseDuration(args[i])
			if err != nil || d <= 0 {
				fmt.Fprintf(os.Stderr, "flareover guard: --interval %q is not a positive duration (e.g. 30s, 2m)\n", args[i])
				return 2
			}
			interval = d
		case "--fails":
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 1 {
				fmt.Fprintf(os.Stderr, "flareover guard: --fails %q is not a positive count\n", args[i])
				return 2
			}
			fails = n
		case "--on-unhealthy":
			onUnhealthy = args[i]
		default:
			fmt.Fprintf(os.Stderr, "flareover guard: unknown arg %q\n", a)
			return 2
		}
	}
	if url == "" {
		fmt.Fprintln(os.Stderr, "flareover guard: need --url <migrated-domain>; optional --on-unhealthy \"<rollback cmd>\", --interval, --fails, --once, --keep-watching, --log-json")
		return 2
	}

	color := render.Enabled(os.Stdout)
	green, red, dim, reset := "", "", "", ""
	if color {
		green, red, dim, reset = "\033[32m", "\033[31m", "\033[2m", "\033[0m"
	}
	// emit writes one record per event. This is the only long-running verb, and
	// the only one whose output a human is not watching: a redirected guard log
	// used to be a stream of `15:04:05 ✓ healthy` lines carrying no date and no
	// indication of what was being watched, so two guards for two zones were
	// indistinguishable and a watch spanning midnight had ambiguous timestamps.
	emit := func(ev string, s guard.Status, extra map[string]any) {
		if logJSON {
			rec := map[string]any{
				"time": s.At.Format(time.RFC3339), "event": ev, "url": url,
				"healthy": s.Healthy, "consecutive_fails": s.ConsecutiveFails, "threshold": fails,
			}
			if s.Reason != "" {
				rec["reason"] = s.Reason
			}
			for k, v := range extra {
				rec[k] = v
			}
			b, _ := json.Marshal(rec)
			fmt.Println(string(b))
			return
		}
		ts := s.At.Format(time.RFC3339)
		switch {
		case ev == "healthy":
			fmt.Printf("  %s%s%s %s✓ healthy%s %s%s%s\n", dim, ts, reset, green, reset, dim, url, reset)
		case ev == "unhealthy":
			fmt.Printf("  %s%s%s %s✗ %s%s %s(%d/%d · %s)%s\n", dim, ts, reset, red, s.Reason, reset, dim, s.ConsecutiveFails, fails, url, reset)
		default:
			fmt.Printf("  %s%s%s %s%s%s %s%s%s\n", dim, ts, reset, red, ev, reset, dim, url, reset)
		}
	}
	statusReport := func(s guard.Status) {
		if s.Healthy {
			emit("healthy", s, nil)
		} else {
			emit("unhealthy", s, nil)
		}
	}
	// Resolve the shell before the watch starts, not when the rollback fires.
	// `bash` was exec'd by name with no LookPath, in the one command whose whole
	// purpose is to run when things are already broken — so on Alpine, a
	// distroless image or a minimal Debian the guard would watch happily for
	// hours and only discover the missing shell at the moment the site was
	// already down. Every other external binary in this tree is resolved this
	// way first (internal/validate, internal/doctor).
	shell := ""
	if onUnhealthy != "" {
		for _, cand := range []string{"bash", "sh"} {
			if p, err := exec.LookPath(cand); err == nil {
				shell = p
				break
			}
		}
		if shell == "" {
			fmt.Fprintln(os.Stderr, "flareover guard: --on-unhealthy needs bash or sh on PATH")
			return exitUsage
		}
	}

	onFail := func(reason string) error {
		now := guard.Status{At: time.Now(), Reason: reason, ConsecutiveFails: fails}
		emit("threshold-reached", now, nil)
		if onUnhealthy == "" {
			emit("trigger-skipped", now, map[string]any{"note": "no --on-unhealthy set; alerting only"})
			return nil
		}
		// The command is NOT echoed. A rollback hook is exactly the kind of
		// one-liner that carries a token — a curl to a provider API, a webhook
		// URL with a key in the query string — and under --log-json this record
		// is shipped to a collector and retained, turning an exposure bounded
		// by the process table into one that persists in indexed storage. The
		// first token plus a length is enough to tell two hooks apart.
		emit("trigger-running", now, map[string]any{"command": hookLabel(onUnhealthy), "shell": shell})
		cmd := exec.Command(shell, "-c", onUnhealthy) // #nosec G204: the operator's own --on-unhealthy hook, by design
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		// Detach the trigger from this process's signal group. A Ctrl-C aimed at
		// the watchdog would otherwise also hit a rollback already in flight,
		// interrupting the very thing the guard exists to complete.
		detachProcessGroup(cmd)

		// Record how it ended. Without this the log showed the most
		// consequential action the tool takes starting and never said whether
		// it finished — and under --keep-watching nothing else ever would,
		// because the loop resets and carries on emitting health ticks.
		started := time.Now()
		err := cmd.Run()
		done := guard.Status{At: time.Now(), Reason: reason, ConsecutiveFails: fails}
		extra := map[string]any{"elapsed": time.Since(started).Round(time.Millisecond).String()}
		if err != nil {
			extra["error"] = err.Error()
			emit("trigger-failed", done, extra)
			return err
		}
		emit("trigger-completed", done, extra)
		return nil
	}

	// The watch ends for a reason, and the reason is worth recording: without a
	// closing record, a guard that stopped and a guard that is quietly healthy
	// produce the same (absent) output in a log nobody is tailing.
	end := func(ev string, extra map[string]any) {
		emit(ev, guard.Status{At: time.Now(), Healthy: true}, extra)
	}

	triggered, err := guard.Watch(rootCtx, guard.HTTPCheck(url, expectStatus), guard.Options{
		Interval: interval, FailThreshold: fails, OnUnhealthy: onFail, Report: statusReport,
		Once: once, KeepWatching: keepWatching,
	})
	if err != nil {
		end("watch-ended", map[string]any{"error": err.Error()})
		fmt.Fprintf(os.Stderr, "flareover guard: %v\n", err)
		return 1
	}
	if triggered {
		end("watch-ended", map[string]any{"note": "guard fired: rollback/failover triggered"})
		return exitGuard
	}
	end("watch-ended", map[string]any{"note": "watch completed"})
	return 0
}

func cmdPrepare(args []string) int {
	var path, decisionsPath, edgeIP, edgeIP6, ca, originCA, stackID, dnsTarget, outDir, blocklists, egressAllow, edgeProvider string
	var meshEdges []string
	var egressDeny, egressSSLBump, doValidate, rotateMeshKeys bool
	if !newFlagSet("prepare").
		arg(&path).
		str("--decisions", &decisionsPath).
		str("--edge-ip", &edgeIP).
		str("--edge-ip6", &edgeIP6).
		str("--ca", &ca).
		str("--origin-ca", &originCA).
		str("--stack", &stackID).
		str("--dns", &dnsTarget).
		str("--out", &outDir).
		str("--blocklists", &blocklists).
		str("--egress-allow", &egressAllow).
		str("--edge-provider", &edgeProvider).
		list("--mesh-edge", &meshEdges).
		bool_("--egress-deny", &egressDeny).
		bool_("--egress-ssl-bump", &egressSSLBump).
		bool_("--validate", &doValidate).
		bool_("--rotate-mesh-keys", &rotateMeshKeys).
		parse(args) {
		return exitUsage
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "flareover prepare: need a snapshot JSON path")
		return 2
	}

	snap, err := loadSnapshot(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
		return 1
	}
	decisions, err := loadDecisions(decisionsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
		return 1
	}
	if err := checkEdgeIP("prepare", edgeIP); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitUsage
	}
	if err := checkEdgeIP6("prepare", edgeIP6); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitUsage
	}
	ca = strings.ToLower(strings.TrimSpace(ca))
	if err := checkCA("prepare", ca); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitUsage
	}
	profile, err := stack.Profile(stackID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
		return 2
	}
	// The DNS target is orthogonal to the proxy profile. Resolved through the
	// one registry `provision` also uses, so the two verbs cannot advertise
	// different vocabularies — which is how `--dns bunny` came to be accepted
	// here and rejected there.
	dnsT, ok := dnstarget.Lookup(dnsTarget)
	if !ok {
		fmt.Fprintf(os.Stderr, "%v\n", dnstarget.UnknownError("prepare", dnsTarget))
		return 2
	}
	if dnsT.Retired != "" {
		fmt.Fprintf(os.Stderr, "flareover prepare: --dns %s is no longer supported: %s\n", dnsT.Key, dnsT.Retired)
		return 2
	}
	profile.DNS = dnsT.Generator

	var egAllow []string
	if blocklists != "" {
		// Deprecated: the domain feed only matched the Host header (meaningless
		// for inbound traffic) and is larger than SPM's import cap; the IP feed
		// is not published. Accepted so existing scripts keep running.
		fmt.Fprintln(os.Stderr, "flareover prepare: --blocklists is deprecated and ignored: the feeds did not block inbound traffic (see CHANGELOG).")
	}
	if egressAllow != "" {
		for _, e := range strings.Split(egressAllow, ",") {
			e = strings.TrimSpace(e)
			if err := spm.ValidEgressEntry(e); err != nil {
				fmt.Fprintf(os.Stderr, "flareover prepare: --egress-allow %v\n", err)
				return exitUsage
			}
			egAllow = append(egAllow, e)
		}
	}
	// Classify before generating: the report drives both the MIGRATION.md
	// runbook and the MANUAL summary printed at the end, and computing it once
	// keeps the two from disagreeing.
	rep := classify.Classify(snap)
	if code := checkDecisions("prepare", decisions, rep); code != 0 {
		return code
	}
	built, err := plan.Build(snap, plan.Options{
		EdgeIP: edgeIP, EdgeIP6: edgeIP6, CA: ca, OriginCA: originCA, Decisions: decisions,
		EgressDeny: egressDeny, EgressAllow: egAllow, EgressSSLBump: egressSSLBump,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
		return buildExit(err)
	}
	noteIPv4Only("prepare", built, edgeIP6)
	arts, err := profile.Generate(built)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
		return 1
	}
	if built.Egress != nil {
		arts = append(arts, spm.Generate(*built.Egress)...)
	}
	if len(meshEdges) > 0 {
		var edges []mesh.Edge
		for _, spec := range meshEdges {
			name, endpoint := "", spec
			if i := strings.Index(spec, "="); i >= 0 {
				name, endpoint = spec[:i], spec[i+1:]
			}
			edges = append(edges, mesh.Edge{Name: name, Endpoint: endpoint})
		}
		// Reuse the keys already on disk unless rotation was asked for. Without
		// this, every re-run mints keys no deployed peer recognises and the
		// atomic write replaces the only copy of the working ones.
		var meshKeys map[string]string
		if outDir != "" && !rotateMeshKeys {
			meshKeys, err = mesh.LoadKeys(outDir)
			if err != nil {
				fmt.Fprintf(os.Stderr, "flareover prepare: reading existing mesh keys: %v\n", err)
				return 1
			}
			if len(meshKeys) > 0 {
				fmt.Fprintf(os.Stderr, "  mesh: reusing %d existing key(s) from %s/mesh (use --rotate-mesh-keys to replace them)\n",
					len(meshKeys), outDir)
			}
		}
		if rotateMeshKeys {
			fmt.Fprintln(os.Stderr, "  mesh: --rotate-mesh-keys: generating NEW keys; redeploy every edge AND the origin together")
		}
		meshArts, err := mesh.GenerateWireGuard(mesh.Config{Edges: edges, Keys: meshKeys})
		if err != nil {
			fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
			return 1
		}
		arts = append(arts, meshArts...)
	}

	// Optional: emit a cloud-init per edge that boots the node from the artifacts
	// above, stamped with the chosen provider's sovereignty tier.
	if edgeProvider != "" {
		prov, ok := provider.Lookup(edgeProvider)
		if !ok {
			fmt.Fprintf(os.Stderr, "flareover prepare: unknown --edge-provider %q (see `flareover providers`)\n", edgeProvider)
			return 2
		}
		if len(meshEdges) == 0 {
			fmt.Fprintln(os.Stderr, "flareover prepare: --edge-provider needs at least one --mesh-edge (the edge's WireGuard config)")
			return 2
		}
		ciArts, err := edgeCloudInits(arts, prov)
		if err != nil {
			fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
			return 1
		}
		arts = append(arts, ciArts...)
	}

	if doValidate {
		if code := validateArtifacts(arts); code != 0 {
			return code
		}
	}

	fmt.Fprintf(os.Stderr, "flareover prepare (%s [%s]): %d records, %d sites, %d WAF rules → %d artifacts\n",
		built.Zone, profile.ID, len(built.DNS.Records), len(built.Sites), len(built.WAF.CustomRules), len(arts))

	if outDir == "" {
		// Preview mode: print each artifact with its note.
		for _, a := range arts {
			fmt.Printf("\n===== %s =====\n", a.Path)
			if a.Note != "" {
				fmt.Printf("# note: %s\n", a.Note)
			}
			if _, err := os.Stdout.Write(a.Content); err != nil {
				fmt.Fprintf(os.Stderr, "flareover prepare: writing to stdout: %v\n", err)
				return 1
			}
		}
		return verdictExit(rep, decisions, "prepare")
	}
	// The runbook is part of the artifact set, not an afterthought: adding it
	// here means every file this command produces goes through one atomic,
	// path-contained writer instead of a second bare WriteFile at the end.
	paths := make([]string, len(arts))
	for i, a := range arts {
		paths[i] = a.Path
	}
	arts = append(arts, target.Artifact{
		Path:    "MIGRATION.md",
		Content: runbook.Generate(rep, built, paths, decisions),
		Mode:    0o644,
		Note:    "runbook + manual/ask items + cutover steps",
	})
	if err := writeArtifacts(outDir, arts); err != nil {
		fmt.Fprintf(os.Stderr, "flareover prepare: %v\n", err)
		return 1
	}

	// The artifacts are written either way (they are the AUTO plus answered-ASK
	// surface and they are correct), but the exit code has to say that this
	// migration is not complete.
	return verdictExit(rep, decisions, "prepare")
}

// verdictExit is the gate prepare and storage end on. A MANUAL item is a
// control the generated stack does not reproduce: exit 10, listed. An ASK
// with no answer in --decisions was generated from its default: exit 11,
// listed with its question id. An ASK that was answered is settled and does
// not hold the exit code up.
func verdictExit(rep report.Report, decisions map[string]string, phase string) int {
	manual := rep.Counts()[report.Manual] > 0
	if manual {
		printManual(rep, phase)
	}
	// Printed with the MANUAL list too: an unanswered origin drops the host's
	// site and DNS record, and exit 10 alone did not say so.
	open := rep.Unanswered(decisions)
	if len(open) > 0 {
		fmt.Fprintf(os.Stderr, "\nflareover %s: %d ASK item(s) have no answer in --decisions; the plan used each default, and generated nothing for a question without one:\n", phase, len(open))
		printOpenAsks(open)
	}
	switch {
	case manual:
		return exitManual
	case len(open) > 0:
		return exitAsk
	}
	return 0
}

// printOpenAsks lists unanswered questions with their default, and says what
// a question without one costs.
func printOpenAsks(open []report.Finding) {
	for _, f := range open {
		id, def := "(no question)", "no default"
		if f.Question != nil {
			id = f.Question.ID
			switch {
			case f.Question.Default != "":
				def = fmt.Sprintf("default %q", f.Question.Default)
			case strings.HasPrefix(id, "origin:"):
				def = "no default: unanswered, the host gets no site and no DNS record, so it stops resolving at cutover"
			}
		}
		fmt.Fprintf(os.Stderr, "  ? %-14s %s\n     %s (%s)\n", f.Kind, f.Name, id, def)
	}
}

// refuseOpenAsks stops a verb that writes live state or gates the cutover
// while an ASK has no answer, before anything is written: provision used to
// publish a zone without the records of every host whose origin was
// unanswered, and report success.
func refuseOpenAsks(verb string, decisions map[string]string, rep report.Report) int {
	open := rep.Unanswered(decisions)
	if len(open) == 0 {
		return 0
	}
	fmt.Fprintf(os.Stderr, "flareover %s: %d ASK item(s) have no answer in --decisions; nothing was done. Answer them (flareover resolve) and re-run:\n", verb, len(open))
	printOpenAsks(open)
	return exitAsk
}

// printManual lists the MANUAL findings on stderr so the operator sees what the
// generated stack does not cover, without having to re-run `assess`.
func printManual(rep report.Report, phase string) {
	var manual []report.Finding
	for _, f := range rep.Sorted() {
		if f.Verdict == report.Manual {
			manual = append(manual, f)
		}
	}
	fmt.Fprintf(os.Stderr, "\nflareover %s: %d MANUAL item(s) are NOT covered by the generated stack:\n", phase, len(manual))
	for _, f := range manual {
		fmt.Fprintf(os.Stderr, "  ✋ %-14s %s\n     %s\n", f.Kind, f.Name, f.Rationale)
	}
}

// writeArtifacts writes a generated set under outDir. Every path is checked for
// containment before it is joined (an Artifact.Path carries snapshot-derived
// values, and filepath.Join cleans "../" rather than refusing it), and every
// file is written atomically so an interruption cannot leave a truncated
// Caddyfile or zone file that still parses.
func writeArtifacts(outDir string, arts []target.Artifact) error {
	for _, a := range arts {
		dst, err := safeio.SecureJoin(outDir, a.Path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := safeio.WriteFile(dst, a.Content, os.FileMode(a.Mode)); err != nil {
			return err
		}
		if a.Note != "" {
			fmt.Fprintf(os.Stderr, "  %s: %s\n", a.Path, a.Note)
		} else {
			fmt.Fprintf(os.Stderr, "  %s\n", a.Path)
		}
	}
	return nil
}

// edgeCloudInits builds one cloud-init per edge from the already-generated
// Caddyfile + that edge's WireGuard config, so a node boots fully configured.
// Each edge's provider is resolved from its own name when that name is a known
// provider key (so an HA front spread across providers is stamped correctly);
// otherwise it falls back to fallback (the --edge-provider default).
func edgeCloudInits(arts []target.Artifact, fallback provider.Provider) ([]target.Artifact, error) {
	var caddyfile []byte
	waf := map[string][]byte{}
	for _, a := range arts {
		switch {
		case strings.HasSuffix(a.Path, "Caddyfile"):
			caddyfile = a.Content
		case strings.HasPrefix(a.Path, "caddy-waf/"):
			waf[strings.TrimPrefix(a.Path, "caddy-waf/")] = a.Content
		}
	}
	if caddyfile == nil {
		return nil, fmt.Errorf("--edge-provider: no Caddyfile in the generated artifacts")
	}
	var out []target.Artifact
	for _, a := range arts {
		if !strings.HasPrefix(a.Path, "mesh/") || !strings.HasSuffix(a.Path, ".wg0.conf") {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(a.Path, "mesh/"), ".wg0.conf")
		if name == "origin" {
			continue
		}
		prov := fallback
		if p, ok := provider.Lookup(name); ok {
			prov = p // the edge is named after its provider → stamp it correctly
		}
		dst := "edge/cloud-init.yaml"
		if name != "edge" {
			dst = "edge/cloud-init-" + name + ".yaml"
		}
		out = append(out, target.Artifact{
			Path:    dst,
			Content: provider.EdgeCloudInit(prov, caddyfile, a.Content, waf),
			Mode:    0o600,
			Note:    fmt.Sprintf("cloud-init for edge %q on %s (%s): paste as instance user-data", name, prov.Name, prov.Exposure),
		})
		// API-driven providers also get a create script that boots the edge from
		// that cloud-init (the operator runs it: a paid server is never spun up
		// silently).
		ciBase := strings.TrimPrefix(dst, "edge/")
		emitCreate := func(suffix string, content []byte, where string) {
			script := "edge/create." + suffix + ".sh"
			if name != "edge" {
				script = "edge/create-" + name + "." + suffix + ".sh"
			}
			out = append(out, target.Artifact{
				Path:    script,
				Content: content,
				Mode:    0o755,
				Note:    fmt.Sprintf("create edge %q on %s from its cloud-init (paid server: review first)", name, where),
			})
		}
		switch prov.Key {
		case "scaleway":
			emitCreate("scaleway", provider.ScalewayInstanceScript(name, ciBase), "Scaleway Instances")
		case "ovh":
			emitCreate("ovh", provider.OVHInstanceScript(name, ciBase), "OVHcloud Public Cloud")
		}
	}
	return out, nil
}

// validateArtifacts proves the generated Caddyfile and PowerDNS zone actually
// parse. A broken artifact returns non-zero so a caller can gate on it; a check
// that could not run (no caddy on PATH) is reported as skipped, not a failure.
func validateArtifacts(arts []target.Artifact) int {
	failed := false
	for _, a := range arts {
		switch {
		case strings.HasSuffix(a.Path, "Caddyfile"):
			r := validate.Caddyfile(a.Content)
			switch {
			case r.Skipped():
				fmt.Fprintf(os.Stderr, "  validate %s: skipped: %s\n", a.Path, r.Detail)
			case r.OK:
				fmt.Fprintf(os.Stderr, "  validate %s: OK (%s): %s\n", a.Path, r.Ran, r.Detail)
			default:
				fmt.Fprintf(os.Stderr, "  validate %s: FAILED (%s):\n%s\n", a.Path, r.Ran, r.Detail)
				failed = true
			}
		case strings.HasSuffix(a.Path, ".zone"):
			if ok, problems := validate.Zone(a.Content); ok {
				fmt.Fprintf(os.Stderr, "  validate %s: OK (zone structure)\n", a.Path)
			} else {
				fmt.Fprintf(os.Stderr, "  validate %s: FAILED (zone structure):\n", a.Path)
				for _, p := range problems {
					fmt.Fprintf(os.Stderr, "      %s\n", p)
				}
				failed = true
			}
		}
	}
	if failed {
		fmt.Fprintln(os.Stderr, "flareover prepare: generated artifacts did not validate")
		return 1
	}
	return 0
}

// cmdDoctor runs the read-only pre-flight and prints a GO/NO-GO. Exit code is 0
// only when no check FAILED, so a provisioning script can gate on it.
func cmdDoctor(args []string) int {
	var o doctor.Options
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--check-caddy" {
			o.CheckCaddy = true
			continue
		}
		if a == "--pdns-key" || a == "--certmate-token" {
			fmt.Fprintf(os.Stderr, "flareover doctor: %s is no longer accepted (it exposes the secret on argv). Set PDNS_API_KEY / CERTMATE_TOKEN in the environment instead\n", a)
			return 2
		}
		if i+1 >= len(args) {
			fmt.Fprintf(os.Stderr, "flareover doctor: %s needs a value\n", a)
			return 2
		}
		i++
		switch a {
		case "--pdns-url":
			o.PDNSURL = args[i]
		case "--certmate-url":
			o.CertMateURL = args[i]
		case "--minio-endpoint":
			o.MinIOEndpoint = args[i]
		case "--spm-url":
			o.SPMURL = args[i]
		case "--certmate-dns":
			o.CertMateDNS = args[i]
		case "--certmate-account":
			o.CertMateAccount = args[i]
		case "--ca":
			o.CA = strings.ToLower(strings.TrimSpace(args[i]))
			if err := checkCA("doctor", o.CA); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return exitUsage
			}
		default:
			fmt.Fprintf(os.Stderr, "flareover doctor: unknown flag %q\n", a)
			return 2
		}
	}
	// Secrets come from the environment only, never argv.
	o.PDNSKey = os.Getenv("PDNS_API_KEY")
	o.CertMateToken = os.Getenv("CERTMATE_TOKEN")
	o.SPMToken = os.Getenv("SPM_TOKEN")

	// doctor is the pre-flight: it probes these URLs before provisioning does,
	// so it is the right place to say that a credential is about to cross the
	// network in cleartext.
	warnPlaintextTarget("doctor", "--pdns-url", o.PDNSURL)
	warnPlaintextTarget("doctor", "--certmate-url", o.CertMateURL)
	warnPlaintextTarget("doctor", "--spm-url", o.SPMURL)

	checks := doctor.Run(rootCtx, o)
	fmt.Print(render.Doctor(checks, render.Enabled(os.Stdout)))
	if len(checks) == 0 {
		return 2 // nothing to check → not a pass
	}
	if !doctor.GoNoGo(checks) {
		return 1
	}
	return 0
}

// cmdProviders prints the honest edge-node catalogue: EU-sovereign operators
// first, then EU-region hyperscalers with their jurisdiction exposure stated. It
// never blurs residency into sovereignty.
func cmdProviders(args []string) int {
	color := render.Enabled(os.Stdout)
	green, yellow, dim, reset := "", "", "", ""
	if color {
		green, yellow, dim, reset = "\033[32m", "\033[33m", "\033[2m", "\033[0m"
	}
	row := func(p provider.Provider) {
		fmt.Printf("  %-14s %-38s %s%s%s\n", p.Key, p.Name, dim, p.Residency, reset)
		fmt.Printf("  %-14s %s%s%s\n", "", dim, p.Exposure, reset)
	}
	fmt.Printf("%sEU-sovereign (EU-owned operator, EU jurisdiction only):%s\n", green, reset)
	for _, p := range provider.Sovereign() {
		row(p)
	}
	fmt.Printf("\n%sEU residency, US operator: pragmatic, but NOT sovereign (US CLOUD Act reach):%s\n", yellow, reset)
	for _, p := range provider.ResidencyOnly() {
		row(p)
	}
	fmt.Printf("\n%sUse a key with `flareover prepare --edge-provider <key>` to emit its edge cloud-init.%s\n", dim, reset)
	fmt.Printf("%sCorporate-jurisdiction info to inform a choice, not legal advice.%s\n", dim, reset)
	return 0
}

func loadDecisions(path string) (map[string]string, error) {
	if path == "" {
		return map[string]string{}, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parsing decisions %s: %w", path, err)
	}
	return m, nil
}

// hookLabel identifies a rollback hook without reproducing it. The first word
// is the program being run, which is what distinguishes one hook from another
// in a log; the length disambiguates two invocations of the same program.
func hookLabel(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return ""
	}
	return fmt.Sprintf("%s (%d bytes)", f[0], len(cmd))
}

// --- shared flag parsing ----------------------------------------------------

// flagSet is a small argument parser for the phase verbs.
//
// Every verb repeated the same nested switch: a list of the flags that take a
// value, a bounds check for the missing-value case, then a second switch
// assigning each one. That is most of why cmdPrepare measured CCN 55 and
// cmdStorage 51 — the parsing, not the orchestration — and it meant the same
// off-by-one had to be got right once per verb. Declaring the flags as a table
// leaves each verb with its orchestration and one call.
//
// Behaviour is deliberately identical to what it replaces: an unknown flag and
// a flag missing its value both print `flareover <verb>: …` and exit 2, and the
// first non-flag argument becomes the positional if the verb takes one.
type flagSet struct {
	verb  string
	strs  map[string]*string
	bools map[string]*bool
	lists map[string]*[]string
	// positional receives the first bare argument (a snapshot path, usually).
	// Nil for verbs that take none.
	positional *string
}

func newFlagSet(verb string) *flagSet {
	return &flagSet{
		verb:  verb,
		strs:  map[string]*string{},
		bools: map[string]*bool{},
		lists: map[string]*[]string{},
	}
}

func (f *flagSet) str(name string, into *string) *flagSet    { f.strs[name] = into; return f }
func (f *flagSet) bool_(name string, into *bool) *flagSet    { f.bools[name] = into; return f }
func (f *flagSet) list(name string, into *[]string) *flagSet { f.lists[name] = into; return f }
func (f *flagSet) arg(into *string) *flagSet                 { f.positional = into; return f }

// parse returns false when it has already reported a usage error; the caller
// then returns exitUsage.
func (f *flagSet) parse(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if p, ok := f.bools[a]; ok {
			*p = true
			continue
		}
		_, wantsStr := f.strs[a]
		_, wantsList := f.lists[a]
		if wantsStr || wantsList {
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "flareover %s: %s needs a value\n", f.verb, a)
				return false
			}
			i++
			if wantsStr {
				*f.strs[a] = args[i]
			} else {
				*f.lists[a] = append(*f.lists[a], args[i])
			}
			continue
		}
		if len(a) > 0 && a[0] == '-' {
			fmt.Fprintf(os.Stderr, "flareover %s: unknown flag %q\n", f.verb, a)
			return false
		}
		if f.positional != nil {
			*f.positional = a
			continue
		}
		fmt.Fprintf(os.Stderr, "flareover %s: unexpected argument %q\n", f.verb, a)
		return false
	}
	return true
}

// took renders an elapsed duration at a resolution an operator cares about.
func took(start time.Time) string {
	d := time.Since(start)
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

// knownCAs is the set --ca documents. The value travels into ir.Site.TLS.CA
// and is posted to CertMate as ca_provider, so an unchecked typo fails at
// issuance time — the point furthest from the mistake and hardest to attribute
// to it — for a flag whose usage text already names its two values.
var knownCAs = map[string]bool{"": true, "letsencrypt": true, "actalis": true}

// buildExit is the exit code for a plan.Build error: a CA that cannot issue
// the plan's certificates is a flag the operator chose (2); anything else is
// a runtime error (1).
func buildExit(err error) int {
	if errors.Is(err, plan.ErrCANoWildcard) {
		return exitUsage
	}
	return 1
}

func checkCA(verb, v string) error {
	if !knownCAs[strings.ToLower(strings.TrimSpace(v))] {
		return fmt.Errorf("flareover %s: --ca %q is not a known CA (letsencrypt | actalis)", verb, v)
	}
	return nil
}

// warnPlaintextTarget reports a target URL that will carry a credential in
// cleartext.
//
// powerdns.Provisioner sets X-API-Key and certmate.Client sets Authorization on
// a request built from this value, and nothing examined it: `--pdns-url
// http://pdns.internal:8081` puts the key that controls the zone's
// authoritative DNS on the wire in plaintext. The documented examples are all
// http://localhost, which is safe on the shipped single-host topology and is
// exactly what makes the pattern easy to carry to a remote host without
// noticing. A warning rather than a refusal keeps that workflow working while
// making the remote case a decision.
func warnPlaintextTarget(verb, flag, raw string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return
	}
	host := u.Hostname()
	if host == "localhost" || host == "" {
		return
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return
	}
	fmt.Fprintf(os.Stderr, "flareover %s: %s is plain http to a non-local host (%s); the credential will cross the network in cleartext\n",
		verb, flag, host)
}

// checkEdgeIP validates --edge-ip before it becomes the content of every
// de-proxied A record.
//
// opts.edge() returns the flag verbatim and plan.buildDNS writes it as
// `Type: "A", Content: opts.edge()`, while ir.Plan.Validate checks a record's
// Name and not its Content. So `--edge-ip 203.0.113` produced a zone file the
// operator was invited to review in git and then apply, with the blast radius
// of every migrated hostname, and the failure appearing at resolution time
// rather than at parse time.
// checkEdgeIP6 validates --edge-ip6, the content of every de-proxied AAAA.
func checkEdgeIP6(verb, v string) error {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	ip, err := netip.ParseAddr(v)
	if err != nil || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" {
		return fmt.Errorf("flareover %s: --edge-ip6 %q is not an IPv6 address", verb, v)
	}
	return nil
}

// noteIPv4Only says, when the edge has no IPv6, that the hosts it serves
// lose it: Cloudflare's proxy answers AAAA for proxied hosts (IPv6
// compatibility is on by default), and only an A to the edge is published.
func noteIPv4Only(verb string, p ir.Plan, edgeIP6 string) {
	if strings.TrimSpace(edgeIP6) != "" || len(p.Sites) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "flareover %s: NOTE: the %d proxied host(s) are published over IPv4 only (an A to the edge, no AAAA); behind Cloudflare they also answered over IPv6. Pass --edge-ip6 <the edge's IPv6> to keep it.\n", verb, len(p.Sites))
}

func checkEdgeIP(verb, v string) error {
	if strings.TrimSpace(v) == "" {
		return nil // optional: the plan emits EDGE_IP_PLACEHOLDER instead
	}
	ip := net.ParseIP(v)
	if ip == nil {
		return fmt.Errorf("flareover %s: --edge-ip %q is not an IP address", verb, v)
	}
	if ip.To4() == nil {
		return fmt.Errorf("flareover %s: --edge-ip %q is IPv6; --edge-ip takes the edge's IPv4 address, --edge-ip6 its IPv6", verb, v)
	}
	return nil
}

// checkDecisions refuses an answer that is not one of its question's options
// (exit 2), then warns about keys that match no question. The generators
// compare answers to the exact option strings, so "Yes" or " yes" would
// otherwise be read as a silent "no" (provision would leave the zone
// unsigned), and "HTTPS" for flexible-origin-scheme would stop at plan
// validation as "this is a bug". Questions whose options are
// a placeholder such as "<host:port>" take free text and are checked where
// the value is used.
func checkDecisions(verb string, decisions map[string]string, rep report.Report) int {
	bad := false
	for _, f := range rep.Sorted() {
		q := f.Question
		if q == nil || len(q.Options) == 0 || strings.HasPrefix(q.Options[0], "<") {
			continue
		}
		v, ok := decisions[q.ID]
		if !ok || strings.TrimSpace(v) == "" || slices.Contains(q.Options, v) {
			continue
		}
		fmt.Fprintf(os.Stderr, "flareover %s: decisions %q = %q is not one of: %s\n", verb, q.ID, v, strings.Join(q.Options, ", "))
		bad = true
	}
	if bad {
		return exitUsage
	}
	reportUnknownDecisions(verb, decisions, rep)
	return 0
}

// reportUnknownDecisions names answers that matched no question in this
// snapshot.
//
// Every consumer reads answers by lookup and an unanswered ASK is deliberately
// omitted rather than guessed, so a misspelled key and a question nobody
// answered are indistinguishable: the operator gets a smaller Caddyfile, the
// ASK still listed in the report, and nothing connecting the two.
func reportUnknownDecisions(verb string, decisions map[string]string, rep report.Report) {
	if len(decisions) == 0 {
		return
	}
	known := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.Question != nil {
			known[f.Question.ID] = true
		}
	}
	var unknown []string
	for k := range decisions {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		fmt.Fprintf(os.Stderr, "flareover %s: decisions key %q matches no question in this snapshot; ignored\n", verb, k)
	}
}

// loadBuckets reads an object-storage snapshot with the same three guards
// loadSnapshot applies to a zone snapshot.
//
// This used to be a bare json.Unmarshal twenty lines from a function that
// decodes strictly, checks a schema version and validates: an unknown field
// was ignored, so a typo'd key silently became a zero value and a file from
// another tool was accepted as far as it parsed, and nothing checked the bucket
// names that are interpolated into the generated `mc` and rclone commands an
// operator runs as shell.
func loadBuckets(path string) (objstore.Snapshot, error) {
	var snap objstore.Snapshot
	b, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return snap, fmt.Errorf("parsing buckets %s: %w", path, err)
	}
	if err := snap.CheckSchemaVersion(); err != nil {
		return snap, fmt.Errorf("%s: %w", path, err)
	}
	if err := snap.Validate(); err != nil {
		return snap, fmt.Errorf("%s: %w", path, err)
	}
	return snap, nil
}

func loadSnapshot(path string) (cf.Snapshot, error) {
	var snap cf.Snapshot
	b, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return snap, fmt.Errorf("parsing snapshot %s: %w", path, err)
	}
	if err := snap.CheckSchemaVersion(); err != nil {
		return snap, fmt.Errorf("%s: %w", path, err)
	}
	if err := snap.Validate(); err != nil {
		return snap, fmt.Errorf("%s: %w", path, err)
	}
	return snap, nil
}

// splitCSV parses a comma-separated flag value into trimmed, non-empty parts.
func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}
