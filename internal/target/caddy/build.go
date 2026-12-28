// SPDX-FileCopyrightText: © 2026 Fabrizio Salmi
// SPDX-License-Identifier: AGPL-3.0-only

package caddy

import "fmt"

// The Caddy build the generated Caddyfile is written for. Every place that
// builds that binary (deploy/Dockerfile.caddy, the edge cloud-init, the
// conformance suite) uses these exact versions, so the edge that runs the
// config is the edge the config was tested against. A test keeps
// deploy/Dockerfile.caddy in step with them.
const (
	CaddyVersion    = "v2.11.9"
	CaddyWAFModule  = "github.com/fabriziosalmi/caddy-waf"
	CaddyWAFVersion = "v0.4.20"
	// SouinModule is the Caddy plugin's module path. "github.com/darkweak/souin/caddy"
	// does not exist: xcaddy fails with "does not contain package".
	SouinModule   = "github.com/darkweak/souin/plugins/caddy"
	SouinVersion  = "v1.7.10"
	XcaddyVersion = "v0.4.7"

	// GoVersion is the toolchain the edge downloads to run xcaddy; souin v1.7.10
	// needs go >= 1.27.1. The checksums are go.dev's published sha256 values.
	GoVersion     = "1.27.5"
	GoSHA256Amd64 = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
	GoSHA256Arm64 = "6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb"
)

// XcaddyBuildArgs is the argument list after `xcaddy build`.
func XcaddyBuildArgs() string {
	return fmt.Sprintf("%s --with %s@%s --with %s@%s", CaddyVersion, CaddyWAFModule, CaddyWAFVersion, SouinModule, SouinVersion)
}
