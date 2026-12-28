// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package main

import (
	"context"
	"runtime/debug"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/cli"
	"github.com/MikkoParkkola/nowifi/internal/heartbeat"
)

// version is set via -ldflags at build time (`make build`). `go install`
// doesn't run the Makefile, so fall back to the module version recorded in
// the build info — that way go-installed binaries report the real release
// version instead of "dev".
var version = "dev"

func main() {
	version := resolveVersion()
	cli.SetVersion(version)
	// Daily anonymous heartbeat (released builds only; failure-open, opt-out
	// via DO_NOT_TRACK/NO_TELEMETRY/NOWIFI_NO_TELEMETRY). A released build
	// also reports which techniques ran and succeeded, as counts.
	heartbeat.Heartbeat(context.Background(), version)
	cli.Execute()
}

func resolveVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			// The module pseudo-version keeps its "v" prefix, but every
			// consumer (banners, `nowifi --version`, heartbeat) adds its own.
			return strings.TrimPrefix(v, "v")
		}
	}
	return version
}
