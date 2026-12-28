// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import "path/filepath"

const (
	// Label is the launchd service identifier for the privileged helper.
	Label = "com.nowifi.helper"
	// HelperName is the privileged executable shipped beside nowifi.
	HelperName = "nowifi-helper"
)

// Paths contains every filesystem location used by the helper. Keeping these
// fixed avoids turning client input into paths or executable names.
type Paths struct {
	Helper   string
	Plist    string
	Socket   string
	StateDir string
}

// DefaultPaths returns the root-owned macOS installation locations.
func DefaultPaths() Paths {
	return Paths{
		Helper:   "/usr/local/libexec/" + HelperName,
		Plist:    "/Library/LaunchDaemons/" + Label + ".plist",
		Socket:   "/var/run/nowifi/helper.sock",
		StateDir: "/var/db/nowifi",
	}
}

//nolint:unused // proxyState is used by the macOS privileged helper.
func (p Paths) proxyState() string { return filepath.Join(p.StateDir, "proxy-state.json") }
