// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import "os"

// LocalStatus reports installation artifacts without contacting launchd.
func LocalStatus() Status {
	paths := DefaultPaths()
	_, helperErr := os.Stat(paths.Helper)
	_, plistErr := os.Stat(paths.Plist)
	_, socketErr := os.Lstat(paths.Socket)
	status := Status{
		Installed: helperErr == nil && plistErr == nil,
		Running:   socketErr == nil,
	}
	if status.Installed || status.Running {
		status.Socket = paths.Socket
	}
	return status
}
