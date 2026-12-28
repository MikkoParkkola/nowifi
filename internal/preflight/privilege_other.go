// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

//go:build !darwin && !linux

package preflight

func privileged() bool {
	return false
}
