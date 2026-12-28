//go:build !darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import "context"

func InstallWithAdministrator(context.Context) error   { return unsupportedPlatformError() }
func UninstallWithAdministrator(context.Context) error { return unsupportedPlatformError() }
func InstallRoot(context.Context) error                { return unsupportedPlatformError() }
func UninstallRoot(context.Context) error              { return unsupportedPlatformError() }
