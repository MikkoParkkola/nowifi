//go:build !darwin && !linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"errors"
	"net"
)

func authorizePeer(net.Conn) error { return unsupportedPlatformError() }

func requireRootDirectory(string) error { return unsupportedPlatformError() }

func requireSecureSocket(string) error { return unsupportedPlatformError() }
