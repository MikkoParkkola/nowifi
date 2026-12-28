//go:build !linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"fmt"
	"net"
	"runtime"
)

func sendAdditiveARPObservationOS(_ string, _ net.IP, _, _, _ net.HardwareAddr) error {
	return fmt.Errorf("additive ARP observation is not implemented on %s", runtime.GOOS)
}
