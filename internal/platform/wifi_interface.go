// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// DefaultWiFiInterface selects the system's wireless interface without making
// the caller know platform device names. An explicit --interface always wins.
func DefaultWiFiInterface() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if runtime.GOOS == "darwin" {
		output, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
		if err == nil {
			if iface := parseDarwinWiFiInterface(string(output)); iface != "" {
				return iface
			}
		}
		return "en0"
	}
	output, err := exec.CommandContext(ctx, "iw", "dev").Output()
	if err == nil {
		if iface := parseLinuxWiFiInterface(string(output)); iface != "" {
			return iface
		}
	}
	return "wlan0"
}

func parseDarwinWiFiInterface(output string) string {
	for _, block := range strings.Split(output, "\n\n") {
		if !strings.Contains(block, "Hardware Port: Wi-Fi") && !strings.Contains(block, "Hardware Port: AirPort") {
			continue
		}
		for _, line := range strings.Split(block, "\n") {
			if iface, ok := strings.CutPrefix(strings.TrimSpace(line), "Device: "); ok {
				if _, err := ValidateInterface(strings.TrimSpace(iface)); err == nil {
					return strings.TrimSpace(iface)
				}
			}
		}
	}
	return ""
}

func parseLinuxWiFiInterface(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if iface, ok := strings.CutPrefix(strings.TrimSpace(line), "Interface "); ok {
			if _, err := ValidateInterface(strings.TrimSpace(iface)); err == nil {
				return strings.TrimSpace(iface)
			}
		}
	}
	return ""
}
