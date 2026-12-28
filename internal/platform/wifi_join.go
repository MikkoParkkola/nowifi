// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"time"
)

// JoinWiFi joins an owned or authorized WiFi network using a recovered
// credential. SSID and password are passed as individual process arguments,
// never through a shell.
func JoinWiFi(iface, ssid, password string) error {
	if _, err := ValidateInterface(iface); err != nil {
		return fmt.Errorf("join WiFi: %w", err)
	}
	if ssid == "" {
		return fmt.Errorf("join WiFi: empty SSID")
	}

	name, args, err := joinWiFiCommand(runtime.GOOS, iface, ssid, password)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, name, args...).Run(); err != nil {
		return fmt.Errorf("join WiFi network %q: %w", ssid, err)
	}
	return nil
}

func joinWiFiCommand(goos, iface, ssid, password string) (string, []string, error) {
	switch goos {
	case "darwin":
		if password == "" {
			return "/usr/sbin/networksetup", []string{"-setairportnetwork", iface, ssid}, nil
		}
		return "/usr/sbin/networksetup", []string{"-setairportnetwork", iface, ssid, password}, nil
	case "linux":
		if password == "" {
			return "nmcli", []string{"device", "wifi", "connect", ssid, "ifname", iface}, nil
		}
		return "nmcli", []string{"device", "wifi", "connect", ssid, "password", password, "ifname", iface}, nil
	default:
		return "", nil, fmt.Errorf("join WiFi: unsupported operating system %s", goos)
	}
}
