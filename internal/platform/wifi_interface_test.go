// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import "testing"

func TestParseWiFiInterfaces(t *testing.T) {
	darwin := `Hardware Port: Ethernet
Device: en7

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 00:00:00:00:00:00`
	if got := parseDarwinWiFiInterface(darwin); got != "en0" {
		t.Fatalf("darwin interface = %q, want en0", got)
	}
	if got := parseDarwinWiFiInterface("Hardware Port: Ethernet\nDevice: en7"); got != "" {
		t.Fatalf("ethernet selected as Wi-Fi: %q", got)
	}
	linux := "phy#0\n\tInterface wlan1\n\t\ttype managed\n"
	if got := parseLinuxWiFiInterface(linux); got != "wlan1" {
		t.Fatalf("linux interface = %q, want wlan1", got)
	}
	if got := parseLinuxWiFiInterface("Interface wlan0;id\n"); got != "" {
		t.Fatalf("invalid interface accepted: %q", got)
	}
}
