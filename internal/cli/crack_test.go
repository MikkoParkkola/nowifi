// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/crack"
)

func TestCrackOptionsDefaultPassiveAndConnect(t *testing.T) {
	originalActive, originalNoConnect := crackAllowActive, crackNoConnect
	defer func() {
		crackAllowActive, crackNoConnect = originalActive, originalNoConnect
	}()

	crackAllowActive, crackNoConnect = false, false
	opts := crackOptionsFromFlags()
	if opts.AllowActive {
		t.Error("default CLI options allow active operations")
	}
	if !opts.Connect {
		t.Error("default CLI options do not connect after password recovery")
	}

	crackAllowActive, crackNoConnect = true, true
	opts = crackOptionsFromFlags()
	if !opts.AllowActive {
		t.Error("--allow-active does not enable active operations")
	}
	if opts.Connect {
		t.Error("--no-connect still enables automatic connection")
	}
}

func TestWiFiTargetSelectionRequiresExplicitChoice(t *testing.T) {
	targets := []crack.WifiTarget{{SSID: "Cafe"}, {SSID: "OwnedNet"}}
	if got := parseWiFiTargetSelection("2", targets); got != "OwnedNet" {
		t.Fatalf("numeric selection = %q, want OwnedNet", got)
	}
	if got := parseWiFiTargetSelection("cafe", targets); got != "Cafe" {
		t.Fatalf("case-insensitive SSID selection = %q, want Cafe", got)
	}
	for _, answer := range []string{"", "0", "3", "unknown"} {
		if got := parseWiFiTargetSelection(answer, targets); got != "" {
			t.Fatalf("invalid selection %q = %q, want no target", answer, got)
		}
	}
	if !isOpenWiFi("Open") || isOpenWiFi("WPA2") {
		t.Fatal("open-network security classification is incorrect")
	}
}

func TestCrackActiveAndConnectFlagsDefaultSafe(t *testing.T) {
	for name, want := range map[string]string{"allow-active": "false", "no-connect": "false"} {
		flag := crackCmd.Flags().Lookup(name)
		if flag == nil {
			t.Fatalf("--%s flag is not registered", name)
		}
		if flag.DefValue != want {
			t.Errorf("--%s default = %q, want %q", name, flag.DefValue, want)
		}
	}
}
