// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"reflect"
	"testing"
)

func TestJoinWiFiCommandUsesLiteralArgumentArrays(t *testing.T) {
	ssid := "Owned; $(not-a-command) * network"
	password := "p;a$$ word `literal`"
	tests := []struct {
		goos     string
		wantName string
		wantArgs []string
	}{
		{
			goos:     "darwin",
			wantName: "/usr/sbin/networksetup",
			wantArgs: []string{"-setairportnetwork", "en0", ssid, password},
		},
		{
			goos:     "linux",
			wantName: "nmcli",
			wantArgs: []string{"device", "wifi", "connect", ssid, "password", password, "ifname", "en0"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.goos, func(t *testing.T) {
			name, args, err := joinWiFiCommand(tc.goos, "en0", ssid, password)
			if err != nil {
				t.Fatalf("joinWiFiCommand: %v", err)
			}
			if name != tc.wantName {
				t.Errorf("command = %q, want %q", name, tc.wantName)
			}
			if !reflect.DeepEqual(args, tc.wantArgs) {
				t.Errorf("arguments changed or interpolated:\n got: %#v\nwant: %#v", args, tc.wantArgs)
			}
		})
	}
}

func TestJoinWiFiCommandOpenNetworkOmitsPassword(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		_, args, err := joinWiFiCommand(goos, "en0", "OwnedOpen", "")
		if err != nil {
			t.Fatalf("%s open join: %v", goos, err)
		}
		for _, arg := range args {
			if arg == "password" {
				t.Fatalf("%s open join unexpectedly supplies a password argument: %#v", goos, args)
			}
		}
	}
}

func TestJoinWiFiCommandUnsupportedOS(t *testing.T) {
	if _, _, err := joinWiFiCommand("plan9", "en0", "OwnedNet", "secret"); err == nil {
		t.Fatal("expected unsupported operating system error")
	}
}
