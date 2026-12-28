//go:build darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"context"
	"reflect"
	"testing"
)

type commandCall struct {
	name string
	args []string
}

type fakeCommandRunner struct{ calls []commandCall }

func (f *fakeCommandRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, commandCall{name: name, args: append([]string(nil), args...)})
	return []byte("Hardware Port: Wi-Fi\nDevice: en0\n"), nil
}

func (f *fakeCommandRunner) Run(_ context.Context, name string, args ...string) error {
	f.calls = append(f.calls, commandCall{name: name, args: append([]string(nil), args...)})
	return nil
}

func TestRestoreNetworkUsesOnlyFixedCommandVectors(t *testing.T) {
	runner := &fakeCommandRunner{}
	ops := darwinNetworkOperations{
		paths: Paths{StateDir: t.TempDir(), Socket: t.TempDir() + "/helper.sock"},
		run:   runner,
	}
	if err := ops.RestoreNetwork(context.Background(), "en0"); err != nil {
		t.Fatalf("RestoreNetwork() failed: %v", err)
	}
	want := []commandCall{
		{name: "/usr/sbin/networksetup", args: []string{"-listallhardwareports"}},
		{name: "/usr/sbin/networksetup", args: []string{"-setsocksfirewallproxystate", "Wi-Fi", "off"}},
		{name: "/usr/bin/dscacheutil", args: []string{"-flushcache"}},
		{name: "/usr/bin/killall", args: []string{"-HUP", "mDNSResponder"}},
		{name: "/usr/sbin/networksetup", args: []string{"-setairportpower", "en0", "off"}},
		{name: "/usr/sbin/networksetup", args: []string{"-setairportpower", "en0", "on"}},
		{name: "/sbin/ipconfig", args: []string{"set", "en0", "DHCP"}},
	}
	if !reflect.DeepEqual(runner.calls, want) {
		t.Fatalf("commands = %#v, want %#v", runner.calls, want)
	}
}
