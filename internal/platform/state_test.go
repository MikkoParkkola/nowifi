// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"strings"
	"testing"
	"time"
)

func fakeStateCmd(t *testing.T, fn func(cmd string) (string, error)) *[]string {
	t.Helper()
	var calls []string
	orig := stateCmd
	stateCmd = func(_ time.Duration, args ...string) (string, error) {
		c := strings.Join(args, " ")
		calls = append(calls, c)
		return fn(c)
	}
	t.Cleanup(func() { stateCmd = orig })
	return &calls
}

func TestPickInterface(t *testing.T) {
	cands := []InterfaceCandidate{
		{Name: "eth0", Up: true, HasAddr: true},
		{Name: "wlan0", Wireless: true, Up: true, HasAddr: true},
	}
	if got := pickInterface(cands, "eth0", "x"); got != "wlan0" {
		t.Errorf("got %s, want wlan0", got)
	}
	cands[1].HasAddr = false
	if got := pickInterface(cands, "eth0", "x"); got != "eth0" {
		t.Errorf("got %s, want eth0", got)
	}
	if got := pickInterface(nil, "", "x"); got != "x" {
		t.Errorf("got %s, want fallback", got)
	}
}

func TestRestoreStealthRestoresCapturedValues(t *testing.T) {
	calls := fakeStateCmd(t, func(string) (string, error) { return "", nil })
	st := &StealthState{OriginalTTL: 60, OriginalIPv6HopLimit: 50, Interface: "wlan0", PFRulesAdded: true}
	if err := RestoreStealth(st); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(*calls, "\n")
	if !strings.Contains(all, ttlKey+"=60") || !strings.Contains(all, hopLimitKey+"=50") {
		t.Errorf("captured values not restored:\n%s", all)
	}
}

func TestAddRouteTrackedReportsExisting(t *testing.T) {
	fakeStateCmd(t, func(string) (string, error) { return "File exists", errFake })
	created, err := AddRouteTracked("198.51.100.0/24", "10.0.0.1")
	if err != nil || created {
		t.Errorf("created=%v err=%v", created, err)
	}
}

type fakeErr struct{}

func (fakeErr) Error() string { return "exit status 2" }

var errFake error = fakeErr{}

func TestInterfaceConnected(t *testing.T) {
	if InterfaceConnected("nowifi-missing0") {
		t.Error("missing interface reported connected")
	}
}
