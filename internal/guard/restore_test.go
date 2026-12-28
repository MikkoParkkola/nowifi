// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/platform"
)

type fakeNet struct {
	mac   string
	calls []string
	fail  string
}

func (f *fakeNet) call(c string) error {
	f.calls = append(f.calls, c)
	if f.fail != "" && strings.HasPrefix(c, f.fail) {
		return errors.New("boom")
	}
	return nil
}

func installFakeNet(t *testing.T) *fakeNet {
	t.Helper()
	f := &fakeNet{mac: "00:11:22:33:44:55"}
	o1, o2, o3, o4, o5 := getCurrentMAC, setMAC, renewDHCP, flushDNS, geteuid
	o6, o7, o8, o9, o10 := clearSystemProxy, captureSystemProxy, restoreSystemProxy, setSystemProxy, restoreStealth
	o11, o12, o13, o14, o15, o16 := captureStealth, applyStealth, addRoute, deleteRoute, stopWireGuard, wireGuardUp
	t.Cleanup(func() {
		getCurrentMAC, setMAC, renewDHCP, flushDNS, geteuid = o1, o2, o3, o4, o5
		clearSystemProxy, captureSystemProxy, restoreSystemProxy, setSystemProxy, restoreStealth = o6, o7, o8, o9, o10
		captureStealth, applyStealth, addRoute, deleteRoute, stopWireGuard, wireGuardUp = o11, o12, o13, o14, o15, o16
	})
	getCurrentMAC = func(string) (string, error) { return f.mac, nil }
	setMAC = func(_, m string) error { f.mac = m; return f.call("mac " + m) }
	renewDHCP = func(string) error { return f.call("dhcp") }
	flushDNS = func() error { return f.call("dns") }
	geteuid = func() int { return 0 }
	clearSystemProxy = func(string) error { return f.call("clear-proxy") }
	captureSystemProxy = func(string) platform.ProxyState {
		return platform.ProxyState{Captured: true, Enabled: true, Host: "proxy.example", Port: 3128}
	}
	restoreSystemProxy = func(_ string, st platform.ProxyState) error { return f.call("proxy " + st.Host) }
	setSystemProxy = func(string, int) error { return f.call("set-proxy") }
	captureStealth = func(i string) (*platform.StealthState, error) {
		return &platform.StealthState{OriginalTTL: 60, Interface: i}, nil
	}
	applyStealth = func(s *platform.StealthState) error { s.PFRulesAdded = true; return f.call("stealth") }
	restoreStealth = func(*platform.StealthState) error { return f.call("unstealth") }
	addRoute = func(c, _ string) (bool, error) { return c != "192.0.2.0/24", f.call("route " + c) }
	deleteRoute = func(c string) error { return f.call("unroute " + c) }
	wireGuardUp = func() bool { return false }
	stopWireGuard = func() error { return f.call("unwg") }
	return f
}

func dirty(t *testing.T, g *Guard, f *fakeNet) {
	t.Helper()
	if err := g.SetProxy(1080); err != nil {
		t.Fatal(err)
	}
	if err := g.EnableStealth(); err != nil {
		t.Fatal(err)
	}
	_ = g.AddRoute("198.51.100.0/24", "10.0.0.1")
	_ = g.AddRoute("192.0.2.0/24", "10.0.0.1")
	if ok, err := g.TrackWireGuard(); !ok || err != nil {
		t.Fatal("wireguard not tracked")
	}
	f.mac = "02:00:00:00:00:01"
	f.calls = nil
}

func assertRestored(t *testing.T, f *fakeNet, r RestoreReport) {
	t.Helper()
	want := "proxy proxy.example,unroute 198.51.100.0/24,unwg,unstealth,mac 00:11:22:33:44:55,dhcp,dns"
	if got := strings.Join(f.calls, ","); got != want {
		t.Errorf("restore calls = %s\nwant %s", got, want)
	}
	if !r.ProxyCleared || !r.StealthRestored || !r.MACChanged || !r.MACRestored || !r.WireGuardStopped || len(r.RoutesRemoved) != 1 {
		t.Errorf("report = %+v", r)
	}
}

func TestRestoreUndoesEveryRecordedChange(t *testing.T) {
	f := installFakeNet(t)
	g, _ := New("wlan0")
	path := filepath.Join(t.TempDir(), "j", "restore.json")
	if err := g.EnableJournal(path); err != nil {
		t.Fatal(err)
	}
	dirty(t, g, f)
	assertRestored(t, f, g.RestoreWithReport())
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("journal was not removed")
	}
	if err := g.SetProxy(1080); err == nil {
		t.Error("proxy change accepted after restore")
	}
}

func TestJournalReplay(t *testing.T) {
	f := installFakeNet(t)
	g, _ := New("wlan0")
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := g.EnableJournal(path); err != nil {
		t.Fatal(err)
	}
	dirty(t, g, f)

	other, _ := New("wlan0")
	if err := other.EnableJournal(path); !errors.Is(err, ErrPendingJournal) {
		t.Fatalf("err = %v, want ErrPendingJournal", err)
	}
	replay, err := FromJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	assertRestored(t, f, replay.RestoreWithReport())
}

func TestIncompleteRestoreKeepsJournal(t *testing.T) {
	f := installFakeNet(t)
	g, _ := New("wlan0")
	path := filepath.Join(t.TempDir(), "restore.json")
	_ = g.EnableJournal(path)
	_ = g.SetProxy(1080)
	f.fail = "proxy"
	var r RestoreReport
	captureStderr(t, func() { r = g.RestoreWithReport() })
	if !r.JournalRetained || r.ProxyCleared {
		t.Errorf("report = %+v", r)
	}
	if _, err := os.Stat(path); err != nil {
		t.Error("journal missing after incomplete restore")
	}
}

func TestUntouchedProxyIsLeftAlone(t *testing.T) {
	f := installFakeNet(t)
	g, _ := New("wlan0")
	r := g.RestoreWithReport()
	if r.ProxyAttempted || strings.Contains(strings.Join(f.calls, ","), "proxy") {
		t.Errorf("proxy touched: %v", f.calls)
	}
}

func TestNotifyContextCancelsOnHangup(t *testing.T) {
	installFakeNet(t)
	g, _ := New("wlan0")
	ctx, stop := g.NotifyContext(context.Background())
	defer stop()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("SIGHUP did not cancel the session")
	}
}
