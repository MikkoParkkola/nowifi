//go:build linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"os"
	"strings"
	"testing"
)

func TestLinuxStealthRemovesTheRulesItAdded(t *testing.T) {
	calls := fakeStateCmd(t, func(c string) (string, error) {
		if strings.HasPrefix(c, "sysctl -n") {
			return "64\n", nil
		}
		return "", nil
	})
	st, err := EnableStealth("wlan0")
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreStealth(st); err != nil {
		t.Fatal(err)
	}
	added := map[string]bool{}
	for _, c := range *calls {
		if strings.Contains(c, " -A ") {
			added[strings.Replace(c, " -A ", " -D ", 1)] = true
		}
	}
	if len(added) != 2 {
		t.Fatalf("added %d rules", len(added))
	}
	for _, c := range *calls {
		delete(added, c)
	}
	if len(added) != 0 {
		t.Errorf("rules left behind: %v", added)
	}
}

func TestLinuxProxyEnvRestored(t *testing.T) {
	fakeStateCmd(t, func(string) (string, error) { return "", errFake })
	t.Setenv("ALL_PROXY", "socks5://corp:1080")
	t.Setenv("all_proxy", "")
	_ = os.Unsetenv("all_proxy")
	st := CaptureSystemProxy("wlan0")
	_ = SetSystemProxy("wlan0", 1081)
	if err := RestoreSystemProxy("wlan0", st); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("ALL_PROXY"); got != "socks5://corp:1080" {
		t.Errorf("ALL_PROXY = %q", got)
	}
	if _, ok := os.LookupEnv("all_proxy"); ok {
		t.Error("all_proxy left set")
	}
}

func TestParseDefaultRouteInterface(t *testing.T) {
	table := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"wlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\n" +
		"eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\n"
	if got := parseDefaultRouteInterface(table); got != "eth0" {
		t.Errorf("got %q", got)
	}
}

func TestLinuxDesktopProxyRestored(t *testing.T) {
	orig := desktopProxy
	desktopProxy = func() bool { return true }
	t.Cleanup(func() { desktopProxy = orig })
	calls := fakeStateCmd(t, func(c string) (string, error) {
		switch {
		case strings.HasSuffix(c, "get org.gnome.system.proxy mode"):
			return "'none'\n", nil
		case strings.HasSuffix(c, "socks host"):
			return "'proxy.corp'\n", nil
		case strings.HasSuffix(c, "socks port"):
			return "3128\n", nil
		}
		return "", nil
	})
	st := CaptureSystemProxy("wlan0")
	_ = SetSystemProxy("wlan0", 1081)
	if !strings.Contains(ProxyHint(1081), "127.0.0.1") {
		t.Error("missing proxy hint")
	}
	*calls = nil
	if err := RestoreSystemProxy("wlan0", st); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(*calls, "\n")
	for _, want := range []string{"socks host proxy.corp", "socks port 3128", "mode none"} {
		if !strings.Contains(got, want) {
			t.Errorf("restore missing %q in:\n%s", want, got)
		}
	}
	desktopProxy = func() bool { return false }
	if err := RestoreSystemProxy("wlan0", st); err == nil {
		t.Error("expected an error when the desktop session is unreachable")
	}
}
