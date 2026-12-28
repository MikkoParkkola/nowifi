//go:build linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/guard"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/tunnel"
)

const netnsEnv = "NOWIFI_NETNS_TEST"

// TestSessionInNetworkNamespace runs full sessions inside an isolated
// network namespace and checks that the machine is left as it was. It needs
// root; `make test-netns` runs it.
func TestSessionInNetworkNamespace(t *testing.T) {
	if os.Getenv(netnsEnv) == "1" {
		runNetnsSessions(t)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root; run `make test-netns`")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare is not installed")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// Expose only the tools the session needs, so DHCP and DNS helpers
	// cannot reach services outside the namespace.
	bin := t.TempDir()
	for _, name := range []string{"ip", "iptables", "ip6tables", "sysctl"} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("%s is required: %v", name, err)
		}
		if err := os.Symlink(path, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "sudo"), []byte("#!/bin/sh\nexec \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(unshare, "--net", "--", exe, "-test.run=^TestSessionInNetworkNamespace$", "-test.v")
	cmd.Env = []string{netnsEnv + "=1", "PATH=" + bin, "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestSessionInNetworkNamespace/connected") {
		t.Fatalf("namespace session failed: %v\n%s", err, out)
	}
}

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func netnsSnapshot(t *testing.T) string {
	t.Helper()
	mac, err := platform.GetCurrentMAC("nw0")
	if err != nil {
		t.Fatal(err)
	}
	parts := []string{
		"mac=" + mac,
		sh(t, "ip", "-4", "route"),
		sh(t, "ip", "-o", "-4", "addr", "show", "nw0"),
		"ttl=" + sh(t, "sysctl", "-n", "net.ipv4.ip_default_ttl"),
		"hop=" + sh(t, "sysctl", "-n", "net.ipv6.conf.all.hop_limit"),
		sh(t, "iptables", "-t", "mangle", "-S"),
		sh(t, "ip6tables", "-t", "mangle", "-S"),
	}
	for _, k := range []string{"ALL_PROXY", "all_proxy", "SOCKS_PROXY"} {
		v, ok := os.LookupEnv(k)
		parts = append(parts, fmt.Sprintf("%s=%q,%v", k, v, ok))
	}
	return strings.Join(parts, "\n")
}

func runNetnsSessions(t *testing.T) {
	sh(t, "ip", "link", "set", "lo", "up")
	sh(t, "ip", "link", "add", "nw0", "type", "veth", "peer", "name", "nw1")
	sh(t, "ip", "link", "set", "nw1", "up")
	sh(t, "ip", "link", "set", "nw0", "up")
	sh(t, "ip", "addr", "add", "10.99.0.2/24", "dev", "nw0")
	sh(t, "sysctl", "-w", "net.ipv4.ip_default_ttl=60")
	sh(t, "sysctl", "-w", "net.ipv6.conf.all.hop_limit=50")
	t.Setenv("ALL_PROXY", "socks5://192.0.2.9:1080")

	if info := detect.DetectPortal("nw0"); !info.Offline {
		t.Errorf("an interface without a gateway should be offline: %+v", info)
	}
	if !platform.InterfaceConnected("nw0") {
		t.Fatal("nw0 should count as connected")
	}

	change := func(t *testing.T, c *bypass.Config) {
		if err := platform.SetMAC("nw0", "02:00:00:00:00:42"); err != nil {
			t.Error(err)
		}
		if err := c.State.AddRoute("198.51.100.0/24", "10.99.0.1"); err != nil {
			t.Error(err)
		}
		if err := c.State.SetProxy(1080); err != nil {
			t.Error(err)
		}
	}
	signalSelf := func(sig syscall.Signal) { _ = syscall.Kill(os.Getpid(), sig) }

	phases := []struct {
		name  string
		setup func(t *testing.T, s *session)
	}{
		{"probe", func(t *testing.T, s *session) {
			s.probeFn = func(ctx context.Context, _ probe.ProgressFunc) *probe.ProbeResults {
				signalSelf(syscall.SIGINT)
				<-ctx.Done()
				return &probe.ProbeResults{}
			}
		}},
		{"bypass", func(t *testing.T, s *session) {
			s.bypassFn = func(_ *bypass.ProbeResults, c *bypass.Config, _ bypass.PlatformOps) []bypass.Result {
				change(t, c)
				signalSelf(syscall.SIGTERM)
				<-c.Context.Done()
				return nil
			}
		}},
		{"failure", func(t *testing.T, s *session) {
			s.bypassFn = func(_ *bypass.ProbeResults, c *bypass.Config, _ bypass.PlatformOps) []bypass.Result {
				change(t, c)
				return []bypass.Result{{Method: bypass.MACRotate, Details: "nope"}}
			}
		}},
		{"connected", func(t *testing.T, s *session) {
			s.bypassFn = func(_ *bypass.ProbeResults, c *bypass.Config, _ bypass.PlatformOps) []bypass.Result {
				change(t, c)
				return []bypass.Result{{Method: bypass.ChiselTunnel, Success: true, Tunnel: &tunnel.Handle{Active: true, LocalPort: 1080, Method: "chisel"}}}
			}
			s.onlineFn = func(ctx context.Context, port int) bool {
				if port != 1080 {
					t.Errorf("session checked port %d, want 1080", port)
				}
				if ttl := sh(t, "sysctl", "-n", "net.ipv4.ip_default_ttl"); ttl != "65" {
					t.Errorf("TTL during session = %s, want 65", ttl)
				}
				signalSelf(syscall.SIGHUP)
				<-ctx.Done()
				return false
			}
		}},
	}
	for _, ph := range phases {
		t.Run(ph.name, func(t *testing.T) {
			s, _ := testSession(t)
			flagInterface = "nw0"
			g, err := guard.New("nw0")
			if err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(t.TempDir(), "restore.json")
			if err := g.EnableJournal(journal); err != nil {
				t.Fatal(err)
			}
			s.g, s.isRoot = g, true
			s.cfg = &bypass.Config{Interface: "nw0"}
			ph.setup(t, s)

			before := netnsSnapshot(t)
			ctx, stop := g.NotifyContext(context.Background())
			defer stop()
			runWithTimeout(t, s, ctx)
			s.finish()
			if after := netnsSnapshot(t); after != before {
				t.Errorf("network state changed\nbefore:\n%s\nafter:\n%s", before, after)
			}
			if _, err := os.Stat(journal); !os.IsNotExist(err) {
				t.Errorf("restore journal was left behind: %v", err)
			}
		})
	}

	t.Run("crash recovery", func(t *testing.T) {
		before := netnsSnapshot(t)
		g, err := guard.New("nw0")
		if err != nil {
			t.Fatal(err)
		}
		journal := filepath.Join(t.TempDir(), "restore.json")
		if err := g.EnableJournal(journal); err != nil {
			t.Fatal(err)
		}
		change(t, &bypass.Config{State: g})
		if err := g.EnableStealth(); err != nil {
			t.Fatal(err)
		}
		replay, err := guard.FromJournal(journal)
		if err != nil {
			t.Fatal(err)
		}
		replay.Restore()
		if after := netnsSnapshot(t); after != before {
			t.Errorf("journal replay left changes\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	t.Run("real sequence", func(t *testing.T) {
		s, _ := testSession(t)
		flagInterface = "nw0"
		g, err := guard.New("nw0")
		if err != nil {
			t.Fatal(err)
		}
		s.g, s.isRoot = g, true
		s.cfg = &bypass.Config{Interface: "nw0"}
		s.bypassFn = bypass.RunBypasses
		s.captureFn = func(context.Context, *probe.ProbeResults) string { return "" }
		before := netnsSnapshot(t)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s.run(ctx)
		if s.interrupted {
			t.Error("the technique sequence did not finish")
		}
		s.finish()
		if !s.connectedAt.IsZero() {
			t.Error("reported a connection in an isolated namespace")
		}
		if after := netnsSnapshot(t); after != before {
			t.Errorf("network state changed\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
}
