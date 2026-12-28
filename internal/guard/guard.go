// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package guard provides the StateGuard, which saves and restores all
// network state (MAC address, system proxy, routes, DNS cache, tunnel
// processes) on exit, ensuring the system returns to its pre-nowifi state.
//
// The Guard handles normal exit (via defer), SIGINT, SIGTERM, SIGHUP, and
// panics. Changes are recorded in an on-disk journal before they are made,
// so `nowifi reset` can undo them after a crash.
package guard

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/MikkoParkkola/nowifi/internal/platform"
)

var getCurrentMAC = platform.GetCurrentMAC
var setMAC = platform.SetMAC
var renewDHCP = platform.RenewDHCP
var flushDNS = platform.FlushDNS
var geteuid = os.Geteuid
var clearSystemProxy = platform.ClearSystemProxy
var captureSystemProxy = platform.CaptureSystemProxy
var restoreSystemProxy = platform.RestoreSystemProxy
var setSystemProxy = platform.SetSystemProxy
var restoreStealth = platform.RestoreStealth
var captureStealth = platform.CaptureStealth
var applyStealth = platform.ApplyStealth
var addRoute = platform.AddRouteTracked
var deleteRoute = platform.DeleteRoute
var stopWireGuard = platform.StopWireGuard
var wireGuardUp = platform.WireGuardUp

// ExitSignals are the signals that end a session and trigger restoration.
var ExitSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}

// Guard saves and restores network state. Create with New(), register
// tunnels with RegisterTunnel(), and call Restore() on exit (or use defer).
type Guard struct {
	iface        string
	originalMAC  string
	tunnels      []io.Closer
	stealthState *platform.StealthState
	proxy        *platform.ProxyState
	proxyPort    int
	routes       []string
	wireGuard    bool
	journalPath  string
	restored     bool
	restoreDone  chan struct{}
	report       RestoreReport
	mu           sync.Mutex
	sigCh        chan os.Signal
}

// RestoreReport captures cleanup verification for operator output and tests.
// A false Attempted field means that subsystem was not touched.
type RestoreReport struct {
	TunnelsStopped   int
	StealthAttempted bool
	StealthRestored  bool
	ProxyAttempted   bool
	ProxyCleared     bool
	RoutesRemoved    []string
	WireGuardStopped bool
	MACAttempted     bool
	MACRestored      bool
	MACChanged       bool
	OriginalMAC      string
	DNSAttempted     bool
	DNSFlushed       bool
	JournalRetained  bool
	Warnings         []string
}

// New creates a new Guard for the given interface.
// It captures the current MAC address as the restore target.
//
// If MAC capture fails, the returned Guard still restores all other state,
// but the caller must surface the returned error because MAC restoration
// will be unavailable for that session.
func New(iface string) (*Guard, error) {
	mac, err := getCurrentMAC(iface)
	g := &Guard{
		iface:       iface,
		originalMAC: mac,
		sigCh:       make(chan os.Signal, 1),
	}
	if err != nil {
		return g, fmt.Errorf("failed to capture original MAC address: %w", err)
	}
	return g, nil
}

// RegisterTunnel adds a tunnel (or any io.Closer) to be stopped on Restore().
// A tunnel registered after Restore() is stopped immediately.
func (g *Guard) RegisterTunnel(t io.Closer) {
	g.mu.Lock()
	if g.restored {
		g.mu.Unlock()
		_ = t.Close()
		return
	}
	g.tunnels = append(g.tunnels, t)
	g.mu.Unlock()
}

// ReleaseTunnel stops a registered tunnel before the session ends.
func (g *Guard) ReleaseTunnel(t io.Closer) error {
	g.mu.Lock()
	for i, cur := range g.tunnels {
		if cur == t {
			g.tunnels = append(g.tunnels[:i], g.tunnels[i+1:]...)
			break
		}
	}
	g.mu.Unlock()
	return t.Close()
}

// RegisterStealth records a StealthState for restoration on exit.
func (g *Guard) RegisterStealth(state *platform.StealthState) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stealthState = state
	g.persistLocked()
}

// EnableStealth records the current TTL and firewall state, then applies
// traffic normalization. Partial changes are still restored on exit.
func (g *Guard) EnableStealth() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.restored {
		return errRestored
	}
	if g.stealthState != nil {
		return nil
	}
	state, err := captureStealth(g.iface)
	if err != nil {
		return err
	}
	// Journal the intent, including firewall rules, before applying.
	intent := *state
	intent.PFRulesAdded = true
	g.stealthState = &intent
	g.persistLocked()
	err = applyStealth(state)
	g.stealthState = state
	g.persistLocked()
	return err
}

var errRestored = fmt.Errorf("session already restored")

// SetProxy records the current proxy settings, then installs the SOCKS proxy.
func (g *Guard) SetProxy(port int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.restored {
		return errRestored
	}
	if g.proxy == nil {
		st := captureSystemProxy(g.iface)
		g.proxy = &st
	}
	g.proxyPort = port
	g.persistLocked()
	return setSystemProxy(g.iface, port)
}

// ProxyPort returns the local SOCKS port installed as the system proxy, or 0.
func (g *Guard) ProxyPort() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.proxyPort
}

// ReleaseProxy restores the original proxy settings without ending the session.
func (g *Guard) ReleaseProxy() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.proxy == nil || g.restored {
		return nil
	}
	if err := g.restoreProxyLocked(); err != nil {
		return err
	}
	g.proxy = nil
	g.proxyPort = 0
	g.persistLocked()
	return nil
}

func (g *Guard) restoreProxyLocked() error {
	if g.proxy.Captured {
		return restoreSystemProxy(g.iface, *g.proxy)
	}
	return clearSystemProxy(g.iface)
}

// AddRoute journals and installs a route. Only routes that nowifi created
// are removed on exit.
func (g *Guard) AddRoute(cidr, gateway string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.restored {
		return errRestored
	}
	for _, r := range g.routes {
		if r == cidr {
			_, err := addRoute(cidr, gateway)
			return err
		}
	}
	g.routes = append(g.routes, cidr)
	g.persistLocked()
	created, err := addRoute(cidr, gateway)
	if err != nil || !created {
		g.routes = g.routes[:len(g.routes)-1]
		g.persistLocked()
	}
	return err
}

// DeleteRoute removes a route created by this session.
func (g *Guard) DeleteRoute(cidr string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.restored {
		return nil
	}
	for i, r := range g.routes {
		if r == cidr {
			if err := deleteRoute(cidr); err != nil {
				return err
			}
			g.routes = append(g.routes[:i], g.routes[i+1:]...)
			g.persistLocked()
			return nil
		}
	}
	return nil
}

// TrackWireGuard records that the nowifi WireGuard interface will be started.
// It returns false if the interface was already up before this session.
func (g *Guard) TrackWireGuard() (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.restored {
		return false, errRestored
	}
	if g.wireGuard {
		return true, nil
	}
	if wireGuardUp() {
		return false, nil
	}
	g.wireGuard = true
	g.persistLocked()
	return true, nil
}

// StopWireGuard brings down the WireGuard interface started by this session.
func (g *Guard) StopWireGuard() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.wireGuard || g.restored {
		return nil
	}
	if err := stopWireGuard(); err != nil {
		return err
	}
	g.wireGuard = false
	g.persistLocked()
	return nil
}

// StartSignalHandler spawns a goroutine that calls Restore() and exits
// on SIGINT, SIGTERM, or SIGHUP.
func (g *Guard) StartSignalHandler() {
	signal.Notify(g.sigCh, ExitSignals...)
	go func() {
		sig := <-g.sigCh
		fmt.Fprintf(os.Stderr, "\nnowifi: caught %s, restoring state...\n", sig)
		g.Restore()
		os.Exit(1)
	}()
}

// NotifyContext returns a context cancelled by the first exit signal. A
// second signal restores immediately and exits.
func (g *Guard) NotifyContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, ExitSignals...)
	stop := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-ch:
			cancel()
		case <-stop:
			return
		}
		select {
		case <-ch:
			g.Restore()
			os.Exit(130)
		case <-stop:
		}
	}()
	return ctx, func() {
		once.Do(func() {
			signal.Stop(ch)
			close(stop)
		})
		cancel()
	}
}

// Restore reverts all network state to pre-nowifi conditions.
// It is safe to call multiple times; only the first call has effect.
func (g *Guard) Restore() {
	_ = g.RestoreWithReport()
}

// RestoreWithReport performs Restore and returns cleanup verification details.
// It is safe to call multiple times; later calls wait for and return the
// first report.
func (g *Guard) RestoreWithReport() RestoreReport {
	g.mu.Lock()
	if g.restored {
		done := g.restoreDone
		g.mu.Unlock()
		if done != nil {
			<-done
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.report
	}
	g.restored = true
	g.restoreDone = make(chan struct{})
	tunnels := make([]io.Closer, len(g.tunnels))
	copy(tunnels, g.tunnels)
	stealth := g.stealthState
	proxy := g.proxy
	routes := append([]string(nil), g.routes...)
	wg := g.wireGuard
	g.mu.Unlock()

	report := RestoreReport{OriginalMAC: g.originalMAC}
	incomplete := false
	warn := func(format string, args ...interface{}) {
		msg := fmt.Sprintf(format, args...)
		report.Warnings = append(report.Warnings, msg)
		fmt.Fprintf(os.Stderr, "nowifi: warning: %s\n", msg)
	}

	if g.sigCh != nil {
		signal.Stop(g.sigCh)
	}

	// 1. Put the original proxy back before stopping the tunnels it uses.
	if proxy != nil {
		report.ProxyAttempted = true
		var err error
		if proxy.Captured {
			err = restoreSystemProxy(g.iface, *proxy)
		} else {
			err = clearSystemProxy(g.iface)
		}
		if err != nil {
			incomplete = true
			warn("failed to restore SOCKS proxy: %v", err)
		} else {
			report.ProxyCleared = true
		}
	}

	// 2. Stop all tunnel processes.
	for _, t := range tunnels {
		if err := t.Close(); err != nil {
			warn("failed to stop tunnel: %v", err)
		} else {
			report.TunnelsStopped++
		}
	}

	// 3. Remove routes and the WireGuard interface created by this session.
	for _, r := range routes {
		if err := deleteRoute(r); err != nil {
			incomplete = true
			warn("failed to remove route %s: %v", r, err)
		} else {
			report.RoutesRemoved = append(report.RoutesRemoved, r)
		}
	}
	if wg {
		if err := stopWireGuard(); err != nil {
			incomplete = true
			warn("failed to stop WireGuard: %v", err)
		} else {
			report.WireGuardStopped = true
		}
	}

	// 4. Disable traffic stealth (restore TTL, remove firewall rules).
	if stealth != nil {
		report.StealthAttempted = true
		if err := restoreStealth(stealth); err != nil {
			incomplete = true
			warn("failed to restore TTL and firewall rules: %v", err)
		} else {
			report.StealthRestored = true
		}
	}

	// 5. Restore original MAC address if it was changed (requires root).
	if g.originalMAC != "" && geteuid() == 0 {
		report.MACAttempted = true
		current, err := getCurrentMAC(g.iface)
		if err == nil && !strings.EqualFold(current, g.originalMAC) {
			report.MACChanged = true
			if err := setMAC(g.iface, g.originalMAC); err != nil {
				incomplete = true
				warn("failed to restore MAC address: %v", err)
			} else {
				report.MACRestored = true
				if err := renewDHCP(g.iface); err != nil {
					warn("failed to renew DHCP: %v", err)
				}
			}
		} else if err != nil {
			incomplete = true
			warn("failed to verify MAC address before restore: %v", err)
		} else {
			report.MACRestored = true
		}
	}

	// 6. Flush DNS cache (best-effort, may need root).
	if geteuid() == 0 {
		report.DNSAttempted = true
		if err := flushDNS(); err != nil {
			warn("failed to flush DNS cache: %v", err)
		} else {
			report.DNSFlushed = true
		}
	}

	g.mu.Lock()
	if g.journalPath != "" {
		if incomplete {
			report.JournalRetained = true
		} else {
			_ = os.Remove(g.journalPath)
		}
	}
	g.report = report
	close(g.restoreDone)
	g.mu.Unlock()
	return report
}

// OriginalMAC returns the MAC address captured when the Guard was created.
func (g *Guard) OriginalMAC() string {
	return g.originalMAC
}

// Interface returns the network interface name this Guard manages.
func (g *Guard) Interface() string {
	return g.iface
}
