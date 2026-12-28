// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"

	"github.com/MikkoParkkola/nowifi/internal/techniques"
)

// StateTracker records network changes before they are made so they can be
// undone when the session ends. *guard.Guard implements it.
type StateTracker interface {
	SetProxy(port int) error
	ReleaseProxy() error
	AddRoute(cidr, gateway string) error
	DeleteRoute(cidr string) error
	TrackWireGuard() (bool, error)
	StopWireGuard() error
}

// cancelGrace is how long RunBypasses waits for an in-flight technique to
// finish after cancellation before returning.
var cancelGrace = 3 * time.Second

// AffectsOthers reports whether a technique uses another device's session or
// the network operator's administration. These run only when enabled.
func AffectsOthers(m Method) bool {
	return techniques.AffectsOthers(m)
}

// ObservationOnly reports whether a technique only observes a condition and
// does not carry the user's traffic.
func ObservationOnly(m Method) bool {
	return techniques.ObservationOnly(m)
}

func (c *Config) ctx() context.Context {
	if c == nil || c.Context == nil {
		return context.Background()
	}
	return c.Context
}

// guardedPlatform refuses MAC and DHCP changes once the run is cancelled and
// serializes them so restoration never races an in-flight change.
type guardedPlatform struct {
	PlatformOps
	ctx context.Context
	mu  sync.Mutex
}

func (p *guardedPlatform) SetMAC(iface, mac string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return false
	}
	return p.PlatformOps.SetMAC(iface, mac)
}

func (p *guardedPlatform) RenewDHCP(iface string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return
	}
	p.PlatformOps.RenewDHCP(iface)
}

// settle waits for any in-flight MAC or DHCP change to finish.
func (p *guardedPlatform) settle() {
	p.mu.Lock()
	p.mu.Unlock() //nolint:staticcheck // barrier for in-flight changes
}

func runTechnique(t techniqueRunner, probes *ProbeResults, config *Config, plat PlatformOps) (result Result) {
	defer func() {
		if rec := recover(); rec != nil {
			result = Result{Method: t.method, Success: false, Details: fmt.Sprintf("panic in %s: %v", t.runName, rec)}
		}
	}()
	result = t.run(probes, config, plat)
	if result.Method == "" {
		result.Method = t.method
	}
	result.Details = redactSecrets(config, result.Details)
	result.Impact = redactSecrets(config, result.Impact)
	return result
}

// runCancellable runs a technique and stops waiting shortly after ctx ends.
func runCancellable(ctx context.Context, t techniqueRunner, probes *ProbeResults, config *Config, plat PlatformOps) (Result, bool) {
	if ctx.Done() == nil {
		return runTechnique(t, probes, config, plat), false
	}
	done := make(chan Result, 1)
	go func() { done <- runTechnique(t, probes, config, plat) }()
	select {
	case r := <-done:
		return r, false
	case <-ctx.Done():
	}
	select {
	case r := <-done:
		stopTunnel(r)
		return r, true
	case <-time.After(cancelGrace):
		go func() { stopTunnel(<-done) }()
		return Result{Method: t.method, Details: "Interrupted"}, true
	}
}

func stopTunnel(r Result) {
	if r.Tunnel != nil {
		r.Tunnel.Stop()
	}
}

// asFinding turns an observation into a finding that does not end the run.
func asFinding(r Result) Result {
	stopTunnel(r)
	r.Tunnel = nil
	r.Success = false
	r.Finding = true
	if r.Severity == "" {
		r.Severity = "info"
	}
	if r.Impact == "" {
		r.Impact = r.Details
	}
	r.Details = "Finding only (does not carry your traffic): " + r.Details
	return r
}

// socksMethods are the tunnel handles that expose a local SOCKS5 proxy.
var socksMethods = map[string]bool{
	"chisel": true, "quic_hysteria2": true, "ntp_tunnel": true,
	"http3_tunnel": true, "ech_tunnel": true, "ws_tunnel": true,
	"masque_tunnel": true, "webtransport_tunnel": true, "h2_connect_tunnel": true,
	"sse_tunnel": true, "grpc_tunnel": true, "warp_tunnel": true,
	"portal_relay": true, "turn_relay": true,
}

var socksTechniques = map[Method]bool{
	ChiselTunnel: true, QUICTunnel: true, NTPTunnel: true, HTTP3Tunnel: true,
	ECHFronting: true, WGOverWebSocket: true, MASQUETunnel: true,
	WebTransportTunnel: true, H2ConnectTunnel: true, SSETunnel: true,
	GRPCTunnel: true, WARPTunnel: true, PortalRelay: true, TURNRelay: true,
}

// SOCKSPort returns the local SOCKS5 port of a result's tunnel, or 0 when the
// tunnel does not expose a SOCKS5 proxy.
func SOCKSPort(r Result) int {
	h := r.Tunnel
	if h == nil || !h.Active || h.LocalPort <= 0 {
		return 0
	}
	if h.Method == "" {
		if socksTechniques[r.Method] {
			return h.LocalPort
		}
		return 0
	}
	if socksMethods[h.Method] {
		return h.LocalPort
	}
	return 0
}

type dialKey struct{}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func probeDial(ctx context.Context, d *net.Dialer, network, addr string) (net.Conn, error) {
	if dial, ok := ctx.Value(dialKey{}).(dialFunc); ok {
		return dial(ctx, network, addr)
	}
	return d.DialContext(ctx, network, addr)
}

// HasInternetVia reports whether traffic works through the local SOCKS5
// proxy on port, or through normal routing when port is 0.
func HasInternetVia(ctx context.Context, port int) bool {
	if internetCheckURL != "" {
		return hasInternetLegacySingleURL()
	}
	if port > 0 {
		d, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", port), nil, &net.Dialer{Timeout: 5 * time.Second})
		if err != nil {
			return false
		}
		cd, ok := d.(proxy.ContextDialer)
		if !ok {
			return false
		}
		ctx = context.WithValue(ctx, dialKey{}, dialFunc(cd.DialContext))
	}
	ctx, cancel := context.WithTimeout(ctx, internetVerifyTimeout)
	defer cancel()
	return verifyInternetReachable(ctx, nil)
}

// verifyResult is the single definition of success: the path the user's
// applications will use must reach the internet.
var verifyResult = func(ctx context.Context, r Result) bool {
	if !internetVerifyEnabled || internetCheckURL != "" {
		return true
	}
	return HasInternetVia(ctx, SOCKSPort(r))
}

// acceptResult applies the success policy to one technique result.
func acceptResult(config *Config, r Result) Result {
	if !r.Success {
		if r.Tunnel != nil && r.Tunnel.Active {
			stopTunnel(r)
			r.Tunnel = nil
		}
		return r
	}
	if ObservationOnly(r.Method) {
		return asFinding(r)
	}
	if r.Tunnel != nil && r.Tunnel.LocalPort > 0 && SOCKSPort(r) == 0 {
		return asFinding(r)
	}
	if !verifyResult(config.ctx(), r) {
		stopTunnel(r)
		r.undo()
		return Result{
			Method:  r.Method,
			Details: fmt.Sprintf("Not confirmed: internet traffic did not work after this technique (%s)", r.Details),
		}
	}
	setProxy := func(port int) error { return setSystemSOCKSProxy(config.Interface, port) }
	if config.State != nil {
		setProxy = config.State.SetProxy
	}
	out := finalizeWithProxy(r, setProxy)
	if !out.Success {
		if config.State != nil {
			_ = config.State.ReleaseProxy()
		}
		r.undo()
	}
	return out
}

// Release stops a result's tunnel and undoes changes it made.
func (r Result) Release() {
	stopTunnel(r)
	r.undo()
}

func (r Result) undo() {
	if r.cleanup != nil {
		r.cleanup()
	}
}

func withCleanup(fn func()) resultOption {
	return func(result *Result) { result.cleanup = fn }
}

// redactSecrets removes credentials embedded in configured server URLs.
func redactSecrets(config *Config, text string) string {
	if config == nil || text == "" {
		return text
	}
	for _, raw := range []string{config.TunnelServer, config.CFWorkersURL} {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		var secrets []string
		if u.User != nil {
			if pw, ok := u.User.Password(); ok {
				secrets = append(secrets, pw)
			}
		}
		secrets = append(secrets, u.Query().Get("nowifi_token"))
		for _, sec := range secrets {
			if sec != "" {
				text = strings.ReplaceAll(text, sec, "REDACTED")
			}
		}
	}
	return text
}
