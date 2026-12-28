// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/MikkoParkkola/nowifi/internal/tunnel"
)

// stubRunners replaces every technique with a fixed result and trusts the
// success verifier unless a test overrides it.
func stubRunners(t *testing.T, results map[Method]Result) {
	t.Helper()
	orig := make(map[Method]techniqueRunner, len(techniqueRunnerByMethod))
	for m, r := range techniqueRunnerByMethod {
		orig[m] = r
		res, ok := results[m]
		if !ok {
			res = Result{Method: m, Details: "stub failure"}
		}
		techniqueRunnerByMethod[m] = techniqueRunner{runName: r.runName, run: func(*ProbeResults, *Config, PlatformOps) Result { return res }}
	}
	origVerify := verifyResult
	verifyResult = func(context.Context, Result) bool { return true }
	t.Cleanup(func() {
		for m, r := range orig {
			techniqueRunnerByMethod[m] = r
		}
		verifyResult = origVerify
	})
}

func useRealVerifier(t *testing.T) {
	t.Helper()
	orig := verifyResult
	verifyResult = func(ctx context.Context, r Result) bool { return HasInternetVia(ctx, SOCKSPort(r)) }
	t.Cleanup(func() { verifyResult = orig })
}

type fakeState struct {
	proxy    int
	routes   []string
	released int
}

func (f *fakeState) SetProxy(port int) error { f.proxy = port; return nil }
func (f *fakeState) ReleaseProxy() error     { f.proxy = 0; f.released++; return nil }
func (f *fakeState) AddRoute(cidr, _ string) error {
	f.routes = append(f.routes, cidr)
	return nil
}
func (f *fakeState) DeleteRoute(cidr string) error {
	var keep []string
	for _, r := range f.routes {
		if r != cidr {
			keep = append(keep, r)
		}
	}
	f.routes = keep
	return nil
}
func (f *fakeState) TrackWireGuard() (bool, error) { return true, nil }
func (f *fakeState) StopWireGuard() error          { return nil }

func TestObservationsDoNotEndRun(t *testing.T) {
	results := map[Method]Result{}
	for _, info := range techniques.BypassTechniqueInfos() {
		if ObservationOnly(info.ID) {
			results[info.ID] = Result{Method: info.ID, Success: true, Details: "observed"}
		}
	}
	stubRunners(t, results)
	got := RunBypasses(&ProbeResults{}, &Config{Interface: "en0", AllowAffectsOthers: true}, &mockPlatform{})
	if len(got) != techniques.BypassTechniqueCount() {
		t.Fatalf("ran %d techniques, want all", len(got))
	}
	for _, r := range got {
		if r.Success {
			t.Errorf("%s reported success", r.Method)
		}
		if ObservationOnly(r.Method) && !r.Finding {
			t.Errorf("%s not marked as finding", r.Method)
		}
	}
}

func TestNonSOCKSListenerNeverBecomesSystemProxy(t *testing.T) {
	state := &fakeState{}
	cfg := &Config{Interface: "en0", State: state}
	stubRunners(t, nil)
	for _, h := range []*tunnel.Handle{
		{Active: true, LocalPort: 5353, Method: "doq_tunnel"},
		{Active: true, LocalPort: 1083, Method: "doh_tunnel"},
		{Active: true, LocalPort: 9999, Method: "unknown"},
	} {
		r := acceptResult(cfg, Result{Method: ChiselTunnel, Success: true, Tunnel: h})
		if r.Success || state.proxy != 0 || h.Active {
			t.Errorf("%s: success=%v proxy=%d active=%v", h.Method, r.Success, state.proxy, h.Active)
		}
	}
	h := &tunnel.Handle{Active: true, LocalPort: 1080, Method: "chisel"}
	r := acceptResult(cfg, Result{Method: ChiselTunnel, Success: true, Tunnel: h})
	if !r.Success || state.proxy != 1080 {
		t.Errorf("SOCKS tunnel: success=%v proxy=%d", r.Success, state.proxy)
	}
}

func TestSimulatedPortalAllowingConnectivityChecks(t *testing.T) {
	defer saveHooks(t)()
	defer saveVerifierHooks(t)()
	internetVerifyEnabled = true
	internetCheckURL = ""

	// The portal answers common connectivity checks but blocks the rest.
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer portal.Close()
	cnaCheckURL = portal.URL
	jsTestURLOverrides = []string{portal.URL}
	internetVerifyHTTPSURL = portal.URL
	// One probe keeps the verifier from returning while the HTTPS probe
	// still reads the test hooks.
	internetVerifyProbes = []internetProbeFunc{func(ctx context.Context, d *net.Dialer) bool {
		_ = probeRandomTokenHTTPS(ctx, d)
		return false
	}}
	internetVerifyQuorum = 1

	keep := map[Method]techniqueRunner{CNASpoof: techniqueRunnerByMethod[CNASpoof], JSBypass: techniqueRunnerByMethod[JSBypass], IPv6Bypass: techniqueRunnerByMethod[IPv6Bypass]}
	stubRunners(t, nil)
	for m, r := range keep {
		techniqueRunnerByMethod[m] = r
	}
	useRealVerifier(t)

	if !tryJSBypass().Success {
		t.Fatal("test setup: the JS-only check should be fooled by the portal")
	}
	got := RunBypasses(&ProbeResults{IPv6: ProbeResult{IsOpen: true}}, &Config{Interface: "en0"}, &mockPlatform{})
	for _, r := range got {
		if r.Success {
			t.Fatalf("%s reported success behind a portal", r.Method)
		}
		if r.Method == JSBypass && !strings.Contains(r.Details, "Not confirmed") {
			t.Errorf("JS-only result = %q", r.Details)
		}
	}
}

// socksServer is a minimal SOCKS5 server that forwards to a fixed target.
func socksServer(t *testing.T, target string, hits *atomic.Int32) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 512)
				if _, err := io.ReadFull(c, buf[:3]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				n := 4
				switch buf[3] {
				case 3:
					_, _ = io.ReadFull(c, buf[:1])
					n = int(buf[0])
				case 4:
					n = 16
				}
				_, _ = io.ReadFull(c, buf[:n+2])
				up, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				hits.Add(1)
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSOCKSTunnelVerifiedThroughProxy(t *testing.T) {
	defer saveVerifierHooks(t)()
	internetCheckURL = ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	internetVerifyHTTPSURL = "http://192.0.2.1/generate_204"
	internetVerifyProbes = []internetProbeFunc{probeRandomTokenHTTPS}
	internetVerifyQuorum = 1
	internetVerifyTimeout = 2 * time.Second

	var hits atomic.Int32
	port := socksServer(t, srv.Listener.Addr().String(), &hits)
	if !HasInternetVia(context.Background(), port) {
		t.Fatal("expected traffic through the SOCKS proxy to verify")
	}
	if hits.Load() == 0 {
		t.Fatal("verification did not use the SOCKS proxy")
	}
}

func TestUnconfirmedRouteIsRolledBack(t *testing.T) {
	defer saveHooks(t)()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	orig := dhcpRouteVerifyURL
	dhcpRouteVerifyURL = srv.URL
	defer func() { dhcpRouteVerifyURL = orig }()

	state := &fakeState{}
	cfg := &Config{Interface: "en0", State: state, DHCPClasslessRoutes: []platform.DHCPRoute{{CIDR: "198.51.100.0/24", Gateway: "192.0.2.1"}}}
	r := tryDHCPRouteBypass(cfg, &ProbeResults{})
	if !r.Success || len(state.routes) != 1 {
		t.Fatalf("route not tracked: %+v %v", r, state.routes)
	}
	stubRunners(t, nil)
	verifyResult = func(context.Context, Result) bool { return false }
	if acceptResult(cfg, r).Success || len(state.routes) != 0 {
		t.Fatalf("unconfirmed route left behind: %v", state.routes)
	}
}

func TestAffectsOthersOffByDefault(t *testing.T) {
	stubRunners(t, nil)
	ran := map[Method]bool{}
	for _, m := range []Method{MACCloneIdle, MACClone, SessionReplay, PortalCreds} {
		techniqueRunnerByMethod[m] = techniqueRunner{run: func(*ProbeResults, *Config, PlatformOps) Result {
			ran[m] = true
			return Result{Method: m}
		}}
	}
	RunBypasses(&ProbeResults{}, &Config{Interface: "en0"}, &mockPlatform{})
	if len(ran) != 0 {
		t.Fatalf("opt-in techniques ran by default: %v", ran)
	}
	RunBypasses(&ProbeResults{}, &Config{Interface: "en0", AllowAffectsOthers: true}, &mockPlatform{})
	if len(ran) != 4 {
		t.Fatalf("opt-in techniques did not run when enabled: %v", ran)
	}
}

func TestRunBypassesCancellation(t *testing.T) {
	stubRunners(t, nil)
	orig := cancelGrace
	cancelGrace = 50 * time.Millisecond
	defer func() { cancelGrace = orig }()

	ctx, cancel := context.WithCancel(context.Background())
	release := make(chan struct{})
	late := &tunnel.Handle{Active: true, LocalPort: 1080, Method: "chisel"}
	lateMAC := make(chan bool, 1)
	techniqueRunnerByMethod[ChiselTunnel] = techniqueRunner{run: func(_ *ProbeResults, _ *Config, p PlatformOps) Result {
		cancel()
		<-release
		lateMAC <- p.SetMAC("en0", "02:00:00:00:00:01")
		return Result{Method: ChiselTunnel, Success: true, Tunnel: late}
	}}
	state := &fakeState{}
	start := time.Now()
	got := RunBypasses(&ProbeResults{}, &Config{Interface: "en0", Context: ctx, State: state}, &mockPlatform{setMACOK: true})
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancellation was not prompt")
	}
	if len(got) != 1 {
		t.Fatalf("got %d results, want 1", len(got))
	}
	close(release)
	if <-lateMAC {
		t.Fatal("MAC changed after cancellation")
	}
	if state.proxy != 0 {
		t.Fatal("proxy installed after cancellation")
	}
}

func TestChiselDirectURLKeepsCredential(t *testing.T) {
	got := chiselDirectURL("https://nowifi:secret@example.com:443", "192.0.2.1", 8080)
	if got != "https://nowifi:secret@192.0.2.1:8080" {
		t.Fatalf("got %q", got)
	}
	if got := chiselDirectURL("https://example.com", "192.0.2.1", 8080); got != "http://192.0.2.1:8080" {
		t.Fatalf("legacy direct URL changed: %q", got)
	}
}
