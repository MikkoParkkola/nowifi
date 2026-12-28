// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package bypass implements ordered captive portal bypass techniques.
//
// After a successful bypass, internet works system-wide (including browser)
// with zero manual steps. All changes are temporary and restored when nowifi
// exits via the guard package.
//
// Techniques ordered most-powerful-first:
//
//  1. IPv6 bypass          - portal only filters IPv4
//  2. HTTPS/WS tunnel      - chisel through Cloudflare to your server
//  3. CNA User-Agent spoof - portal auto-approves Apple CNA requests
//  4. JS-only bypass       - portal enforces auth only in JavaScript
//  5. HTTP CONNECT abuse   - tunnel through portal's transparent proxy
//  6. MAC clone (idle)     - steal an inactive authenticated device's session
//  7. MAC clone (any)      - steal any authenticated device's session
//  8. DNS tunnel           - IP-over-DNS through your server
//  9. ICMP tunnel          - IP-over-ping through your server
//  10. VPN on port 53       - WireGuard/OpenVPN on DNS port
//  11. Whitelist domain     - tunnel via whitelisted CDN domain
//  12. Session cookie replay- sniff and replay portal auth cookies
//  13. Portal default creds - try default admin passwords on portal
//  14. MAC rotate           - fresh random MAC for new session/quota
//  15. DHCP rotate          - new IP via DHCP release/renew cycle
//  16. QUIC tunnel          - Hysteria2 over UDP/443 (looks like HTTP/3)
//  17. CF Workers proxy     - serverless proxy via Cloudflare Workers
//  18. NTP tunnel           - data over UDP/123 (almost never blocked)
//  19. DoH tunnel           - DNS-over-HTTPS to bypass DNS interception
package bypass

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/inflight"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/MikkoParkkola/nowifi/internal/tunnel"
)

var setSystemProxyFn = platform.SetSystemProxy

// Method identifies a specific bypass technique.
type Method = techniques.ID

const (
	IPv6Bypass      Method = techniques.IPv6Bypass
	ChiselTunnel    Method = techniques.ChiselTunnel
	CNASpoof        Method = techniques.CNASpoof
	JSBypass        Method = techniques.JSOnlyPortal //nolint:gosec // descriptive method name, not a secret
	HTTPConnect     Method = techniques.HTTPConnect
	MACCloneIdle    Method = techniques.MACCloneIdle
	MACClone        Method = techniques.MACClone
	DNSTunnel       Method = techniques.DNSTunnel
	ICMPTunnel      Method = techniques.ICMPTunnel
	VPNPort53       Method = techniques.VPNPort53
	WhitelistDomain Method = techniques.WhitelistDomain
	SessionReplay   Method = techniques.SessionReplay
	PortalCreds     Method = techniques.PortalCreds
	MACRotate       Method = techniques.MACRotate
	DHCPRotate      Method = techniques.DHCPRotate
	QUICTunnel      Method = techniques.QUICTunnel
	CFWorkers       Method = techniques.CFWorkers
	NTPTunnel       Method = techniques.NTPTunnel
	DoHTunnel       Method = techniques.DoHTunnel
	// Wave 20: Modern portal/transport techniques.
	CAPPORTExtend Method = techniques.CAPPORTExtend
	DoQTunnel     Method = techniques.DoQTunnel
	HTTP3Tunnel   Method = techniques.HTTP3Tunnel
	// Wave 21: serverless DHCP-advertised route injection.
	DHCPRouteBypass Method = techniques.DHCPRouteBypass
	// Wave 21: TLS 1.3 ECH (RFC 9147) domain fronting.
	ECHFronting Method = techniques.ECHFronting
	// Wave 21: WireGuard-over-WebSocket tunnel.
	WGOverWebSocket Method = techniques.WGOverWebSocket
	// Wave 21: Secondary interface (cellular/ethernet/tethered) bypass.
	SecondaryIfaceBypass Method = techniques.SecondaryIfaceBypass
	// Wave 21: MASQUE tunnel (HTTP/3 Extended CONNECT).
	MASQUETunnel Method = techniques.MASQUETunnel
	// Wave 21: WebTransport tunnel (RFC 9220).
	WebTransportTunnel Method = techniques.WebTransportTunnel
	// Wave 22: HTTP/2 CONNECT tunnel.
	H2ConnectTunnel Method = techniques.H2ConnectTunnel
	// Wave 22: SSE streaming tunnel.
	SSETunnel Method = techniques.SSETunnel
	// Wave 22: gRPC bidi streaming tunnel.
	GRPCTunnel Method = techniques.GRPCTunnel
	// Wave 22: CONNECT-IP tunnel (RFC 9484).
	ConnectIPTunnel Method = techniques.ConnectIPTunnel
	// Wave 22: Cloudflare WARP bootstrap (zero-config).
	WARPTunnel Method = techniques.WARPTunnel
	// Wave 23: Zero-config relay techniques.
	PortalRelay Method = techniques.PortalRelay
	TURNRelay   Method = techniques.TURNRelay
)

// Config holds user-specified settings for the bypass engine.
type Config struct {
	Interface    string
	TunnelServer string
	DNSDomain    string
	ICMPServer   string
	QUICServer   string
	NTPServer    string
	CFWorkersURL string
	VPNServer    string
	Stealth      bool
	// CAPPORTURL is the RFC 8908 captive-portal API endpoint, typically
	// discovered via DHCP option 114 or router advertisement option 37.
	// Empty string means CAPPORT API is unavailable for this network.
	CAPPORTURL string
	// HTTP3Server is the URL (scheme+host) of a tunnel-server speaking
	// HTTP/3 CONNECT. If empty, the HTTP3Tunnel technique attempts to derive
	// one from TunnelServer (by rewriting chisel http/https schemes to https).
	HTTP3Server string
	// DoQServer is a DNS-over-QUIC endpoint in host:port form.
	// Defaults to dns.adguard.com:853 when empty.
	DoQServer string
	// DHCPClasslessRoutes holds RFC 3442 option 121 routes advertised by
	// the DHCP server on Interface. Populated by the audit pipeline from
	// platform.GetDHCPClasslessRoutes at probe time. Non-default routes
	// here enable the Wave 21 #23 DHCPRouteBypass technique.
	DHCPClasslessRoutes []platform.DHCPRoute
	// WSServerURL is a WebSocket tunnel endpoint (wss://...). Powers #25.
	WSServerURL string
	// ECHServerURL is the HTTPS endpoint of an ECH-capable bypass proxy
	// (typically a Cloudflare Worker or custom reverse proxy whose domain
	// has ECH enabled in its HTTPS DNS RR).
	ECHServerURL string
	// ECHConfigListBase64 is the base64-encoded ECHConfigList value from
	// the server's HTTPS DNS RR ech= field. Operator-provided for now;
	// future work may fetch it via DoH.
	ECHConfigListBase64 string
	// MASQUEServerURL is the MASQUE proxy endpoint (https://...). Powers #27.
	MASQUEServerURL string
	// WTServerURL is the WebTransport tunnel endpoint (https://...). Powers #28.
	WTServerURL string
	// H2ProxyURL is an HTTP/2 CONNECT-capable proxy (https://...). Powers #29.
	H2ProxyURL string
	// SSEServerURL is the SSE relay endpoint (https://...). Powers #30.
	SSEServerURL string
	// GRPCServerURL is the gRPC tunnel endpoint (https://...). Powers #31.
	GRPCServerURL string
	// ConnectIPServerURL is the CONNECT-IP proxy endpoint (https://...). Powers #32.
	ConnectIPServerURL string
	// InflightProvider, when set, identifies the detected airline WiFi provider.
	// When non-empty, the bypass engine looks up the provider's RecommendedOrder
	// from the inflight package and runs techniques in provider-optimized order.
	// Techniques not in RecommendedOrder run afterward in canonical order.
	// Techniques in IneffectiveTechniques are skipped entirely.
	// Empty string = use canonical technique ordering.
	InflightProvider string
	// Context cancels the run. Nil means no cancellation.
	Context context.Context
	// State records network changes so they are undone on exit.
	State StateTracker
	// AllowAffectsOthers enables techniques that use another device's
	// session or the network operator's administration.
	AllowAffectsOthers bool
	// OnStart is called before each technique runs.
	OnStart func(name string, index, total int)
	// OnResult is called after each technique finishes.
	OnResult func(Result)
}

// Result records the outcome of a single bypass attempt.
type Result struct {
	Method      Method
	Success     bool
	Severity    string // critical, high, medium, low, info
	Impact      string
	Details     string
	Remediation string
	Tunnel      *tunnel.Handle
	// Finding marks an observation that does not carry the user's traffic.
	Finding bool
	cleanup func()
}

type resultOption func(*Result)

func withImpact(impact string) resultOption {
	return func(result *Result) {
		result.Impact = impact
	}
}

func withRemediation(remediation string) resultOption {
	return func(result *Result) {
		result.Remediation = remediation
	}
}

func withTunnel(handle *tunnel.Handle) resultOption {
	return func(result *Result) {
		result.Tunnel = handle
	}
}

func buildTechniqueResult(method Method, success bool, details string, metadata techniques.BypassTechniqueResultMetadata, opts ...resultOption) Result {
	result := Result{
		Method:      method,
		Success:     success,
		Severity:    metadata.Severity,
		Impact:      metadata.Impact,
		Details:     details,
		Remediation: metadata.Remediation,
	}
	for _, opt := range opts {
		opt(&result)
	}
	return result
}

func successResult(method Method, details string, opts ...resultOption) Result {
	metadata, _ := techniques.SuccessResultMetadataByID(techniques.ID(method))
	return buildTechniqueResult(method, true, details, metadata, opts...)
}

func findingResult(method Method, details string, opts ...resultOption) Result {
	metadata, _ := techniques.FindingResultMetadataByID(techniques.ID(method))
	r := buildTechniqueResult(method, false, details, metadata, opts...)
	r.Finding = true
	return r
}

// ---------------------------------------------------------------------------
// Probe result interfaces -- minimal types needed from the probe package.
// The actual probe package implements these; we define them here so bypass
// can compile independently.
// ---------------------------------------------------------------------------

// ProbeResult holds the status of a single protocol probe.
type ProbeResult struct {
	IsOpen  bool
	Details string
}

// WhitelistResult holds a probed whitelisted domain.
type WhitelistResult struct {
	Domain  string
	IsOpen  bool
	Details string
}

// PortResult holds a probed TCP port.
type PortResult struct {
	Port    int
	Service string
	IsOpen  bool
}

// ProbeResults is the full set of probe outcomes consumed by the bypass engine.
// This mirrors the probe.Results struct; the caller maps from probe.Results to this.
type ProbeResults struct {
	DNS        ProbeResult
	ICMP       ProbeResult
	IPv6       ProbeResult
	Cloudflare ProbeResult
	QUIC       ProbeResult
	NTP        ProbeResult
	DoH        ProbeResult

	Whitelists        []WhitelistResult
	OpenPorts         []PortResult
	TunnelServerPorts []PortResult
}

// PlatformOps abstracts the platform-specific operations needed by bypass
// techniques. This allows testing with mocks and decouples from the concrete
// platform package's build-tag-gated functions.
type PlatformOps interface {
	GetGateway(iface string) string
	GetCurrentMAC(iface string) string
	GetArpTable() []platform.ArpEntry
	SetMAC(iface, mac string) bool
	RenewDHCP(iface string)
	GenerateRandomMAC() string
}

// RunBypasses tries every registered bypass technique in order, stopping on
// the first success. Returns the list of all attempted results.
func RunBypasses(probes *ProbeResults, config *Config, plat PlatformOps) []Result {
	if plat == nil {
		plat = &defaultPlatformOps{}
	}
	ctx := config.ctx()
	guarded := &guardedPlatform{PlatformOps: plat, ctx: ctx}
	defer guarded.settle()

	hasServer := config.TunnelServer != ""
	if !hasServer {
		logStatus("No tunnel server configured -- techniques that need one will be skipped.")
		logStatus("Tip: `nowifi server create` sets up a tunnel server.")
	}

	var results []Result
	record := func(r Result) {
		results = append(results, r)
		if config.OnResult != nil {
			config.OnResult(r)
		}
	}
	runners := orderedTechniqueRunnersFor(config)
	for i, t := range runners {
		if ctx.Err() != nil {
			break
		}
		if AffectsOthers(t.method) && !config.AllowAffectsOthers {
			record(Result{Method: t.method, Details: "Skipped: affects other devices or the network operator (enable with --allow-affects-others)"})
			continue
		}
		if config.OnStart != nil {
			config.OnStart(t.runName, i+1, len(runners))
		}
		logStatus("Trying: %s...", t.runName)
		r, interrupted := runCancellable(ctx, t, probes, config, guarded)
		if interrupted {
			r.undo()
			break
		}

		r = acceptResult(config, r)
		if ctx.Err() != nil {
			stopTunnel(r)
			r.undo()
			if config.State != nil {
				_ = config.State.ReleaseProxy()
			}
			break
		}

		record(r)
		if r.Success {
			logStatus("SUCCESS: %s", t.runName)
			return results
		}
		if r.Finding {
			logStatus("Finding: %s", t.runName)
			continue
		}
		logStatus("Failed: %s", t.runName)
	}

	return results
}

type techniqueRunner struct {
	method  Method
	runName string
	run     func(*ProbeResults, *Config, PlatformOps) Result
}

func missingTechniqueRunner(info techniques.BypassTechniqueInfo) techniqueRunner {
	method := Method(info.ID)
	details := fmt.Sprintf("internal error: missing runner for technique %s", info.ID)
	return techniqueRunner{
		method:  method,
		runName: info.Name,
		run: func(_ *ProbeResults, _ *Config, _ PlatformOps) Result {
			return Result{
				Method:      method,
				Success:     false,
				Severity:    "critical",
				Details:     details,
				Remediation: "Update internal bypass runner registry to match canonical technique metadata",
			}
		},
	}
}

var techniqueRunnerByMethod = map[Method]techniqueRunner{
	IPv6Bypass: {
		run: func(probes *ProbeResults, _ *Config, _ PlatformOps) Result { return tryIPv6(probes) },
	},
	ChiselTunnel: {
		runName: "HTTPS tunnel (chisel)",
		run:     func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryChisel(config, probes) },
	},
	CNASpoof: {
		run: func(_ *ProbeResults, _ *Config, _ PlatformOps) Result { return tryCNASpoof() },
	},
	JSBypass: {
		run: func(_ *ProbeResults, _ *Config, _ PlatformOps) Result { return tryJSBypass() },
	},
	HTTPConnect: {
		run: func(probes *ProbeResults, config *Config, plat PlatformOps) Result {
			return tryHTTPConnect(probes, config, plat)
		},
	},
	MACCloneIdle: {
		run: func(_ *ProbeResults, config *Config, plat PlatformOps) Result {
			return tryMACClone(config.Interface, true, plat)
		},
	},
	MACClone: {
		run: func(_ *ProbeResults, config *Config, plat PlatformOps) Result {
			return tryMACClone(config.Interface, false, plat)
		},
	},
	DNSTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryDNSTunnel(config, probes) },
	},
	ICMPTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryICMPTunnel(config, probes) },
	},
	VPNPort53: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryVPNPort53(config, probes) },
	},
	WhitelistDomain: {
		run: func(probes *ProbeResults, _ *Config, _ PlatformOps) Result { return tryWhitelist(probes) },
	},
	SessionReplay: {
		run: func(_ *ProbeResults, config *Config, plat PlatformOps) Result {
			return trySessionReplay(config.Interface, plat)
		},
	},
	PortalCreds: {
		run: func(_ *ProbeResults, config *Config, plat PlatformOps) Result {
			return tryDefaultCreds(config.Interface, plat)
		},
	},
	MACRotate: {
		run: func(_ *ProbeResults, config *Config, plat PlatformOps) Result {
			return tryMACRotate(config.Interface, plat)
		},
	},
	DHCPRotate: {
		run: func(_ *ProbeResults, config *Config, plat PlatformOps) Result {
			return tryDHCPRotate(config.Interface, plat)
		},
	},
	QUICTunnel: {
		runName: "QUIC tunnel (Hysteria2)",
		run:     func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryQUICTunnel(config, probes) },
	},
	CFWorkers: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryCFWorkers(config, probes) },
	},
	NTPTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryNTPTunnel(config, probes) },
	},
	DoHTunnel: {
		run: func(probes *ProbeResults, _ *Config, _ PlatformOps) Result { return tryDoHTunnel(probes) },
	},
	// Wave 20: Modern portal/transport techniques (detection-only stubs for now;
	// execution runners pending implementation in follow-up PRs).
	CAPPORTExtend: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryCAPPORTExtend(config, probes)
		},
	},
	DoQTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result { return tryDoQTunnel(config, probes) },
	},
	HTTP3Tunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryHTTP3Tunnel(config, probes)
		},
	},
	// Wave 21: DHCP-advertised static route injection.
	DHCPRouteBypass: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryDHCPRouteBypass(config, probes)
		},
	},
	// Wave 21: TLS 1.3 ECH domain fronting.
	ECHFronting: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryECHFronting(config, probes)
		},
	},
	// Wave 21: WireGuard-over-WebSocket tunnel.
	WGOverWebSocket: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryWGOverWebSocket(config, probes)
		},
	},
	// Wave 21: Secondary interface bypass.
	SecondaryIfaceBypass: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return trySecondaryIfaceBypass(config, probes)
		},
	},
	// Wave 21: MASQUE tunnel (HTTP/3 Extended CONNECT).
	MASQUETunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryMASQUETunnel(config, probes)
		},
	},
	// Wave 21: WebTransport tunnel (RFC 9220).
	WebTransportTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryWebTransportTunnel(config, probes)
		},
	},
	// Wave 22: HTTP/2 CONNECT tunnel.
	H2ConnectTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryH2ConnectTunnel(config, probes)
		},
	},
	// Wave 22: SSE streaming tunnel.
	SSETunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return trySSETunnel(config, probes)
		},
	},
	GRPCTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryGRPCTunnel(config, probes)
		},
	},
	ConnectIPTunnel: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryConnectIPTunnel(config, probes)
		},
	},
	WARPTunnel: {
		run: func(_ *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryWARPTunnel(config, nil)
		},
	},
	PortalRelay: {
		run: func(probes *ProbeResults, config *Config, _ PlatformOps) Result {
			return tryPortalRelay(config, probes)
		},
	},
	TURNRelay: {
		run: func(_ *ProbeResults, _ *Config, _ PlatformOps) Result {
			return tryTURNRelay(nil, nil)
		},
	},
}

func orderedTechniqueRunners() []techniqueRunner {
	return orderedTechniqueRunnersFor(nil)
}

// orderedTechniqueRunnersFor returns technique runners in an order optimized
// for the detected inflight provider, falling back to canonical order.
//
// When config.InflightProvider is set:
//  1. Ineffective techniques for the provider are filtered out entirely
//  2. RecommendedOrder techniques run first (in provider-specified order)
//  3. Remaining techniques run in canonical order
//
// When config is nil or InflightProvider is empty, returns canonical ordering.
func orderedTechniqueRunnersFor(config *Config) []techniqueRunner {
	infos := techniques.BypassTechniqueInfos()
	runnerByID := make(map[techniques.ID]techniqueRunner, len(infos))
	infoByID := make(map[techniques.ID]techniques.BypassTechniqueInfo, len(infos))

	for _, info := range infos {
		infoByID[info.ID] = info
		runner, ok := techniqueRunnerByMethod[Method(info.ID)]
		if !ok {
			runnerByID[info.ID] = missingTechniqueRunner(info)
			continue
		}
		if runner.runName == "" {
			runner.runName = info.Name
		}
		runner.method = Method(info.ID)
		runnerByID[info.ID] = runner
	}

	// No provider-specific override: canonical order.
	if config == nil || config.InflightProvider == "" {
		runners := make([]techniqueRunner, 0, len(infos))
		for _, info := range infos {
			runners = append(runners, runnerByID[info.ID])
		}
		return runners
	}

	profile := inflight.GetProfile(inflight.Provider(config.InflightProvider))
	if profile == nil {
		// Unknown provider — fall back to canonical order.
		runners := make([]techniqueRunner, 0, len(infos))
		for _, info := range infos {
			runners = append(runners, runnerByID[info.ID])
		}
		return runners
	}

	// Build lookup sets.
	ineffective := make(map[techniques.ID]bool, len(profile.IneffectiveTechniques))
	for _, id := range profile.IneffectiveTechniques {
		ineffective[techniques.ID(id)] = true
	}

	emitted := make(map[techniques.ID]bool, len(infos))
	runners := make([]techniqueRunner, 0, len(infos))

	// Pass 1: emit recommended techniques in provider's preferred order.
	for _, id := range profile.RecommendedOrder {
		techID := techniques.ID(id)
		if ineffective[techID] {
			continue
		}
		if emitted[techID] {
			continue
		}
		if runner, ok := runnerByID[techID]; ok {
			runners = append(runners, runner)
			emitted[techID] = true
		}
	}

	// Pass 2: emit remaining techniques in canonical order, skipping ineffective.
	for _, info := range infos {
		if emitted[info.ID] || ineffective[info.ID] {
			continue
		}
		runners = append(runners, runnerByID[info.ID])
		emitted[info.ID] = true
	}

	return runners
}

// ClearSystemSOCKSProxy removes the system-wide SOCKS proxy.
// Called by the guard package on cleanup.
func ClearSystemSOCKSProxy(iface string) {
	_ = platform.ClearSystemProxy(iface)
}

// ---------------------------------------------------------------------------
// System proxy management
// ---------------------------------------------------------------------------

func setSystemSOCKSProxy(iface string, port int) error {
	return setSystemProxyFn(iface, port)
}

func finalizeSuccessfulTunnelResult(iface string, result Result) Result {
	return finalizeWithProxy(result, func(port int) error { return setSystemSOCKSProxy(iface, port) })
}

func finalizeWithProxy(result Result, setProxy func(port int) error) Result {
	if !result.Success || SOCKSPort(result) == 0 {
		return result
	}

	if err := setProxy(result.Tunnel.LocalPort); err != nil {
		port := result.Tunnel.LocalPort
		result.Tunnel.Stop()
		result.Tunnel = nil
		result.Success = false
		result.Severity = ""
		result.Impact = ""
		result.Remediation = "Fix local proxy configuration permissions and retry."
		proxyErr := fmt.Sprintf("failed to configure system SOCKS proxy on port %d: %v", port, err)
		if result.Details == "" {
			result.Details = proxyErr
		} else {
			result.Details = result.Details + "; " + proxyErr
		}
	}

	return result
}

// ---------------------------------------------------------------------------
// Internet connectivity check
// ---------------------------------------------------------------------------

// internetCheckURL is the legacy single-URL probe target. It is kept as a
// test-mode escape hatch only: when non-empty, HasInternet falls back to a
// single-URL check against this URL instead of the quorum verifier. Tests
// that mock httptest servers via this variable continue to work unchanged.
//
// Production code MUST NOT set this variable. The quorum verifier in
// bypass_internet_verify.go is the authoritative reachability check; the
// single-URL path was the source of issue #31's false-positive on
// Panasonic Avionics whitelists.
var internetCheckURL = ""
var internetCheckClient = &http.Client{Timeout: 10 * time.Second}

// HasInternet reports whether the host can reach the public internet.
//
// Implementation: delegates to verifyInternetReachable, which runs a quorum
// of TLS- and content-validated probes specifically designed to reject
// captive-portal whitelists. See bypass_internet_verify.go and issue #31
// for the rationale — the original single-URL gstatic probe returned 204
// even on closed Panasonic Avionics firewalls and lied to the user.
//
// The legacy single-URL path is preserved only as a test escape hatch; it
// is NEVER taken in production where internetCheckURL is the empty string.
func HasInternet() bool {
	if internetCheckURL != "" {
		return hasInternetLegacySingleURL()
	}
	ctx, cancel := context.WithTimeout(context.Background(), internetVerifyTimeout)
	defer cancel()
	return verifyInternetReachable(ctx, nil)
}

// hasInternetLegacySingleURL is the pre-issue-#31 single-URL probe. It
// remains reachable only via tests that override internetCheckURL — see
// the comment on internetCheckURL above.
func hasInternetLegacySingleURL() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", internetCheckURL, nil)
	resp, err := internetCheckClient.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode == 204
}

// ---------------------------------------------------------------------------
// Default platform ops -- delegates to the platform package.
// The actual implementations are in platform_darwin.go / platform_linux.go.
// These stubs allow bypass to compile on any platform; the caller should
// inject a real PlatformOps at runtime.
// ---------------------------------------------------------------------------

type defaultPlatformOps struct{}

func (d *defaultPlatformOps) GetGateway(iface string) string    { return "" }
func (d *defaultPlatformOps) GetCurrentMAC(iface string) string { return "" }
func (d *defaultPlatformOps) GetArpTable() []platform.ArpEntry  { return nil }
func (d *defaultPlatformOps) SetMAC(iface, mac string) bool     { return false }
func (d *defaultPlatformOps) RenewDHCP(iface string)            {}
func (d *defaultPlatformOps) GenerateRandomMAC() string         { return platform.GenerateRandomMAC() }

// suppressLog controls whether bypass log output is suppressed (TUI mode).
var suppressLog atomic.Bool

// SetSuppressLog sets whether bypass log output is suppressed.
func SetSuppressLog(v bool) { suppressLog.Store(v) }

func logStatus(format string, args ...any) {
	if !suppressLog.Load() {
		log.Printf("  "+format, args...)
	}
}
