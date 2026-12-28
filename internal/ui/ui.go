// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package ui provides an embedded web dashboard and system tray for nowifi.
//
// The web dashboard uses Go's embed package to bundle the consumer interface.
// It binds to 127.0.0.1 only and requires a per-session CSRF token for
// state-changing actions. No frontend assets or tools are downloaded.
//
// Background goroutines (audit, diagnose, probe, reset) update the shared
// State struct, which the dashboard renders via JSON polling.
package ui

import (
	"context"
	"embed"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/failreport"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/preflight"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/report"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
)

//go:embed static/*
var staticFiles embed.FS

// State holds the dashboard state, updated by background goroutines.
type State struct {
	mu sync.RWMutex

	Status  string `json:"status"` // idle, probing, captive, diagnosing, active, error
	Message string `json:"message"`

	// WiFi info.
	Interface   string `json:"interface"`
	SSID        string `json:"ssid"`
	BSSID       string `json:"bssid"`
	Channel     string `json:"channel"`
	RSSI        int    `json:"rssi"`
	Gateway     string `json:"gateway"`
	CurrentMAC  string `json:"current_mac"`
	OriginalMAC string `json:"original_mac"`

	// Portal info.
	Portal *PortalState `json:"portal"`

	// Probe results: protocol key -> status string.
	Probes map[string]ProbeStatus `json:"probes"`
	// Exact probed open-port facts for shared feasibility rules.
	OpenPorts map[int]bool `json:"-"`

	// Bypass method feasibility (from diagnose).
	Methods []MethodState `json:"methods"`

	// Bypass attempt results (from audit).
	Bypasses []BypassState `json:"bypasses"`

	// Active tunnel info.
	ActiveTunnel *TunnelState `json:"active_tunnel"`

	// Servers configured for nowifi.
	Servers []ServerState `json:"servers"`

	// Consumer connection and recovery flow.
	Networks         []NetworkState   `json:"networks"`
	SelectedSSID     string           `json:"selected_ssid"`
	SelectedBSSID    string           `json:"selected_bssid"`
	Connection       *ActionState     `json:"connection,omitempty"`
	Recovery         *ActionState     `json:"recovery,omitempty"`
	ResumeAvailable  bool             `json:"resume_available"`
	MonitorLimit     string           `json:"monitor_limit"`
	Preflight        preflight.Report `json:"preflight"`
	Wizard           WizardState      `json:"wizard"`
	PendingForensics int              `json:"pending_forensics"`
	Forensics        []ForensicState  `json:"forensics"`

	// A selected active bypass method waits here for an explicit decision.
	PendingApproval *ApprovalState `json:"pending_approval,omitempty"`
	Consent         ConsentState   `json:"consent"`

	// Log lines.
	Log []string `json:"log"`

	selectedTarget *crack.WifiTarget
	approval       *pendingApproval
}

// WizardState reports the guided first-run setup progress. The wizard stays
// active until setup_done is saved; the stage is the first unfinished
// prerequisite. Stages run privilege (when missing) -> consent -> done; the
// final network choice stays with the dashboard's connect section.
type WizardState struct {
	Active    bool   `json:"active"`
	Stage     string `json:"stage"`
	Completed bool   `json:"completed"`
}

const (
	wizardStagePrivilege = "privilege"
	wizardStageConsent   = "consent"
	wizardStageDone      = "done"
)

// PortalState holds detected captive portal info.
type PortalState struct {
	IsCaptive   bool     `json:"is_captive"`
	Type        string   `json:"type"`
	Vendor      string   `json:"vendor"`
	AuthMethods []string `json:"auth_methods"`
	PortalURL   string   `json:"portal_url"`
	Connection  string   `json:"connection"`
	Summary     string   `json:"summary"`
}

// ServerState is a configured server shown without credentials.
type ServerState struct {
	Name string `json:"name"`
	Host string `json:"host"`
}

// Options connects the dashboard to the CLI's configuration and diagnosis.
type Options struct {
	// TunnelHost is the configured tunnel server to probe.
	TunnelHost string
	Servers    []ServerState
	// Describe explains the connection state.
	Describe func(*detect.PortalInfo) (state, summary string)
	// Signals adds configured-server facts to the feasibility assessment.
	Signals func(*probe.ProbeResults, *detect.PortalInfo) techniques.BypassTechniqueSignals
}

var options Options

// Configure sets the dashboard's integration with the CLI. Call it before Serve.
func Configure(o Options) {
	options = o
	state.mu.Lock()
	state.Servers = o.Servers
	state.mu.Unlock()
}

// ProbeStatus holds the status and detail for a single protocol probe.
type ProbeStatus struct {
	Status  string `json:"status"` // pending, running, open, closed, skipped
	Details string `json:"details"`
}

// MethodState holds bypass method feasibility info.
type MethodState struct {
	Number        int    `json:"number"`
	Name          string `json:"name"`
	Feasible      bool   `json:"feasible"`
	Confidence    string `json:"confidence"` // HIGH, MEDIUM, LOW
	Reason        string `json:"reason"`
	Risk          string `json:"risk"`
	Labels        string `json:"labels,omitempty"`
	VictimImpact  string `json:"victim_impact"`
	DetectionRisk string `json:"detection_risk"`
}

// BypassState holds the result of a bypass attempt.
type BypassState struct {
	Method   string `json:"method"`
	Success  bool   `json:"success"`
	Severity string `json:"severity"`
	Details  string `json:"details"`
}

// TunnelState holds info about the active tunnel.
type TunnelState struct {
	Method string `json:"method"`
	Port   int    `json:"port"`
}

// ProbeNames defines the display order and labels for probes.
var ProbeNames = []struct {
	Key  string
	Name string
}{
	{"dns", "DNS (UDP/53)"},
	{"icmp", "ICMP (ping)"},
	{"ipv6", "IPv6"},
	{"cloudflare", "HTTPS (Cloudflare)"},
	{"quic", "QUIC (UDP/443)"},
	{"ntp", "NTP (UDP/123)"},
	{"doh", "DoH (HTTPS)"},
	{"whitelists", "Whitelist domains"},
	{"ports", "Open ports"},
	{"tunnel_server", "Tunnel server"},
}

// Global shared state instance.
var state = &State{
	Status:           "idle",
	Probes:           make(map[string]ProbeStatus),
	RSSI:             -99,
	MonitorLimit:     monitorModeLimit(),
	PendingForensics: failreport.PendingCount(),
}

// AppendLog adds a timestamped message to the log.
func AppendLog(msg string) {
	state.mu.Lock()
	defer state.mu.Unlock()
	ts := time.Now().Format("15:04:05")
	state.Log = append(state.Log, fmt.Sprintf("[%s] %s", ts, redactText(msg)))
	if len(state.Log) > 300 {
		state.Log = state.Log[len(state.Log)-200:]
	}
}

var ifaceMu sync.RWMutex

// SetInterface selects the network interface the dashboard inspects.
func SetInterface(name string) {
	ifaceMu.Lock()
	dashboardInterface = name
	ifaceMu.Unlock()
}

func dashboardRequestGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				http.Error(w, "forbidden request origin", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Serve starts the dashboard on the detected default interface.
func Serve(port int) error {
	return ServeOnInterface(port, platform.DefaultWiFiInterface())
}

// ServeOnInterface starts the loopback dashboard on an explicit interface.
func ServeOnInterface(port int, iface string) error {
	if iface == "" {
		iface = platform.DefaultWiFiInterface()
	}
	SetInterface(iface)
	ln, err := Listen(port)
	if err != nil {
		return err
	}
	return ServeListener(ln)
}

// Listen opens the dashboard's loopback listener.
func Listen(port int) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

// ServeListener runs the consumer dashboard on ln.
func ServeListener(ln net.Listener) error {
	server, err := newDashboardServer()
	if err != nil {
		return fmt.Errorf("initialize dashboard: %w", err)
	}
	gatherWifiInfo()
	fmt.Printf("Dashboard: http://%s\n", ln.Addr())
	srv := &http.Server{
		Handler:           dashboardRequestGuard(server.routes()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return srv.Serve(ln)
}

// Background tasks.

func gatherWifiInfo() {
	state.mu.Lock()
	state.Interface = dashboardInterface
	state.mu.Unlock()
	wifi, err := platform.GetWifiInfo(dashboardInterface)
	if err == nil && wifi != nil {
		ssid := wifi.SSID
		if ssid == platform.UnknownSSID {
			ssid = "unknown"
		}
		if ssid == platform.RedactedSSID {
			ssid = "hidden by macOS"
			if wifi.NameHint != "" {
				ssid += " (possibly " + wifi.NameHint + ")"
			}
		}
		state.mu.Lock()
		state.SSID = ssid
		state.BSSID = wifi.BSSID
		state.Channel = wifi.Channel
		state.RSSI = wifi.RSSI
		state.mu.Unlock()
		AppendLog(fmt.Sprintf("WiFi: %s (RSSI: %d dBm)", ssid, wifi.RSSI))
	} else {
		state.mu.Lock()
		state.SSID, state.BSSID, state.Channel, state.RSSI = "", "", "", -99
		state.mu.Unlock()
		AppendLog("WiFi: not connected")
	}

	gw, err := platform.GetGateway(dashboardInterface)
	if err != nil {
		gw = ""
	}
	state.mu.Lock()
	state.Gateway = gw
	state.mu.Unlock()
	AppendLog(fmt.Sprintf("Gateway: %s", gw))

	mac, err := platform.GetCurrentMAC(dashboardInterface)
	if err == nil {
		state.mu.Lock()
		state.CurrentMAC = mac
		if state.OriginalMAC == "" {
			state.OriginalMAC = mac
		}
		state.mu.Unlock()
	}
}

func checkPortal() *detect.PortalInfo {
	AppendLog("Checking the connection...")
	portal := detect.DetectPortal(dashboardInterface)
	if portal == nil {
		return nil
	}
	ps := &PortalState{
		IsCaptive:   portal.IsCaptive,
		Type:        report.PortalTypeLabel(string(portal.Type)),
		Vendor:      portal.Vendor,
		AuthMethods: portal.AuthMethods,
		PortalURL:   redactText(portal.PortalURL),
		Connection:  "online",
		Summary:     "No captive portal detected",
	}
	if portal.IsCaptive {
		ps.Connection, ps.Summary = "login_required", "Captive portal detected"
	}
	if options.Describe != nil {
		ps.Connection, ps.Summary = options.Describe(portal)
	}
	if ps.Connection == "offline" {
		ps.IsCaptive, ps.Type = false, ""
	}
	state.mu.Lock()
	state.Portal = ps
	state.mu.Unlock()
	AppendLog("Connection: " + ps.Summary)
	return portal
}

func setProbeStatus(key, status, details string) {
	state.mu.Lock()
	state.Probes[key] = ProbeStatus{Status: status, Details: details}
	state.mu.Unlock()
}

func runProbeBackground() {
	defer func() {
		if r := recover(); r != nil {
			state.mu.Lock()
			state.Status = "error"
			state.mu.Unlock()
			AppendLog(fmt.Sprintf("Error: %v", r))
		}
	}()

	gatherWifiInfo()
	checkPortal()

	// Initialize all probes as pending.
	for _, p := range ProbeNames {
		setProbeStatus(p.Key, "pending", "")
	}

	runProbesIncremental()

	state.mu.Lock()
	state.Status = "idle"
	state.mu.Unlock()
	AppendLog("Probe complete.")
}

// runProbesIncremental runs the bounded probe suite, publishes per-protocol
// status, and returns both the native bypass input and the raw probe facts.
func runProbesIncremental() (*bypass.ProbeResults, *probe.ProbeResults) {
	AppendLog("Running bounded protocol probes; completed results may be reused briefly.")
	raw := probe.ProbeAllWithOptions(context.Background(), probe.ProbeOptions{
		Interface: dashboardInterface, Stealth: false, Timeout: 90 * time.Second,
		Parallel: 4, UseCache: true,
	})
	publishProbeResults(raw)
	AppendLog("Protocol probes complete.")
	return convertProbeResults(raw), raw
}

func runDiagnoseBackground() {
	defer func() {
		if r := recover(); r != nil {
			state.mu.Lock()
			state.Status = "error"
			state.mu.Unlock()
			AppendLog(fmt.Sprintf("Error: %v", r))
		}
	}()

	gatherWifiInfo()
	portal := checkPortal()

	// Initialize and run probes.
	for _, p := range ProbeNames {
		setProbeStatus(p.Key, "pending", "")
	}
	_, raw := runProbesIncremental()

	// Assess bypass methods (read-only).
	AppendLog("Assessing bypass methods (read-only)...")
	var methods []MethodState
	if options.Signals != nil && portal != nil {
		methods = methodStates(options.Signals(raw, portal))
	} else {
		methods = assessMethods()
	}
	state.mu.Lock()
	state.Methods = methods
	state.mu.Unlock()
	feasible := 0
	for _, m := range methods {
		if m.Feasible {
			feasible++
		}
	}
	AppendLog(fmt.Sprintf("Assessment: %d/%d methods feasible", feasible, len(methods)))

	state.mu.Lock()
	state.Status = "idle"
	state.mu.Unlock()
	AppendLog("Diagnosis complete.")
}

func runAuditBackground(autopilot bool) {
	defer func() {
		if r := recover(); r != nil {
			state.mu.Lock()
			state.Status = "error"
			state.mu.Unlock()
			AppendLog(fmt.Sprintf("Error: %v", r))
		}
	}()

	gatherWifiInfo()
	portal := portalCheckFn()

	// Probe first. The native bypass engine consumes these exact results.
	for _, p := range ProbeNames {
		setProbeStatus(p.Key, "pending", "")
	}
	probeResults, _ := probeSuiteFn()

	methods := assessMethods()
	state.mu.Lock()
	state.Methods = methods
	state.mu.Unlock()

	if portal == nil || !portal.IsCaptive {
		state.mu.Lock()
		state.Status = "idle"
		state.Message = "No captive portal detected; no active bypass was needed"
		state.mu.Unlock()
		AppendLog("No captive portal detected. Network appears open.")
		return
	}

	cfg, err := loadConfigFn()
	if err != nil || cfg == nil {
		cfg = config.Defaults()
	}
	state.mu.Lock()
	state.Consent = ConsentState{
		AutoAcceptTerms: cfg.AutoAcceptTerms,
		AutoRegister:    cfg.AutoRegister,
		AllowDisruption: cfg.AllowDisruption,
	}
	state.Status = "bypassing"
	if autopilot {
		state.Message = "Probe complete; safe autopilot methods run without per-method prompts"
	} else {
		state.Message = "Probe complete; every selected active method requires approval"
	}
	state.Bypasses = nil
	state.mu.Unlock()
	if autopilot {
		AppendLog("Running native bypass pipeline in autopilot mode; attempted methods stay logged")
	} else {
		AppendLog("Running native bypass pipeline with per-method approval")
	}
	results := runBypassesFn(probeResults, dashboardBypassConfig(portal, cfg, autopilot), &dashboardPlatformOps{})
	recordBypassResults(results)
}

// ConnectNowOrHint runs the one-click autopilot audit: safe methods get you
// online without per-method approval prompts. It acts only when the device
// has a Wi-Fi association and no operation or approval is pending; it reports
// whether it acted, so callers can fall back to pointing the user at network
// selection when there is no association.
func ConnectNowOrHint() bool {
	state.mu.Lock()
	associated := state.SSID != ""
	canRun := associated && (state.Status == "idle" || state.Status == "error") && state.approval == nil
	if canRun {
		state.Status = "probing"
		state.Message = ""
	}
	state.mu.Unlock()
	if !canRun {
		if associated {
			AppendLog("Connect now deferred: already busy")
		}
		return false
	}
	go runAuditBackground(true)
	return true
}

func runResetBackground() {
	state.mu.Lock()
	approvalPending := state.approval != nil
	canReset := state.Status == "idle" || state.Status == "error" || state.Status == "active" || state.Status == "resetting"
	if canReset && !approvalPending {
		state.Status = "resetting"
	}
	state.mu.Unlock()
	if approvalPending {
		AppendLog("Reset deferred: resolve the pending method approval first")
		return
	}
	if !canReset {
		AppendLog("Reset deferred: wait for the current operation to finish")
		return
	}
	AppendLog("Cleaning up active bypass resources...")
	cleanupActiveBypass()
	state.mu.Lock()
	originalMAC := state.OriginalMAC
	state.mu.Unlock()
	if originalMAC != "" {
		if err := platform.SetMAC(dashboardInterface, originalMAC); err != nil {
			AppendLog("MAC restore warning: " + redactText(err.Error()))
		}
	}
	if err := platform.FlushDNS(); err != nil {
		AppendLog("DNS cleanup warning: " + redactText(err.Error()))
	}
	if err := platform.RenewDHCP(dashboardInterface); err != nil {
		AppendLog("DHCP cleanup warning: " + redactText(err.Error()))
	}
	state.mu.Lock()
	state.Status = "idle"
	state.Portal = nil
	state.Probes = make(map[string]ProbeStatus)
	state.Methods = nil
	state.Bypasses = nil
	state.ActiveTunnel = nil
	state.OpenPorts = nil
	state.Networks = nil
	state.SelectedSSID = ""
	state.SelectedBSSID = ""
	state.selectedTarget = nil
	state.Connection = nil
	state.Recovery = nil
	state.Message = "Network cleanup complete"
	state.PendingForensics = pendingCountFn()
	state.mu.Unlock()
	AppendLog("Network cleanup complete")
}

// assessMethods returns a feasibility assessment derived from the shared
// technique registry.
func assessMethods() []MethodState {
	state.mu.RLock()
	probes := state.Probes
	openPorts := state.OpenPorts
	portal := state.Portal
	state.mu.RUnlock()

	isOpen := func(key string) bool {
		p, ok := probes[key]
		return ok && p.Status == "open"
	}

	return methodStates(techniques.BypassTechniqueSignals{
		PortalDetected:     portal != nil && portal.IsCaptive,
		IPv6Open:           isOpen("ipv6"),
		DNSOpen:            isOpen("dns"),
		ICMPOpen:           isOpen("icmp"),
		CloudflareOpen:     isOpen("cloudflare"),
		QUICOpen:           isOpen("quic"),
		NTPOpen:            isOpen("ntp"),
		DoHOpen:            isOpen("doh"),
		WhitelistReachable: isOpen("whitelists"),
		HTTP443Open:        openPorts != nil && openPorts[443],
		HTTP8080Open:       openPorts != nil && openPorts[8080],
	})
}

func methodStates(signals techniques.BypassTechniqueSignals) []MethodState {
	assessments := techniques.AssessBypassTechniques(signals)

	methods := make([]MethodState, len(assessments))
	for i, assessment := range assessments {
		methods[i] = MethodState{
			Number:        assessment.Number,
			Name:          assessment.Name,
			Feasible:      assessment.Feasible,
			Confidence:    assessment.Confidence,
			Reason:        assessment.Reason,
			Risk:          assessment.Risk,
			Labels:        strings.Join(techniques.Labels(assessment.BypassTechniqueInfo), ", "),
			VictimImpact:  string(assessment.VictimImpact),
			DetectionRisk: string(assessment.DetectionRisk),
		}
	}

	return methods
}
