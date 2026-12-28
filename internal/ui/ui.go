// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package ui provides an embedded web dashboard and system tray for nowifi.
//
// The web dashboard uses Go's embed package to bundle a single-page HTML
// application that polls /api/state for real-time updates. It binds to
// 127.0.0.1 only and accepts actions only from its own page.
//
// Background goroutines (check, diagnose, probe) update the shared
// State struct, which the dashboard renders via JSON polling.
package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/report"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
)

//go:embed static/*
var staticFiles embed.FS

// State holds the dashboard state, updated by background goroutines.
type State struct {
	mu sync.RWMutex

	Status  string `json:"status"` // idle, checking, probing, diagnosing, error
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

	// Servers configured for nowifi.
	Servers []ServerState `json:"servers"`

	// Log lines.
	Log []string `json:"log"`
}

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
	Number     int    `json:"number"`
	Name       string `json:"name"`
	Feasible   bool   `json:"feasible"`
	Confidence string `json:"confidence"` // HIGH, MEDIUM, LOW
	Reason     string `json:"reason"`
	Risk       string `json:"risk"`
	Labels     string `json:"labels,omitempty"`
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
	Status: "idle",
	Probes: make(map[string]ProbeStatus),
	RSSI:   -99,
}

// AppendLog adds a timestamped message to the log.
func AppendLog(msg string) {
	state.mu.Lock()
	defer state.mu.Unlock()
	ts := time.Now().Format("15:04:05")
	state.Log = append(state.Log, fmt.Sprintf("[%s] %s", ts, msg))
	if len(state.Log) > 300 {
		state.Log = state.Log[len(state.Log)-200:]
	}
}

var (
	ifaceMu   sync.RWMutex
	ifaceName string
)

// SetInterface selects the network interface the dashboard inspects.
func SetInterface(name string) {
	ifaceMu.Lock()
	ifaceName = name
	ifaceMu.Unlock()
}

func iface() string {
	ifaceMu.RLock()
	name := ifaceName
	ifaceMu.RUnlock()
	if name == "" {
		name = platform.DefaultInterface()
		SetInterface(name)
	}
	return name
}

// Serve starts the web dashboard on the given port, bound to 127.0.0.1.
func Serve(port int) error {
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

// ServeListener runs the dashboard on ln and checks the connection once.
func ServeListener(ln net.Listener) error {
	fmt.Printf("Dashboard: http://%s\n", ln.Addr())
	begin("checking", runCheckBackground)
	srv := &http.Server{
		Handler:           newHandler(ln.Addr().(*net.TCPAddr).Port),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return srv.Serve(ln)
}

const dashboardHeader = "X-Nowifi-Token"

// newHandler builds the dashboard routes. Only requests addressed to this
// loopback listener are served, and actions need the token embedded in the
// dashboard page.
func newHandler(port int) http.Handler {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	token := hex.EncodeToString(buf)
	page, _ := staticFiles.ReadFile("static/index.html")
	page = bytes.Replace(page, []byte("__NOWIFI_TOKEN__"), []byte(token), 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
	mux.HandleFunc("/api/state", handleState)
	mux.HandleFunc("/api/check", action("checking", runCheckBackground))
	mux.HandleFunc("/api/diagnose", action("diagnosing", runDiagnoseBackground))
	mux.HandleFunc("/api/probe", action("probing", runProbeBackground))
	mux.HandleFunc("/api/clear", handleClear)

	p := strconv.Itoa(port)
	hosts := map[string]bool{"127.0.0.1:" + p: true, "localhost:" + p: true}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if !hosts[r.Host] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
			if r.Method != http.MethodGet && subtle.ConstantTimeCompare([]byte(r.Header.Get(dashboardHeader)), []byte(token)) != 1 {
				http.Error(w, "missing dashboard token", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func handleState(w http.ResponseWriter, r *http.Request) {
	state.mu.RLock()
	defer state.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(state); err != nil {
		http.Error(w, "failed to encode state", http.StatusInternalServerError)
	}
}

func action(status string, task func()) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		if !begin(status, task) {
			http.Error(w, "busy", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, `{"ok":true}`)
	}
}

// begin starts task in the background unless another task is running.
func begin(status string, task func()) bool {
	state.mu.Lock()
	if state.Status != "idle" && state.Status != "error" {
		state.mu.Unlock()
		return false
	}
	state.Status = status
	state.mu.Unlock()
	go task()
	return true
}

func handleClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !clearResults() {
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprint(w, `{"ok":true}`)
}

// Background tasks.

func gatherWifiInfo() {
	name := iface()
	state.mu.Lock()
	state.Interface = name
	state.mu.Unlock()
	wifi, err := platform.GetWifiInfo(name)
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

	gw, err := platform.GetGateway(name)
	if err != nil {
		gw = ""
	}
	state.mu.Lock()
	state.Gateway = gw
	state.mu.Unlock()
	AppendLog(fmt.Sprintf("Gateway: %s", gw))

	mac, err := platform.GetCurrentMAC(iface())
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
	portal := detect.DetectPortal(iface())
	if portal == nil {
		return nil
	}
	ps := &PortalState{
		IsCaptive:   portal.IsCaptive,
		Type:        report.PortalTypeLabel(string(portal.Type)),
		Vendor:      portal.Vendor,
		AuthMethods: portal.AuthMethods,
		PortalURL:   portal.PortalURL,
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

	// Run probes one by one with status updates.
	runProbesIncremental()

	state.mu.Lock()
	state.Status = "idle"
	state.mu.Unlock()
	AppendLog("Probe complete.")
}

func runProbesIncremental() *probe.ProbeResults {
	results := &probe.ProbeResults{}
	// DNS
	setProbeStatus("dns", "running", "")
	AppendLog("Probing DNS...")
	dns := probe.ProbeDNS(false)
	results.DNS = dns
	s := "closed"
	if dns.IsOpen {
		s = "open"
	}
	setProbeStatus("dns", s, dns.Details)
	AppendLog(fmt.Sprintf("  DNS: %s -- %s", statusLabel(dns.IsOpen), dns.Details))

	// ICMP
	setProbeStatus("icmp", "running", "")
	AppendLog("Probing ICMP...")
	icmp := probe.ProbeICMP(false)
	results.ICMP = icmp
	s = "closed"
	if icmp.IsOpen {
		s = "open"
	}
	setProbeStatus("icmp", s, icmp.Details)
	AppendLog(fmt.Sprintf("  ICMP: %s -- %s", statusLabel(icmp.IsOpen), icmp.Details))

	// IPv6
	setProbeStatus("ipv6", "running", "")
	AppendLog("Probing IPv6...")
	ipv6 := probe.ProbeIPv6(iface())
	results.IPv6 = ipv6
	s = "closed"
	if ipv6.IsOpen {
		s = "open"
	}
	setProbeStatus("ipv6", s, ipv6.Details)
	AppendLog(fmt.Sprintf("  IPv6: %s -- %s", statusLabel(ipv6.IsOpen), ipv6.Details))

	// HTTPS (Cloudflare)
	setProbeStatus("cloudflare", "running", "")
	AppendLog("Probing HTTPS (Cloudflare)...")
	cf := probe.ProbeHTTPS("https://1.1.1.1", "Cloudflare")
	results.Cloudflare = cf
	s = "closed"
	if cf.IsOpen {
		s = "open"
	}
	setProbeStatus("cloudflare", s, cf.Details)
	AppendLog(fmt.Sprintf("  HTTPS: %s -- %s", statusLabel(cf.IsOpen), cf.Details))

	// QUIC
	setProbeStatus("quic", "running", "")
	AppendLog("Probing QUIC...")
	quic := probe.ProbeQUIC("1.1.1.1", false)
	results.QUIC = quic
	s = "closed"
	if quic.IsOpen {
		s = "open"
	}
	setProbeStatus("quic", s, quic.Details)
	AppendLog(fmt.Sprintf("  QUIC: %s -- %s", statusLabel(quic.IsOpen), quic.Details))

	// NTP
	setProbeStatus("ntp", "running", "")
	AppendLog("Probing NTP...")
	ntp := probe.ProbeNTP(false)
	results.NTP = ntp
	s = "closed"
	if ntp.IsOpen {
		s = "open"
	}
	setProbeStatus("ntp", s, ntp.Details)
	AppendLog(fmt.Sprintf("  NTP: %s -- %s", statusLabel(ntp.IsOpen), ntp.Details))

	// DoH
	setProbeStatus("doh", "running", "")
	AppendLog("Probing DoH...")
	doh := probe.ProbeDoH(false)
	results.DoH = doh
	s = "closed"
	if doh.IsOpen {
		s = "open"
	}
	setProbeStatus("doh", s, doh.Details)
	AppendLog(fmt.Sprintf("  DoH: %s -- %s", statusLabel(doh.IsOpen), doh.Details))

	// Whitelists
	setProbeStatus("whitelists", "running", "")
	AppendLog("Probing whitelist domains...")
	wl := probe.ProbeWhitelists(false)
	results.Whitelists = wl
	openCount := 0
	for _, w := range wl {
		if w.IsOpen {
			openCount++
		}
	}
	s = "closed"
	if openCount > 0 {
		s = "open"
	}
	setProbeStatus("whitelists", s, fmt.Sprintf("%d/%d accessible", openCount, len(wl)))
	AppendLog(fmt.Sprintf("  Whitelists: %d/%d accessible", openCount, len(wl)))

	// Ports
	setProbeStatus("ports", "running", "")
	AppendLog("Probing outbound ports...")
	ports := probe.ProbePorts("1.1.1.1", false)
	results.OpenPorts = ports
	openPorts := 0
	exactOpenPorts := make(map[int]bool)
	for _, p := range ports {
		if p.IsOpen {
			openPorts++
			exactOpenPorts[p.Port] = true
		}
	}
	s = "closed"
	if openPorts > 0 {
		s = "open"
	}
	state.mu.Lock()
	state.OpenPorts = exactOpenPorts
	state.mu.Unlock()
	setProbeStatus("ports", s, fmt.Sprintf("%d open", openPorts))
	AppendLog(fmt.Sprintf("  Ports: %d open", openPorts))

	if host := options.TunnelHost; host != "" {
		setProbeStatus("tunnel_server", "running", "")
		AppendLog("Probing tunnel server " + host + "...")
		results.TunnelServerPorts = probe.ProbeTunnelServer(host, false)
		n := 0
		for _, p := range results.TunnelServerPorts {
			if p.IsOpen {
				n++
			}
		}
		s = "closed"
		if n > 0 {
			s = "open"
		}
		setProbeStatus("tunnel_server", s, fmt.Sprintf("%s: %d ports open", host, n))
		AppendLog(fmt.Sprintf("  Tunnel server: %d ports open", n))
	} else {
		setProbeStatus("tunnel_server", "skipped", "No tunnel server configured")
	}

	AppendLog("All probes complete.")
	return results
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
	results := runProbesIncremental()

	// Assess bypass methods (read-only).
	AppendLog("Assessing bypass methods (read-only)...")
	var methods []MethodState
	if options.Signals != nil && portal != nil {
		methods = methodStates(options.Signals(results, portal))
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

// runCheckBackground refreshes the network overview and portal status.
func runCheckBackground() {
	defer func() {
		if r := recover(); r != nil {
			state.mu.Lock()
			state.Status = "error"
			state.mu.Unlock()
			AppendLog(fmt.Sprintf("Error: %v", r))
		}
	}()

	gatherWifiInfo()
	if portal := checkPortal(); portal != nil && portal.IsCaptive && !portal.Offline {
		AppendLog("The dashboard is read-only; run `sudo nowifi` in a terminal to act.")
	}

	state.mu.Lock()
	state.Status = "idle"
	state.mu.Unlock()
	AppendLog("Connection check complete.")
}

// clearResults empties the dashboard. It does not change network settings.
func clearResults() bool {
	state.mu.Lock()
	if state.Status != "idle" && state.Status != "error" {
		state.mu.Unlock()
		return false
	}
	state.Status = "idle"
	state.Portal = nil
	state.Probes = make(map[string]ProbeStatus)
	state.Methods = nil
	state.OpenPorts = nil
	state.Message = ""
	state.mu.Unlock()
	AppendLog("Results cleared. Network settings were not changed.")
	return true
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
			Number:     assessment.Number,
			Name:       assessment.Name,
			Feasible:   assessment.Feasible,
			Confidence: assessment.Confidence,
			Reason:     assessment.Reason,
			Risk:       assessment.Risk,
			Labels:     strings.Join(techniques.Labels(assessment.BypassTechniqueInfo), ", "),
		}
	}

	return methods
}

func statusLabel(isOpen bool) string {
	if isOpen {
		return "OPEN"
	}
	return "CLOSED"
}

// trayStatus describes the dashboard state for the menu bar.
func trayStatus() (title, line string, busy bool) {
	state.mu.RLock()
	defer state.mu.RUnlock()
	switch state.Status {
	case "checking", "probing", "diagnosing":
		return "NW …", "Working: " + state.Status, true
	case "error":
		return "NW !", "The last check failed. Open the dashboard for details.", false
	}
	if state.Portal == nil {
		return "NW", "Connection not checked", false
	}
	switch state.Portal.Connection {
	case "online":
		return "NW ✓", "Online", false
	case "offline":
		return "NW ×", "Offline", false
	case "blocked":
		return "NW !", "Internet traffic is blocked", false
	default:
		return "NW !", "Login required", false
	}
}
