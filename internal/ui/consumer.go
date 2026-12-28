// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/failreport"
	"github.com/MikkoParkkola/nowifi/internal/history"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/preflight"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/MikkoParkkola/nowifi/internal/tunnel"
)

const (
	csrfHeader      = "X-Nowifi-CSRF"
	maxRequestBytes = 4096
)

var dashboardInterface string

// NetworkState is the safe, user-selected subset of a scanned Wi-Fi target.
type NetworkState struct {
	SSID     string `json:"ssid"`
	BSSID    string `json:"bssid"`
	Channel  int    `json:"channel"`
	Security string `json:"security"`
	Signal   int    `json:"signal"`
	Open     bool   `json:"open"`
}

// ActionState reports progress and outcomes without ever serializing a
// recovered password or other credential.
type ActionState struct {
	Status    string `json:"status"`
	SSID      string `json:"ssid"`
	Message   string `json:"message"`
	Recovered bool   `json:"recovered,omitempty"`
	Connected bool   `json:"connected,omitempty"`
}

// ApprovalState is the canonical active-technique disclosure presented to the
// user immediately before the technique runs.
type ApprovalState struct {
	ID             uint64 `json:"id"`
	Name           string `json:"name"`
	Reason         string `json:"reason"`
	Risk           string `json:"risk"`
	VictimImpact   string `json:"victim_impact"`
	DetectionRisk  string `json:"detection_risk"`
	RequiresServer bool   `json:"requires_server"`
}

// ConsentState makes previously saved consent visible before an audit. The
// bypass engine still requires a fresh per-method approval for every attempt.
type ConsentState struct {
	AutoAcceptTerms bool `json:"auto_accept_terms"`
	AutoRegister    bool `json:"auto_register"`
	AllowDisruption bool `json:"allow_disruption"`
}

type pendingApproval struct {
	id       uint64
	decision chan bool
}

type dashboardServer struct {
	csrfToken string
}

var approvalCounter atomic.Uint64

var (
	scanTargetsFn  = scanForConsumer
	joinWiFiFn     = joinForConsumer
	recoverWiFiFn  = recoverForConsumer
	loadConfigFn   = config.Load
	saveConfigFn   = config.Save
	portalCheckFn  = checkPortal
	probeSuiteFn   = runProbesIncremental
	runBypassesFn  = bypass.RunBypasses
	pendingCountFn = failreport.PendingCount
	activeCleanup  io.Closer
	activeTunnel   *tunnel.Handle
)

// configWriteMu serializes the dashboard's load-modify-save config writes.
var configWriteMu sync.Mutex

// urlUserinfoRE removes URL userinfo before any portal, endpoint, result, or
// log text reaches the browser. Credentials must never be rendered or logged.
var urlUserinfoRE = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@`)

func redactText(text string) string {
	return urlUserinfoRE.ReplaceAllString(text, `${1}[redacted]@`)
}

func newDashboardServer() (*dashboardServer, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}
	if cfg, err := loadConfigFn(); err == nil && cfg != nil {
		state.mu.Lock()
		state.Consent = ConsentState{
			AutoAcceptTerms: cfg.AutoAcceptTerms,
			AutoRegister:    cfg.AutoRegister,
			AllowDisruption: cfg.AllowDisruption,
		}
		state.mu.Unlock()
	}
	state.mu.Lock()
	state.PendingForensics = pendingCountFn()
	state.Preflight = preflight.Assess(dashboardInterface)
	state.mu.Unlock()
	refreshWizard()
	refreshForensics()
	return &dashboardServer{csrfToken: base64.RawURLEncoding.EncodeToString(tokenBytes)}, nil
}

// wizardFrom derives the wizard view from the persisted setup flag and the
// current preflight privileges. The wizard stays active until setup_done is
// saved; the stage is the first unfinished prerequisite.
func wizardFrom(setupDone, privileged bool) WizardState {
	w := WizardState{Active: !setupDone, Completed: setupDone}
	switch {
	case setupDone:
		w.Stage = wizardStageDone
	case !privileged:
		w.Stage = wizardStagePrivilege
	default:
		w.Stage = wizardStageConsent
	}
	return w
}

// refreshWizard recomputes the wizard state from the saved config and the
// current preflight report.
func refreshWizard() {
	cfg, err := loadConfigFn()
	if err != nil || cfg == nil {
		cfg = config.Defaults()
	}
	state.mu.Lock()
	state.Wizard = wizardFrom(cfg.SetupDone, state.Preflight.Privileged)
	state.mu.Unlock()
}

// setupRequest carries the guided-setup decision. Pointer booleans keep
// absent fields distinct from an explicit false.
type setupRequest struct {
	Confirm         bool  `json:"confirm"`
	Skip            bool  `json:"skip"`
	AutoAcceptTerms *bool `json:"auto_accept_terms"`
	AutoRegister    *bool `json:"auto_register"`
	AllowDisruption *bool `json:"allow_disruption"`
}

// handleSetup saves the first-run consent decision (or skips it) and marks
// setup done. This is the dashboard's only config-write path.
func (s *dashboardServer) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request setupRequest
	if !decodeRequest(w, r, &request) {
		return
	}
	if !request.Confirm {
		http.Error(w, "explicit confirmation required", http.StatusBadRequest)
		return
	}
	configWriteMu.Lock()
	cfg, err := loadConfigFn()
	if err != nil || cfg == nil {
		cfg = config.Defaults()
	}
	if !request.Skip {
		if request.AutoAcceptTerms != nil {
			cfg.AutoAcceptTerms = *request.AutoAcceptTerms
		}
		if request.AutoRegister != nil {
			cfg.AutoRegister = *request.AutoRegister
		}
		if request.AllowDisruption != nil {
			cfg.AllowDisruption = *request.AllowDisruption
		}
	}
	cfg.SetupDone = true
	if err := saveConfigFn(cfg); err != nil {
		configWriteMu.Unlock()
		http.Error(w, "could not save setup", http.StatusInternalServerError)
		return
	}
	configWriteMu.Unlock()
	if !request.Skip {
		state.mu.Lock()
		state.Consent = ConsentState{
			AutoAcceptTerms: cfg.AutoAcceptTerms,
			AutoRegister:    cfg.AutoRegister,
			AllowDisruption: cfg.AllowDisruption,
		}
		state.mu.Unlock()
	}
	if request.Skip {
		AppendLog("Setup saved (skipped consent choices)")
	} else {
		AppendLog("Setup saved: consent choices recorded")
	}
	refreshWizard()
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *dashboardServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/audit", s.handleAudit)
	mux.HandleFunc("/api/diagnose", s.handleDiagnose)
	mux.HandleFunc("/api/probe", s.handleProbe)
	mux.HandleFunc("/api/reset", s.handleReset)
	mux.HandleFunc("/api/networks/scan", s.handleNetworkScan)
	mux.HandleFunc("/api/networks/select", s.handleNetworkSelect)
	mux.HandleFunc("/api/connect", s.handleConnect)
	mux.HandleFunc("/api/recover", s.handleRecover)
	mux.HandleFunc("/api/approval", s.handleApproval)
	mux.HandleFunc("/api/setup", s.handleSetup)
	mux.HandleFunc("/api/forensics/preview", s.handleForensicPreview)
	mux.HandleFunc("/api/forensics/export", s.handleForensicExport)
	mux.HandleFunc("/api/forensics/delete", s.handleForensicDelete)
	mux.HandleFunc("/api/forensics/submit", s.handleForensicSubmit)
	mux.HandleFunc("/api/privilege/install", s.handlePrivilegeInstall)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		mux.ServeHTTP(w, r)
	})
}

func (s *dashboardServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	data, err := staticFiles.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "index.html not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *dashboardServer) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	state.mu.RLock()
	defer state.mu.RUnlock()
	_ = json.NewEncoder(w).Encode(struct {
		*State
		CSRFToken string `json:"csrf_token"`
	}{State: state, CSRFToken: s.csrfToken})
}

func (s *dashboardServer) validMutation(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return false
	}
	provided := r.Header.Get(csrfHeader)
	if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(s.csrfToken)) != 1 {
		http.Error(w, "valid CSRF token required", http.StatusForbidden)
		return false
	}
	return true
}

func decodeRequest(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		http.Error(w, "invalid JSON request", http.StatusBadRequest)
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "one JSON request required", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *dashboardServer) startAction(w http.ResponseWriter, r *http.Request, status string, confirmed bool, run func()) {
	if !s.validMutation(w, r) {
		return
	}
	if confirmed {
		var request struct {
			Confirm bool `json:"confirm"`
		}
		if !decodeRequest(w, r, &request) {
			return
		}
		if !request.Confirm {
			http.Error(w, "explicit confirmation required", http.StatusBadRequest)
			return
		}
	}
	state.mu.Lock()
	if (state.Status != "idle" && state.Status != "error") || state.approval != nil {
		state.mu.Unlock()
		http.Error(w, "another operation or approval is pending", http.StatusConflict)
		return
	}
	state.Status = status
	state.Message = ""
	state.mu.Unlock()
	go run()
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *dashboardServer) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request struct {
		Confirm   bool `json:"confirm"`
		Autopilot bool `json:"autopilot"`
	}
	if !decodeRequest(w, r, &request) {
		return
	}
	if !request.Confirm {
		http.Error(w, "explicit confirmation required", http.StatusBadRequest)
		return
	}
	autopilot := request.Autopilot
	s.startAction(w, r, "probing", false, func() { runAuditBackground(autopilot) })
}

func (s *dashboardServer) handleDiagnose(w http.ResponseWriter, r *http.Request) {
	s.startAction(w, r, "diagnosing", false, runDiagnoseBackground)
}

func (s *dashboardServer) handleProbe(w http.ResponseWriter, r *http.Request) {
	s.startAction(w, r, "probing", false, runProbeBackground)
}

func (s *dashboardServer) handleReset(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	state.mu.Lock()
	pending := state.approval != nil
	canReset := state.Status == "idle" || state.Status == "error" || state.Status == "active"
	if canReset && !pending {
		state.Status = "resetting"
	}
	state.mu.Unlock()
	if pending {
		http.Error(w, "approve or deny the pending method before reset", http.StatusConflict)
		return
	}
	if !canReset {
		http.Error(w, "wait for the current operation to finish before reset", http.StatusConflict)
		return
	}
	go runResetBackground()
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *dashboardServer) handleNetworkScan(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	state.mu.Lock()
	if state.SSID != "" {
		state.mu.Unlock()
		http.Error(w, "disconnect from the current Wi-Fi network before selecting another", http.StatusConflict)
		return
	}
	if state.Status != "idle" && state.Status != "error" {
		state.mu.Unlock()
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	state.Status = "scanning"
	state.Message = "Passively scanning for nearby Wi-Fi networks"
	state.mu.Unlock()
	go runNetworkScan()
	w.WriteHeader(http.StatusAccepted)
}

func runNetworkScan() {
	targets, err := scanTargetsFn(dashboardInterface, 10)
	state.mu.Lock()
	state.Networks = nil
	state.SelectedSSID = ""
	state.SelectedBSSID = ""
	state.selectedTarget = nil
	if err != nil {
		state.Status = "error"
		state.Message = redactText(err.Error())
		state.mu.Unlock()
		return
	}
	for _, target := range targets {
		if target.SSID == "" {
			continue
		}
		state.Networks = append(state.Networks, NetworkState{
			SSID: target.SSID, BSSID: target.BSSID, Channel: target.Channel,
			Security: target.Security, Signal: target.Signal, Open: isOpenNetwork(target.Security),
		})
	}
	state.Status = "idle"
	state.Message = fmt.Sprintf("%d nearby networks found; select one explicitly", len(state.Networks))
	message := state.Message
	state.mu.Unlock()
	AppendLog(message)
}

type targetRequest struct {
	SSID    string `json:"ssid"`
	BSSID   string `json:"bssid"`
	Confirm bool   `json:"confirm"`
	Resume  bool   `json:"resume"`
}

func findRequestedTarget(request targetRequest) (*crack.WifiTarget, bool) {
	if request.SSID == "" || request.BSSID == "" || state.selectedTarget == nil {
		return nil, false
	}
	selected := state.selectedTarget
	if selected.SSID != request.SSID || !strings.EqualFold(selected.BSSID, request.BSSID) {
		return nil, false
	}
	copy := *selected
	return &copy, true
}

func (s *dashboardServer) handleNetworkSelect(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request targetRequest
	if !decodeRequest(w, r, &request) {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.Status != "idle" && state.Status != "error" {
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	var match *crack.WifiTarget
	matches := 0
	for i := range state.Networks {
		candidate := &state.Networks[i]
		if candidate.SSID != request.SSID {
			continue
		}
		if request.BSSID != "" && !strings.EqualFold(candidate.BSSID, request.BSSID) {
			continue
		}
		matches++
		copy := crack.WifiTarget{
			SSID: candidate.SSID, BSSID: candidate.BSSID, Channel: candidate.Channel,
			Security: candidate.Security, Signal: candidate.Signal,
		}
		match = &copy
	}
	if matches != 1 || match == nil {
		http.Error(w, "select exactly one currently visible SSID and BSSID", http.StatusBadRequest)
		return
	}
	state.selectedTarget = match
	state.SelectedSSID = match.SSID
	state.SelectedBSSID = match.BSSID
	state.ResumeAvailable = crack.LatestResumeFile(match.SSID) != ""
	state.Connection = nil
	state.Recovery = nil
	state.Status = "idle"
	state.Message = "Selected " + match.SSID + "; review the connection or recovery warning before continuing"
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *dashboardServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	s.handleTargetAction(w, r, true)
}

func (s *dashboardServer) handleRecover(w http.ResponseWriter, r *http.Request) {
	s.handleTargetAction(w, r, false)
}

func (s *dashboardServer) handleTargetAction(w http.ResponseWriter, r *http.Request, open bool) {
	if !s.validMutation(w, r) {
		return
	}
	var request targetRequest
	if !decodeRequest(w, r, &request) {
		return
	}
	state.mu.Lock()
	target, ok := findRequestedTarget(request)
	if !ok || !request.Confirm {
		state.mu.Unlock()
		http.Error(w, "a selected visible target and explicit confirmation are required", http.StatusBadRequest)
		return
	}
	if state.Status != "idle" && state.Status != "error" {
		state.mu.Unlock()
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	if isOpenNetwork(target.Security) != open {
		state.mu.Unlock()
		http.Error(w, "selected network security does not match this action", http.StatusBadRequest)
		return
	}
	if !open && !request.Resume {
		readiness := preflight.Assess(dashboardInterface)
		state.Preflight = readiness
		for _, capability := range readiness.Capabilities {
			if capability.ID == "monitor_mode" && capability.Status != preflight.StatusReady {
				state.Status = "error"
				state.Recovery = &ActionState{Status: "error", SSID: target.SSID, Message: capability.Summary + " " + capability.Action}
				state.mu.Unlock()
				http.Error(w, "password recovery hardware is not ready", http.StatusConflict)
				return
			}
		}
	}
	if open {
		state.Status = "connecting"
		state.Connection = &ActionState{Status: "running", SSID: target.SSID, Message: "Joining the confirmed open network"}
	} else {
		state.Status = "recovering"
		state.Recovery = &ActionState{Status: "running", SSID: target.SSID, Message: "Passive recovery in progress; no active wireless attacks"}
		if request.Resume {
			state.Recovery.Message = "Resuming offline recovery from a preserved capture; no new radio capture"
		}
	}
	state.Message = ""
	state.mu.Unlock()
	if open {
		go runOpenConnect(*target)
	} else {
		go runPassiveRecovery(*target, request.Resume)
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func runOpenConnect(target crack.WifiTarget) {
	err := joinWiFiFn(dashboardInterface, target.SSID, "")
	state.mu.Lock()
	if err != nil {
		state.Status = "error"
		state.Connection = &ActionState{Status: "error", SSID: target.SSID, Message: redactText(err.Error())}
		state.mu.Unlock()
		return
	}
	state.Status = "idle"
	state.SSID = target.SSID
	state.Connection = &ActionState{Status: "complete", SSID: target.SSID, Connected: true, Message: "Joined the confirmed open network"}
	state.mu.Unlock()
	AppendLog("Joined selected open network " + target.SSID)
}

func runPassiveRecovery(target crack.WifiTarget, resume bool) {
	cfg, err := loadConfigFn()
	wordlist := ""
	if err == nil && cfg != nil {
		wordlist = cfg.Wordlist
	}
	options := crack.Options{AllowActive: false, Connect: true}
	if resume {
		options.ResumeFile = crack.LatestResumeFile(target.SSID)
		if options.ResumeFile == "" {
			state.mu.Lock()
			state.Status = "error"
			state.Recovery = &ActionState{Status: "error", SSID: target.SSID, Message: "No preserved capture is available for this network."}
			state.mu.Unlock()
			return
		}
	}
	results, runErr := recoverWiFiFn(dashboardInterface, target.SSID, wordlist, 15*time.Minute, options)
	recovered := false
	connected := false
	for _, result := range results {
		if result.Details != "" {
			AppendLog("Recovery: " + redactText(result.Details))
		}
		if result.Password != "" {
			recovered = true
			connected = strings.Contains(result.Details, "connected automatically")
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	switch {
	case recovered && connected:
		state.Status = "idle"
		state.SSID = target.SSID
		state.Recovery = &ActionState{Status: "complete", SSID: target.SSID, Recovered: true, Connected: true, Message: "Password recovered; connected automatically. The password was not displayed or logged."}
	case recovered:
		state.Status = "error"
		state.Recovery = &ActionState{Status: "error", SSID: target.SSID, Recovered: true, Message: "Password recovered, but automatic connection failed. The password was not displayed or logged."}
	case runErr != nil:
		state.Status = "error"
		state.Recovery = &ActionState{Status: "error", SSID: target.SSID, Message: redactText(runErr.Error())}
	default:
		state.Status = "error"
		state.Recovery = &ActionState{Status: "error", SSID: target.SSID, Message: "Passive recovery did not recover a password. No active attacks were attempted."}
	}
}

func isOpenNetwork(security string) bool {
	normalized := strings.ToLower(strings.TrimSpace(security))
	return normalized == "" || normalized == "none" || normalized == "open" || normalized == "spairport_security_mode_none"
}

func monitorModeLimit() string {
	if runtime.GOOS == "darwin" {
		return "Passive recovery only. macOS built-in Wi-Fi does not support monitor mode; compatible external USB adapters and already-installed capture/cracking tools may be required. No deauthentication, WPS attacks, online guessing, or tool downloads."
	}
	return "Passive recovery only. Monitor mode and already-installed capture/cracking tools may be required. No deauthentication, WPS attacks, online guessing, or tool downloads."
}

func (s *dashboardServer) handleApproval(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request struct {
		ID      uint64 `json:"id"`
		Approve bool   `json:"approve"`
	}
	if !decodeRequest(w, r, &request) {
		return
	}
	state.mu.Lock()
	pending := state.approval
	if pending == nil || request.ID == 0 || pending.id != request.ID || state.PendingApproval == nil {
		state.mu.Unlock()
		http.Error(w, "no matching approval is pending", http.StatusConflict)
		return
	}
	name := state.PendingApproval.Name
	state.approval = nil
	state.PendingApproval = nil
	state.Status = "bypassing"
	state.Message = "Decision recorded for " + name
	state.mu.Unlock()
	pending.decision <- request.Approve
	if request.Approve {
		AppendLog("Approved active method: " + name)
	} else {
		AppendLog("Denied active method: " + name)
	}
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func requestApproval(info techniques.BypassTechniqueInfo) bool {
	id := approvalCounter.Add(1)
	pending := &pendingApproval{id: id, decision: make(chan bool, 1)}
	approval := &ApprovalState{
		ID: id, Name: info.Name, Reason: redactText(info.Reason), Risk: redactText(info.Risk),
		VictimImpact: string(info.VictimImpact), DetectionRisk: string(info.DetectionRisk),
		RequiresServer: info.RequiresServer,
	}
	state.mu.Lock()
	state.approval = pending
	state.PendingApproval = approval
	state.Status = "approval"
	state.Message = "Review the selected active method; no default approval is applied"
	state.mu.Unlock()
	return <-pending.decision
}

func dashboardBypassConfig(portalInfo *detect.PortalInfo, cfg *config.Config, autopilot bool) *bypass.Config {
	capportURL, _ := platform.GetCAPPORTURL(dashboardInterface)
	dhcpRoutes, _ := platform.GetDHCPClasslessRoutes(dashboardInterface)
	return &bypass.Config{
		Interface: dashboardInterface, PortalURL: portalInfo.PortalURL, PortalVendor: portalInfo.Vendor,
		NetworkKey:      history.NetworkKey(state.SSID, state.BSSID, state.Gateway),
		AutoAcceptTerms: cfg.AutoAcceptTerms, AutoRegister: cfg.AutoRegister,
		AllowDisruption: cfg.AllowDisruption || cfg.AllowAffectsOthers, AllowAffectsOthers: cfg.AllowAffectsOthers || cfg.AllowDisruption,
		Autopilot: true, ApprovalRequired: !autopilot, Approve: requestApproval,
		SSHServer: cfg.SSHServer, UpstreamProxy: cfg.UpstreamProxy,
		TunnelServer: cfg.TunnelServer, DNSDomain: cfg.DNSDomain, ICMPServer: cfg.ICMPServer,
		QUICServer: cfg.QUICServer, NTPServer: cfg.NTPServer, VPNServer: cfg.VPNServer,
		CFWorkersURL: cfg.CFWorkersURL, CAPPORTURL: capportURL, HTTP3Server: cfg.HTTP3Server,
		DoQServer: cfg.DoQServer, DHCPClasslessRoutes: dhcpRoutes, WSServerURL: cfg.WSServer,
		ECHServerURL: cfg.ECHServer, ECHConfigListBase64: cfg.ECHConfigList,
		MASQUEServerURL: cfg.MASQUEServer, WTServerURL: cfg.WTServer, H2ProxyURL: cfg.H2Proxy,
		SSEServerURL: cfg.SSEServer, GRPCServerURL: cfg.GRPCServer, ConnectIPServerURL: cfg.ConnectIPServer,
		Stealth: cfg.Stealth,
	}
}

// dashboardPlatformOps delegates active techniques to the same native platform
// operations used by the CLI. No bypass method is reimplemented in the UI.
type dashboardPlatformOps struct{}

func (*dashboardPlatformOps) GetGateway(iface string) string {
	gateway, _ := platform.GetGateway(iface)
	return gateway
}
func (*dashboardPlatformOps) GetCurrentMAC(iface string) string {
	mac, _ := platform.GetCurrentMAC(iface)
	return mac
}
func (*dashboardPlatformOps) GetArpTable() []platform.ArpEntry {
	entries, _ := platform.GetARPTable()
	return entries
}
func (*dashboardPlatformOps) SetMAC(iface, mac string) bool {
	return platform.SetMAC(iface, mac) == nil
}
func (*dashboardPlatformOps) RenewDHCP(iface string)    { _ = platform.RenewDHCP(iface) }
func (*dashboardPlatformOps) GenerateRandomMAC() string { return platform.GenerateRandomMAC() }

func recordBypassResults(results []bypass.Result) {
	state.mu.Lock()
	state.Bypasses = nil
	succeeded := false
	for _, result := range results {
		state.Bypasses = append(state.Bypasses, BypassState{
			Method: string(result.Method), Success: result.Success, Severity: result.Severity,
			Details: redactText(result.Details),
		})
		if result.Success && !succeeded {
			succeeded = true
			activeCleanup = result.Cleanup
			activeTunnel = result.Tunnel
			if result.Tunnel != nil {
				state.ActiveTunnel = &TunnelState{Method: result.Tunnel.Method, Port: result.Tunnel.LocalPort}
			}
		}
	}
	if succeeded {
		state.Status = "active"
		state.Message = "An approved bypass is active; use Reset Network to stop and clean up"
	} else {
		state.Status = "error"
		state.Message = "No approved bypass method succeeded"
	}
	state.PendingForensics = pendingCountFn()
	state.mu.Unlock()
}

func cleanupActiveBypass() {
	state.mu.Lock()
	cleanup := activeCleanup
	tunnelHandle := activeTunnel
	activeCleanup = nil
	activeTunnel = nil
	state.ActiveTunnel = nil
	state.mu.Unlock()
	if cleanup != nil {
		_ = cleanup.Close()
	}
	if tunnelHandle != nil {
		tunnelHandle.Stop()
	}
	bypass.ClearSystemSOCKSProxy(dashboardInterface)
}
