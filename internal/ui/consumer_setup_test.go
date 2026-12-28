// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"net/http"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/probe"
)

// stubAuditPipeline replaces the audit background pipeline with fakes and
// records every bypass config handed to the engine.
func stubAuditPipeline(t *testing.T, portal *detect.PortalInfo, captured *[]*bypass.Config) {
	t.Helper()
	oldPortal, oldProbes, oldBypass, oldLoad := portalCheckFn, probeSuiteFn, runBypassesFn, loadConfigFn
	t.Cleanup(func() {
		portalCheckFn, probeSuiteFn, runBypassesFn, loadConfigFn = oldPortal, oldProbes, oldBypass, oldLoad
	})
	portalCheckFn = func() *detect.PortalInfo { return portal }
	probeSuiteFn = func() (*bypass.ProbeResults, *probe.ProbeResults) {
		return &bypass.ProbeResults{}, &probe.ProbeResults{}
	}
	runBypassesFn = func(_ *bypass.ProbeResults, cfg *bypass.Config, _ bypass.PlatformOps) []bypass.Result {
		*captured = append(*captured, cfg)
		return nil
	}
	loadConfigFn = func() (*config.Config, error) { return config.Defaults(), nil }
}

func waitCapturedConfig(t *testing.T, captured *[]*bypass.Config) *bypass.Config {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		state.mu.RLock()
		done := len(*captured) > 0
		state.mu.RUnlock()
		if done {
			return (*captured)[0]
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("audit never reached the bypass engine")
	return nil
}

func TestAuditAutopilotDisablesPerMethodApproval(t *testing.T) {
	for _, test := range []struct {
		name      string
		autopilot bool
	}{
		{name: "autopilot", autopilot: true},
		{name: "per-method approval", autopilot: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetConsumerTestState(t)
			var captured []*bypass.Config
			stubAuditPipeline(t, &detect.PortalInfo{IsCaptive: true, PortalURL: "https://portal.example/login", Vendor: "test"}, &captured)
			server := &dashboardServer{csrfToken: testCSRFToken}

			body := `{"confirm":true}`
			if test.autopilot {
				body = `{"confirm":true,"autopilot":true}`
			}
			response := mutationRequest(server.routes(), http.MethodPost, "/api/audit", testCSRFToken, body)
			if response.Code != http.StatusAccepted {
				t.Fatalf("audit returned %d: %s", response.Code, response.Body.String())
			}
			cfg := waitCapturedConfig(t, &captured)
			if !cfg.Autopilot {
				t.Fatalf("autopilot flag lost: %+v", cfg)
			}
			if cfg.ApprovalRequired == test.autopilot {
				t.Fatalf("ApprovalRequired = %v, want %v", cfg.ApprovalRequired, !test.autopilot)
			}
			if cfg.Approve == nil {
				t.Fatal("approval callback missing from bypass config")
			}
		})
	}
}

func TestConnectNowOrHintUsesAssociation(t *testing.T) {
	resetConsumerTestState(t)
	var captured []*bypass.Config
	stubAuditPipeline(t, &detect.PortalInfo{IsCaptive: true}, &captured)

	if ConnectNowOrHint() {
		t.Fatal("no Wi-Fi association must not start the autopilot audit")
	}
	state.mu.Lock()
	state.SSID = "Cafe Open"
	state.Status = "active"
	state.mu.Unlock()
	if ConnectNowOrHint() {
		t.Fatal("a running operation must not start a second audit")
	}
	state.mu.Lock()
	state.Status = "idle"
	state.mu.Unlock()
	if !ConnectNowOrHint() {
		t.Fatal("associated idle device should start the autopilot audit")
	}
	if cfg := waitCapturedConfig(t, &captured); !cfg.Autopilot || cfg.ApprovalRequired {
		t.Fatalf("autopilot config = %+v", cfg)
	}
}

func TestSetupSavesConsentAndCompletesWizard(t *testing.T) {
	resetConsumerTestState(t)
	oldLoad, oldSave := loadConfigFn, saveConfigFn
	t.Cleanup(func() { loadConfigFn, saveConfigFn = oldLoad, oldSave })
	saved := &config.Config{AutoAcceptTerms: true, AutoRegister: false, AllowDisruption: false}
	loadConfigFn = func() (*config.Config, error) { return saved, nil }
	var persisted *config.Config
	saveConfigFn = func(cfg *config.Config) error { persisted = cfg; return nil }
	state.mu.Lock()
	state.Preflight.Privileged = true
	state.mu.Unlock()
	server := &dashboardServer{csrfToken: testCSRFToken}

	response := mutationRequest(server.routes(), http.MethodPost, "/api/setup", testCSRFToken,
		`{"confirm":true,"auto_accept_terms":false,"auto_register":true}`)
	if response.Code != http.StatusOK {
		t.Fatalf("setup returned %d: %s", response.Code, response.Body.String())
	}
	if persisted == nil {
		t.Fatal("setup did not save the config")
	}
	if !persisted.SetupDone {
		t.Fatalf("setup_done not persisted: %+v", persisted)
	}
	if persisted.AutoAcceptTerms || !persisted.AutoRegister || persisted.AllowDisruption {
		t.Fatalf("absent allow_disruption must keep the existing value: %+v", persisted)
	}
	if state.Consent.AutoAcceptTerms || !state.Consent.AutoRegister || state.Consent.AllowDisruption {
		t.Fatalf("dashboard consent not updated: %+v", state.Consent)
	}
	if state.Wizard.Active || !state.Wizard.Completed || state.Wizard.Stage != wizardStageDone {
		t.Fatalf("wizard still active after setup: %+v", state.Wizard)
	}
}

func TestSetupSkipLeavesConsentUntouched(t *testing.T) {
	resetConsumerTestState(t)
	oldLoad, oldSave := loadConfigFn, saveConfigFn
	t.Cleanup(func() { loadConfigFn, saveConfigFn = oldLoad, oldSave })
	saved := &config.Config{AutoAcceptTerms: true, AutoRegister: true, AllowDisruption: true}
	loadConfigFn = func() (*config.Config, error) { return saved, nil }
	var persisted *config.Config
	saveConfigFn = func(cfg *config.Config) error { persisted = cfg; return nil }
	server := &dashboardServer{csrfToken: testCSRFToken}

	response := mutationRequest(server.routes(), http.MethodPost, "/api/setup", testCSRFToken, `{"confirm":true,"skip":true}`)
	if response.Code != http.StatusOK {
		t.Fatalf("skip setup returned %d: %s", response.Code, response.Body.String())
	}
	if persisted == nil || !persisted.SetupDone {
		t.Fatalf("skip must still persist setup_done: %+v", persisted)
	}
	if !persisted.AutoAcceptTerms || !persisted.AutoRegister || !persisted.AllowDisruption {
		t.Fatalf("skip changed consent keys: %+v", persisted)
	}
	if state.Consent.AutoAcceptTerms || state.Consent.AutoRegister || state.Consent.AllowDisruption {
		t.Fatalf("skip updated dashboard consent: %+v", state.Consent)
	}
	if state.Wizard.Active || state.Wizard.Stage != wizardStageDone {
		t.Fatalf("wizard still active after skip: %+v", state.Wizard)
	}
}

func TestSetupValidatesRequest(t *testing.T) {
	resetConsumerTestState(t)
	oldLoad, oldSave := loadConfigFn, saveConfigFn
	t.Cleanup(func() { loadConfigFn, saveConfigFn = oldLoad, oldSave })
	loadConfigFn = func() (*config.Config, error) { return config.Defaults(), nil }
	var saved bool
	saveConfigFn = func(*config.Config) error { saved = true; return nil }
	server := &dashboardServer{csrfToken: testCSRFToken}

	if response := mutationRequest(server.routes(), http.MethodGet, "/api/setup", "", ""); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET returned %d, want 405", response.Code)
	}
	for _, token := range []string{"", "wrong-token"} {
		if response := mutationRequest(server.routes(), http.MethodPost, "/api/setup", token, `{"confirm":true}`); response.Code != http.StatusForbidden {
			t.Fatalf("token %q returned %d, want 403", token, response.Code)
		}
	}
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "confirmation required", body: `{}`},
		{name: "unknown field", body: `{"confirm":true,"stage":"consent"}`},
		{name: "malformed json", body: `{"confirm":`},
		{name: "two documents", body: `{"confirm":true}{"confirm":true}`},
	} {
		if response := mutationRequest(server.routes(), http.MethodPost, "/api/setup", testCSRFToken, test.body); response.Code != http.StatusBadRequest {
			t.Fatalf("%s returned %d, want 400: %s", test.name, response.Code, response.Body.String())
		}
	}
	if saved {
		t.Fatal("rejected requests must not save the config")
	}
}

func TestWizardStateReflectsSetupAndPrivileges(t *testing.T) {
	for _, test := range []struct {
		name       string
		setupDone  bool
		privileged bool
		wantActive bool
		wantStage  string
		wantDone   bool
	}{
		{name: "unprivileged first run", wantActive: true, wantStage: wizardStagePrivilege},
		{name: "privileged first run", privileged: true, wantActive: true, wantStage: wizardStageConsent},
		{name: "setup saved", setupDone: true, privileged: true, wantStage: wizardStageDone, wantDone: true},
		{name: "setup saved unprivileged", setupDone: true, wantStage: wizardStageDone, wantDone: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetConsumerTestState(t)
			oldLoad := loadConfigFn
			t.Cleanup(func() { loadConfigFn = oldLoad })
			loadConfigFn = func() (*config.Config, error) { return &config.Config{SetupDone: test.setupDone}, nil }
			state.mu.Lock()
			state.Preflight.Privileged = test.privileged
			state.mu.Unlock()

			refreshWizard()
			if state.Wizard.Active != test.wantActive || state.Wizard.Stage != test.wantStage || state.Wizard.Completed != test.wantDone {
				t.Fatalf("wizard = %+v, want active=%v stage=%q completed=%v", state.Wizard, test.wantActive, test.wantStage, test.wantDone)
			}
		})
	}
}
