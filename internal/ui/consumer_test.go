// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
)

const testCSRFToken = "test-only-csrf-token"

func resetConsumerTestState(t *testing.T) {
	t.Helper()
	oldState := state
	state = &State{Status: "idle", Probes: make(map[string]ProbeStatus), RSSI: -99, MonitorLimit: "test monitor limit"}
	t.Cleanup(func() { state = oldState })
}

func mutationRequest(handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set(csrfHeader, token)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func waitForTestApproval(t *testing.T) ApprovalState {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		state.mu.RLock()
		pending := state.PendingApproval
		if pending != nil {
			copy := *pending
			state.mu.RUnlock()
			return copy
		}
		state.mu.RUnlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("active method did not reach its approval boundary")
	return ApprovalState{}
}

func TestApprovalWaitsForApproveAndDeny(t *testing.T) {
	for _, test := range []struct {
		name    string
		approve bool
	}{
		{name: "approve", approve: true},
		{name: "deny", approve: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			resetConsumerTestState(t)
			server := &dashboardServer{csrfToken: testCSRFToken}
			result := make(chan bool, 1)
			info := techniques.BypassTechniqueInfo{
				Name: "Example active method", Reason: "Why it may work", Risk: "Changes local proxy settings",
				VictimImpact: techniques.VictimImpactSharedQuota, DetectionRisk: techniques.DetectionRiskActive,
				RequiresServer: true,
			}
			go func() { result <- requestApproval(info) }()

			pending := waitForTestApproval(t)
			if pending.Name != info.Name || pending.Reason != info.Reason || pending.Risk != info.Risk ||
				pending.VictimImpact != string(info.VictimImpact) || pending.DetectionRisk != string(info.DetectionRisk) || !pending.RequiresServer {
				t.Fatalf("approval disclosure incomplete: %+v", pending)
			}
			select {
			case decision := <-result:
				t.Fatalf("method did not wait for a decision: %v", decision)
			default:
			}

			body := fmt.Sprintf(`{"id":%d,"approve":%t}`, pending.ID, test.approve)
			response := mutationRequest(server.routes(), http.MethodPost, "/api/approval", testCSRFToken, body)
			if response.Code != http.StatusOK {
				t.Fatalf("decision returned %d: %s", response.Code, response.Body.String())
			}
			if decision := <-result; decision != test.approve {
				t.Fatalf("callback received %v, want %v", decision, test.approve)
			}

			repeated := mutationRequest(server.routes(), http.MethodPost, "/api/approval", testCSRFToken, body)
			if repeated.Code != http.StatusConflict {
				t.Fatalf("replayed decision returned %d, want 409", repeated.Code)
			}
		})
	}
}

func TestStateChangingEndpointsRequirePostAndCSRF(t *testing.T) {
	resetConsumerTestState(t)
	server := &dashboardServer{csrfToken: testCSRFToken}
	handler := server.routes()
	paths := []string{
		"/api/audit", "/api/diagnose", "/api/probe", "/api/reset",
		"/api/networks/scan", "/api/networks/select", "/api/connect", "/api/recover",
		"/api/approval", "/api/setup",
	}
	for _, path := range paths {
		t.Run(path+" method", func(t *testing.T) {
			response := mutationRequest(handler, http.MethodGet, path, "", "")
			if response.Code != http.StatusMethodNotAllowed {
				t.Fatalf("GET returned %d, want 405", response.Code)
			}
		})
		t.Run(path+" csrf", func(t *testing.T) {
			for _, token := range []string{"", "wrong-token"} {
				response := mutationRequest(handler, http.MethodPost, path, token, `{}`)
				if response.Code != http.StatusForbidden {
					t.Fatalf("token %q returned %d, want 403", token, response.Code)
				}
			}
		})
	}

	validTokenInvalidRequest := mutationRequest(handler, http.MethodPost, "/api/networks/select", testCSRFToken, `{}`)
	if validTokenInvalidRequest.Code != http.StatusBadRequest {
		t.Fatalf("valid CSRF with invalid selection returned %d, want 400", validTokenInvalidRequest.Code)
	}
}

func TestNetworkSelectionValidatesVisibleExactTarget(t *testing.T) {
	resetConsumerTestState(t)
	state.Networks = []NetworkState{
		{SSID: "Cafe Open", BSSID: "00:11:22:33:44:55", Security: "open", Open: true},
		{SSID: "Cafe Open", BSSID: "66:77:88:99:aa:bb", Security: "open", Open: true},
		{SSID: "Private", BSSID: "aa:bb:cc:dd:ee:ff", Security: "WPA2", Open: false},
	}
	server := &dashboardServer{csrfToken: testCSRFToken}

	for _, test := range []struct {
		name string
		body string
	}{
		{name: "missing ssid", body: `{"ssid":"","bssid":"00:11:22:33:44:55"}`},
		{name: "unknown ssid", body: `{"ssid":"Unknown","bssid":"00:11:22:33:44:55"}`},
		{name: "case must match", body: `{"ssid":"cafe open","bssid":"00:11:22:33:44:55"}`},
		{name: "ambiguous without bssid", body: `{"ssid":"Cafe Open","bssid":""}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := mutationRequest(server.routes(), http.MethodPost, "/api/networks/select", testCSRFToken, test.body)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("selection returned %d, want 400: %s", response.Code, response.Body.String())
			}
		})
	}

	body := `{"ssid":"Private","bssid":"AA:BB:CC:DD:EE:FF"}`
	response := mutationRequest(server.routes(), http.MethodPost, "/api/networks/select", testCSRFToken, body)
	if response.Code != http.StatusOK {
		t.Fatalf("exact selection returned %d: %s", response.Code, response.Body.String())
	}
	if state.selectedTarget == nil || state.selectedTarget.SSID != "Private" || state.SelectedBSSID != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("wrong target selected: %+v", state.selectedTarget)
	}
}

func TestStateRedactsURLCredentials(t *testing.T) {
	resetConsumerTestState(t)
	secret := "url-password-not-for-display"
	state.Portal = &PortalState{PortalURL: redactText("https://portal-user:" + secret + "@portal.example/login")}
	state.Bypasses = []BypassState{{Method: "test", Details: redactText("endpoint ssh://tunnel-user:" + secret + "@tunnel.example failed")}}
	AppendLog("loaded ssh://saved-user:" + secret + "@saved.example")
	server := &dashboardServer{csrfToken: testCSRFToken}

	response := mutationRequest(server.routes(), http.MethodGet, "/api/state", "", "")
	if response.Code != http.StatusOK {
		t.Fatalf("state returned %d", response.Code)
	}
	body := response.Body.String()
	if strings.Contains(body, secret) || strings.Contains(body, "portal-user") || strings.Contains(body, "tunnel-user") || strings.Contains(body, "saved-user") {
		t.Fatalf("state exposed URL credentials: %s", body)
	}
	if !strings.Contains(body, "[redacted]") {
		t.Fatalf("state did not retain redaction marker: %s", body)
	}
}

func TestPassiveRecoveryNeverSerializesPassword(t *testing.T) {
	resetConsumerTestState(t)
	oldLoadConfig, oldRecover := loadConfigFn, recoverWiFiFn
	t.Cleanup(func() { loadConfigFn, recoverWiFiFn = oldLoadConfig, oldRecover })
	loadConfigFn = func() (*config.Config, error) { return config.Defaults(), nil }
	const recoveredSecret = "never-render-this-wifi-password"
	recoverWiFiFn = func(iface, ssid, wordlist string, timeout time.Duration, options crack.Options) ([]crack.Result, error) {
		if options.AllowActive || !options.Connect {
			t.Fatalf("recovery options = %+v, want passive with automatic connect", options)
		}
		return []crack.Result{{Success: true, Password: recoveredSecret, Details: "Password recovered; connected automatically"}}, nil
	}

	runPassiveRecovery(crack.WifiTarget{SSID: "Private", Security: "WPA2"}, false)
	server := &dashboardServer{csrfToken: testCSRFToken}
	response := mutationRequest(server.routes(), http.MethodGet, "/api/state", "", "")
	body := response.Body.String()
	if strings.Contains(body, recoveredSecret) || strings.Contains(body, `"password":`) {
		t.Fatalf("recovered password leaked into state: %s", body)
	}
	var decoded struct {
		Recovery ActionState `json:"recovery"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Recovery.Recovered || !decoded.Recovery.Connected {
		t.Fatalf("recovery outcome missing: %+v", decoded.Recovery)
	}
}

func TestStateEndpointDeliversPerServerToken(t *testing.T) {
	resetConsumerTestState(t)
	server := &dashboardServer{csrfToken: testCSRFToken}
	response := mutationRequest(server.routes(), http.MethodGet, "/api/state", "", "")
	if !bytes.Contains(response.Body.Bytes(), []byte(`"csrf_token":"`+testCSRFToken+`"`)) {
		t.Fatalf("state did not deliver the server token: %s", response.Body.String())
	}
}
