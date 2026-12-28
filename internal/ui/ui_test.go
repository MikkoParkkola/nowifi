// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
)

func TestAssessMethodsUsesExactOpenPortFacts(t *testing.T) {
	oldState := state
	state = &State{
		Status: "idle",
		Probes: map[string]ProbeStatus{
			"cloudflare": {Status: "closed"},
		},
		OpenPorts: map[int]bool{443: true},
	}
	t.Cleanup(func() { state = oldState })

	methods := assessMethods()

	httpsTunnel := methodStateByNumber(t, methods, 2)
	if !httpsTunnel.Feasible {
		t.Fatalf("HTTPS/WS tunnel should be feasible when port 443 is open: %+v", httpsTunnel)
	}

	httpConnect := methodStateByNumber(t, methods, 5)
	if !httpConnect.Feasible {
		t.Fatalf("HTTP CONNECT abuse should be feasible when port 443 is open: %+v", httpConnect)
	}

	cfWorkers := methodStateByNumber(t, methods, 17)
	if cfWorkers.Feasible {
		t.Fatalf("CF Workers proxy should still depend on Cloudflare probe truth: %+v", cfWorkers)
	}
}

func TestAssessMethodsUsesPort8080ForHTTPConnect(t *testing.T) {
	oldState := state
	state = &State{
		Status: "idle",
		Probes: map[string]ProbeStatus{
			"cloudflare": {Status: "closed"},
		},
		OpenPorts: map[int]bool{8080: true},
	}
	t.Cleanup(func() { state = oldState })

	methods := assessMethods()

	httpsTunnel := methodStateByNumber(t, methods, 2)
	if httpsTunnel.Feasible {
		t.Fatalf("HTTPS/WS tunnel should not be feasible without port 443: %+v", httpsTunnel)
	}

	httpConnect := methodStateByNumber(t, methods, 5)
	if !httpConnect.Feasible {
		t.Fatalf("HTTP CONNECT abuse should be feasible when port 8080 is open: %+v", httpConnect)
	}
}

func methodStateByNumber(t *testing.T, methods []MethodState, number int) MethodState {
	t.Helper()
	for _, method := range methods {
		if method.Number == number {
			return method
		}
	}
	t.Fatalf("method number %d not found", number)
	return MethodState{}
}

func withState(t *testing.T, s *State) {
	old := state
	state = s
	t.Cleanup(func() { state = old })
}

func TestDashboardRejectsForeignRequests(t *testing.T) {
	withState(t, &State{Status: "idle", Probes: map[string]ProbeStatus{}})
	h := newHandler(8321)
	do := func(method, path, host string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://"+host+path, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	page := do(http.MethodGet, "/", "127.0.0.1:8321", nil)
	m := regexp.MustCompile(`const TOKEN = '([0-9a-f]{32})'`).FindStringSubmatch(page.Body.String())
	if page.Code != http.StatusOK || m == nil {
		t.Fatalf("dashboard page did not include a token: %d", page.Code)
	}
	token := m[1]

	cases := []struct {
		name, method, path, host string
		headers                  map[string]string
		want                     int
	}{
		{"foreign host", http.MethodGet, "/api/state", "evil.example:8321", nil, http.StatusForbidden},
		{"foreign origin", http.MethodPost, "/api/clear", "127.0.0.1:8321", map[string]string{"Origin": "https://evil.example", dashboardHeader: token}, http.StatusForbidden},
		{"cross site", http.MethodGet, "/api/state", "127.0.0.1:8321", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"no token", http.MethodPost, "/api/clear", "127.0.0.1:8321", nil, http.StatusForbidden},
		{"same origin", http.MethodPost, "/api/clear", "127.0.0.1:8321", map[string]string{"Origin": "http://127.0.0.1:8321", "Sec-Fetch-Site": "same-origin", dashboardHeader: token}, http.StatusAccepted},
		{"localhost", http.MethodGet, "/api/state", "localhost:8321", nil, http.StatusOK},
		{"unknown", http.MethodGet, "/static/index.html", "127.0.0.1:8321", nil, http.StatusNotFound},
	}
	for _, c := range cases {
		if got := do(c.method, c.path, c.host, c.headers).Code; got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestTrayStatus(t *testing.T) {
	withState(t, &State{Status: "idle", Probes: map[string]ProbeStatus{}})
	if _, line, busy := trayStatus(); busy || line != "Connection not checked" {
		t.Fatalf("idle: %q %v", line, busy)
	}
	state.Portal = &PortalState{Connection: "online"}
	if _, line, _ := trayStatus(); line != "Online" {
		t.Fatalf("online: %q", line)
	}
	release := make(chan struct{})
	if !begin("probing", func() { <-release }) {
		t.Fatal("could not start task")
	}
	if begin("probing", func() {}) {
		t.Fatal("second task started while busy")
	}
	if _, line, busy := trayStatus(); !busy || line != "Working: probing" {
		t.Fatalf("busy: %q %v", line, busy)
	}
	close(release)
}
