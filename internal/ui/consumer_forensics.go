// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/failreport"
)

type ForensicState struct {
	ID        string `json:"id"`
	Captured  string `json:"captured"`
	SSID      string `json:"ssid,omitempty"`
	Submitted bool   `json:"submitted"`
	Summary   string `json:"summary"`
}

type forensicRequest struct {
	ID      string `json:"id"`
	Confirm bool   `json:"confirm"`
}

func refreshForensics() {
	entries, err := failreport.List()
	state.mu.Lock()
	defer state.mu.Unlock()
	state.Forensics = nil
	state.PendingForensics = pendingCountFn()
	if err != nil {
		return
	}
	for _, entry := range entries {
		summary, _ := failreport.Summary(entry.ID)
		state.Forensics = append(state.Forensics, ForensicState{
			ID: entry.ID, Captured: entry.TS, SSID: entry.SSID, Submitted: entry.Submitted, Summary: summary,
		})
	}
}

func (s *dashboardServer) handleForensicPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	pkg, _, err := failreport.Preview(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(pkg)
}

func (s *dashboardServer) handleForensicExport(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request forensicRequest
	if !decodeRequest(w, r, &request) || !request.Confirm {
		http.Error(w, "explicit export confirmation required", http.StatusBadRequest)
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		http.Error(w, "cannot locate Downloads", http.StatusInternalServerError)
		return
	}
	downloads := filepath.Join(home, "Downloads")
	if err := os.MkdirAll(downloads, 0o700); err != nil {
		http.Error(w, "cannot prepare Downloads", http.StatusInternalServerError)
		return
	}
	path, err := failreport.Export(request.ID, downloads)
	if err != nil {
		http.Error(w, redactText(err.Error()), http.StatusBadRequest)
		return
	}
	AppendLog("Sanitized forensic report exported to " + path)
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *dashboardServer) handleForensicDelete(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request forensicRequest
	if !decodeRequest(w, r, &request) || !request.Confirm {
		http.Error(w, "explicit deletion confirmation required", http.StatusBadRequest)
		return
	}
	if err := failreport.Delete(request.ID); err != nil {
		http.Error(w, "cannot delete report", http.StatusBadRequest)
		return
	}
	refreshForensics()
	AppendLog("Deleted local forensic report " + request.ID)
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *dashboardServer) handleForensicSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request forensicRequest
	if !decodeRequest(w, r, &request) || !request.Confirm {
		http.Error(w, "explicit submission confirmation required", http.StatusBadRequest)
		return
	}
	if !bypass.HasInternet() {
		http.Error(w, "still offline; report remains stored locally", http.StatusConflict)
		return
	}
	state.mu.Lock()
	if state.Status != "idle" && state.Status != "error" {
		state.mu.Unlock()
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	state.Status = "submitting"
	state.Message = "Submitting the approved sanitized report"
	state.mu.Unlock()
	go func(id string) {
		url, _, err := failreport.SubmitEntry(id)
		state.mu.Lock()
		if err != nil {
			state.Status = "error"
			state.Message = redactText(err.Error())
		} else {
			state.Status = "idle"
			state.Message = "Submitted sanitized report: " + url
			AppendLog(state.Message)
		}
		state.mu.Unlock()
		refreshForensics()
	}(request.ID)
	w.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprint(w, `{"ok":true}`)
}
