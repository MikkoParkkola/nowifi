// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/failreport"
	"github.com/MikkoParkkola/nowifi/internal/forensics"
	"github.com/MikkoParkkola/nowifi/internal/platform"
)

func TestForensicPreviewExportDelete(t *testing.T) {
	resetConsumerTestState(t)
	t.Setenv("HOME", t.TempDir())
	id, err := failreport.Enqueue(&forensics.Package{
		TS: "20261228T000000Z", Provider: "owned-lab",
		Raw: forensics.RawSections{SelfMAC: "fa:0a:71:0b:ba:19", ARP: []platform.ArpEntry{{MAC: "82:f8:d8:89:da:ea"}}},
	}, "OwnedLab")
	if err != nil {
		t.Fatal(err)
	}
	refreshForensics()
	server := &dashboardServer{csrfToken: testCSRFToken}

	preview := httptest.NewRecorder()
	server.routes().ServeHTTP(preview, httptest.NewRequest(http.MethodGet, "/api/forensics/preview?id="+id, nil))
	if preview.Code != http.StatusOK || strings.Contains(preview.Body.String(), "fa:0a:71:0b:ba:19") {
		t.Fatalf("preview exposed raw identifiers: %d %s", preview.Code, preview.Body.String())
	}

	response := mutationRequest(server.routes(), http.MethodPost, "/api/forensics/export", testCSRFToken, `{"id":"`+id+`","confirm":true}`)
	if response.Code != http.StatusOK {
		t.Fatalf("export returned %d: %s", response.Code, response.Body.String())
	}
	matches, err := filepath.Glob(filepath.Join(os.Getenv("HOME"), "Downloads", "*.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("sanitized export files = %v, err = %v", matches, err)
	}
	data, err := os.ReadFile(matches[0])
	if err != nil || strings.Contains(string(data), "82:f8:d8:89:da:ea") {
		t.Fatalf("export was not sanitized: %s, err = %v", data, err)
	}

	response = mutationRequest(server.routes(), http.MethodPost, "/api/forensics/delete", testCSRFToken, `{"id":"`+id+`","confirm":true}`)
	if response.Code != http.StatusOK || failreport.PendingCount() != 0 {
		t.Fatalf("delete returned %d; pending = %d", response.Code, failreport.PendingCount())
	}
}
