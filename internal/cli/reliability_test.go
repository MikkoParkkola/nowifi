// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/report"
)

func TestStartGuardRefusesUnsafeSessions(t *testing.T) {
	isolateConfig(t)
	journal := filepath.Join(t.TempDir(), "restore.json")
	if g := startGuard("nowifi-test0", journal); g != nil || exitCode == 0 {
		t.Fatal("session started without a captured MAC address")
	}
}

func TestSessionInterruptDuringReconnect(t *testing.T) {
	s, _ := testSession(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	s.bypassFn = func(*bypass.ProbeResults, *bypass.Config, bypass.PlatformOps) []bypass.Result {
		calls++
		if calls == 1 {
			return []bypass.Result{{Method: bypass.MACRotate, Success: true}}
		}
		cancel()
		return nil
	}
	s.onlineFn = func(context.Context, int) bool { return false }
	s.captureFn = func(context.Context, *probe.ProbeResults) string {
		t.Error("captured a failure after interruption")
		return ""
	}
	runWithTimeout(t, s, ctx)
	if calls != 2 {
		t.Errorf("got %d attempts, want 2", calls)
	}
	s.finish()
}

func TestRedactedNetworkName(t *testing.T) {
	wifi := &platform.WifiInfo{SSID: platform.RedactedSSID, NameHint: "hotel"}
	if got := networkName(wifi); got != "" {
		t.Errorf("networkName = %q", got)
	}
	desc := describeWifi(wifi, nil)
	if !strings.Contains(desc, "hotel") || !strings.Contains(desc, "Location Services") {
		t.Errorf("description = %q", desc)
	}
	if got := mapPortalInfo(&detect.PortalInfo{}, wifi).SSID; got != "" {
		t.Errorf("report SSID = %q", got)
	}
}

func TestOfflineDiagnosis(t *testing.T) {
	p := &detect.PortalInfo{IsCaptive: true, NoResponse: true, Offline: true, Gateway: "10.0.0.1", Type: detect.PortalFirewall}
	st := describeConnection(p, false)
	if st.State != stateOffline {
		t.Fatalf("state = %s", st.State)
	}
	rp := mapPortalInfo(p, nil)
	rp.Diagnosis = buildDiagnosis(st, &probe.ProbeResults{}, p, nil)
	diagnoseOutput = filepath.Join(t.TempDir(), "d.json")
	defer func() { diagnoseOutput = "" }()
	if err := emitDiagnosis("json", rp, report.ProbeResults{}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(diagnoseOutput)
	if !json.Valid(data) || !strings.Contains(string(data), stateOffline) {
		t.Errorf("unexpected JSON: %s", data)
	}
	if md := report.GenerateMarkdown(rp, report.ProbeResults{}, nil); strings.Contains(md, "Leak Enumeration") {
		t.Error("offline report lists probes that never ran")
	}
}

func TestOutputFlags(t *testing.T) {
	isolateConfig(t)
	defer func() { diagnoseJSON, flagPlain = false, false }()
	flagInterface = "eth0"
	diagnoseJSON = true
	if err := validateFlags(rootCmd, nil); err == nil {
		t.Error("--json without a read-only mode was accepted")
	}
	diagnoseJSON = false

	orig := useColor
	defer func() { useColor = orig }()
	useColor, flagPlain = true, true
	if err := validateFlags(doctorCmd, nil); err != nil || useColor {
		t.Errorf("--plain left color on: %v", err)
	}
	for _, c := range []string{"diagnose", "score", "forensics", "recon", "scan", "doctor", "history"} {
		if findSub(rootCmd, c).Flags().Lookup("json") == nil {
			t.Errorf("%s has no --json", c)
		}
	}
}

func TestDashboardUsesSavedServers(t *testing.T) {
	isolateConfig(t)
	flagTunnelServer = "https://user:secret@tunnel.example.com:443"
	flagMASQUEServer = "https://masque.example.com/?nowifi_token=secret"
	o := dashboardOptions()
	if o.TunnelHost != "tunnel.example.com" || len(o.Servers) != 2 {
		t.Fatalf("options = %+v", o)
	}
	for _, s := range o.Servers {
		if strings.Contains(s.Host, "secret") {
			t.Errorf("credential shown: %q", s.Host)
		}
	}
	if !o.Signals(&probe.ProbeResults{}, &detect.PortalInfo{IsCaptive: true}).MASQUEServerConfigured {
		t.Error("saved server was not used in the assessment")
	}
	if got := serverHost("1.1.1.1:853"); got != "1.1.1.1:853" {
		t.Errorf("serverHost = %q", got)
	}
}
