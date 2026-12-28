// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package preflight

import (
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/monitor"
	"github.com/MikkoParkkola/nowifi/internal/toolchain"
)

func stubReadyAssessment(t *testing.T) {
	t.Helper()
	oldGOOS, oldPrivileged := goos, isPrivileged
	oldListTools, oldLoadConfig := listTools, loadConfig
	oldMonitorSupported, oldMonitorInterfaces := monitorSupported, monitorInterfaces
	oldMonitorUSBAdapters := monitorUSBAdapters
	oldOtherInterfaces := otherInterfaces

	goos = "linux"
	isPrivileged = func() bool { return true }
	listTools = func() map[string]toolchain.ToolStatus {
		return map[string]toolchain.ToolStatus{
			"chisel":   {Installed: true, RequiredFor: []string{"chisel_tunnel"}},
			"hysteria": {Installed: true, RequiredFor: []string{"quic_tunnel"}},
		}
	}
	loadConfig = func() (*config.Config, error) {
		cfg := config.Defaults()
		cfg.SSHServer = "ssh.example:22"
		cfg.UpstreamProxy = "http://proxy.example:8080"
		cfg.TunnelServer = "tunnel.example:443"
		return cfg, nil
	}
	monitorSupported = func(string) bool { return true }
	monitorInterfaces = func() []string { return nil }
	monitorUSBAdapters = func() []monitor.USBAdapter { return nil }
	otherInterfaces = func(string) []string { return []string{"eth1"} }
	t.Cleanup(func() {
		goos, isPrivileged = oldGOOS, oldPrivileged
		listTools, loadConfig = oldListTools, oldLoadConfig
		monitorSupported, monitorInterfaces = oldMonitorSupported, oldMonitorInterfaces
		monitorUSBAdapters = oldMonitorUSBAdapters
		otherInterfaces = oldOtherInterfaces
	})
}

func capabilitiesByID(report Report) map[string]Capability {
	result := make(map[string]Capability, len(report.Capabilities))
	for _, capability := range report.Capabilities {
		result[capability.ID] = capability
	}
	return result
}

func TestAssessReady(t *testing.T) {
	stubReadyAssessment(t)
	report := Assess("wlan0")
	if !report.Ready || !report.Privileged || report.Platform != "linux" {
		t.Fatalf("unexpected ready report: %+v", report)
	}
	for _, capability := range report.Capabilities {
		if capability.Status != StatusReady {
			t.Errorf("%s status = %q, want ready", capability.ID, capability.Status)
		}
	}
}

func TestAssessStatusMapping(t *testing.T) {
	t.Run("unsupported platform", func(t *testing.T) {
		stubReadyAssessment(t)
		goos = "freebsd"
		report := Assess("wlan0")
		if report.Ready {
			t.Fatal("unsupported platform reported ready")
		}
		if got := capabilitiesByID(report)["platform"].Status; got != StatusUnsupported {
			t.Fatalf("platform status = %q, want unsupported", got)
		}
	})

	t.Run("privilege setup", func(t *testing.T) {
		stubReadyAssessment(t)
		isPrivileged = func() bool { return false }
		report := Assess("wlan0")
		if report.Ready || report.Privileged {
			t.Fatal("unprivileged report marked ready")
		}
		if got := capabilitiesByID(report)["privileges"].Status; got != StatusSetupRequired {
			t.Fatalf("privilege status = %q, want setup_required", got)
		}
	})

	t.Run("missing tool remediation", func(t *testing.T) {
		stubReadyAssessment(t)
		listTools = func() map[string]toolchain.ToolStatus {
			return map[string]toolchain.ToolStatus{
				"chisel": {Installed: false, RequiredFor: []string{"chisel_tunnel"}, InstallHint: "brew install chisel"},
			}
		}
		capability := capabilitiesByID(Assess("wlan0"))["tool_chisel"]
		if capability.Status != StatusSetupRequired {
			t.Fatalf("tool status = %q, want setup_required", capability.Status)
		}
		if !strings.Contains(capability.Action, "nowifi tools install --all") || !strings.Contains(capability.Action, "while online") {
			t.Fatalf("tool action lacks online installation guidance: %q", capability.Action)
		}
	})

	t.Run("macOS builtin monitor limit", func(t *testing.T) {
		stubReadyAssessment(t)
		goos = "darwin"
		monitorSupported = func(string) bool {
			t.Fatal("built-in macOS interface should use its known platform limit")
			return true
		}
		capability := capabilitiesByID(Assess("en0"))["monitor_mode"]
		if capability.Status != StatusUnsupported {
			t.Fatalf("monitor status = %q, want unsupported", capability.Status)
		}
		if !strings.Contains(capability.Summary, "built-in macOS") {
			t.Fatalf("monitor summary omits platform limit: %q", capability.Summary)
		}
	})

	t.Run("missing endpoints and alternate", func(t *testing.T) {
		stubReadyAssessment(t)
		loadConfig = func() (*config.Config, error) { return config.Defaults(), nil }
		otherInterfaces = func(string) []string { return nil }
		capabilities := capabilitiesByID(Assess("en0"))
		for _, id := range []string{"ssh_endpoint", "proxy_endpoint", "tunnel_endpoints", "alternate_interface"} {
			if capabilities[id].Status != StatusSetupRequired {
				t.Errorf("%s status = %q, want setup_required", id, capabilities[id].Status)
			}
			if capabilities[id].Action == "" {
				t.Errorf("%s has no remediation", id)
			}
		}
	})
}

func TestAssessMonitorAdapterCapability(t *testing.T) {
	t.Run("detected adapter guides interface selection", func(t *testing.T) {
		stubReadyAssessment(t)
		goos = "darwin"
		monitorSupported = func(string) bool { return false }
		monitorInterfaces = func() []string { return nil }
		monitorUSBAdapters = func() []monitor.USBAdapter {
			return []monitor.USBAdapter{
				{Vendor: "0x0bda", Product: "RTL8812BU WiFi Adapter", Chipset: "RTL8812BU"},
				{Vendor: "0x0bda", Product: "Second identical dongle", Chipset: "RTL8812BU"},
			}
		}
		capability := capabilitiesByID(Assess("en0"))["monitor_adapter"]
		if capability.Status != StatusSetupRequired {
			t.Fatalf("monitor_adapter status = %q, want setup_required", capability.Status)
		}
		if !strings.Contains(capability.Summary, "Detected USB Wi-Fi adapter: Realtek RTL8812BU") {
			t.Fatalf("summary omits detected chipset: %q", capability.Summary)
		}
		if strings.Contains(capability.Summary, "adapters") {
			t.Fatalf("duplicate chipsets should not pluralize the summary: %q", capability.Summary)
		}
		if !strings.Contains(capability.Action, "--interface") {
			t.Fatalf("action omits --interface guidance: %q", capability.Action)
		}
	})

	t.Run("multiple distinct chipsets pluralize", func(t *testing.T) {
		stubReadyAssessment(t)
		goos = "darwin"
		monitorSupported = func(string) bool { return false }
		monitorInterfaces = func() []string { return nil }
		monitorUSBAdapters = func() []monitor.USBAdapter {
			return []monitor.USBAdapter{
				{Vendor: "0x0bda", Chipset: "RTL8812BU"},
				{Vendor: "0cf3", Chipset: "AR9271"},
			}
		}
		capability := capabilitiesByID(Assess("en0"))["monitor_adapter"]
		if !strings.Contains(capability.Summary, "Detected USB Wi-Fi adapters: Realtek RTL8812BU, Atheros AR9271") {
			t.Fatalf("summary omits detected chipsets: %q", capability.Summary)
		}
	})

	t.Run("no adapter detected lists known-good chipsets", func(t *testing.T) {
		stubReadyAssessment(t)
		goos = "darwin"
		monitorSupported = func(string) bool { return false }
		monitorInterfaces = func() []string { return nil }
		monitorUSBAdapters = func() []monitor.USBAdapter { return nil }
		capability := capabilitiesByID(Assess("en0"))["monitor_adapter"]
		if capability.Status != StatusSetupRequired {
			t.Fatalf("monitor_adapter status = %q, want setup_required", capability.Status)
		}
		if !strings.Contains(capability.Summary, "No USB monitor-mode adapter detected") {
			t.Fatalf("summary omits no-adapter finding: %q", capability.Summary)
		}
		for _, chipset := range []string{"RTL8812AU/BU", "AR9271", "MT7612U", "RT5372"} {
			if !strings.Contains(capability.Action, chipset) {
				t.Errorf("action omits known-good chipset %s: %q", chipset, capability.Action)
			}
		}
	})

	t.Run("omitted when monitor mode is ready", func(t *testing.T) {
		stubReadyAssessment(t)
		monitorUSBAdapters = func() []monitor.USBAdapter {
			t.Fatal("USB adapter probe must not run when monitor mode is ready")
			return nil
		}
		if _, ok := capabilitiesByID(Assess("wlan0"))["monitor_adapter"]; ok {
			t.Fatal("monitor_adapter capability present although monitor mode is ready")
		}
	})

	t.Run("omitted on unsupported platform", func(t *testing.T) {
		stubReadyAssessment(t)
		goos = "freebsd"
		report := Assess("wlan0")
		if _, ok := capabilitiesByID(report)["monitor_adapter"]; ok {
			t.Fatal("monitor_adapter capability present on unsupported platform")
		}
	})
}
