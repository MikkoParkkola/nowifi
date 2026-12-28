// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package preflight assesses locally available nowifi capabilities without
// internet requests, active network probes, or runtime dependency downloads.
package preflight

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/monitor"
	"github.com/MikkoParkkola/nowifi/internal/privilege"
	"github.com/MikkoParkkola/nowifi/internal/toolchain"
)

const (
	StatusReady         = "ready"
	StatusSetupRequired = "setup_required"
	StatusUnsupported   = "unsupported"
)

const installAction = "Run nowifi tools install --all while online to prepare offline tools."

// Report summarizes local readiness. Ready covers the supported platform and
// privilege prerequisites; individual optional techniques can still require
// setup, as shown by their capabilities.
type Report struct {
	Platform     string       `json:"platform"`
	Privileged   bool         `json:"privileged"`
	Ready        bool         `json:"ready"`
	Capabilities []Capability `json:"capabilities"`
}

// Capability describes one local prerequisite or optional method family.
type Capability struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Action  string `json:"action,omitempty"`
}

var (
	goos              = runtime.GOOS
	isPrivileged      = privileged
	listTools         = toolchain.ListTools
	loadConfig        = config.Load
	monitorSupported  = monitor.CheckSupport
	monitorInterfaces = monitor.FindInterfaces
	otherInterfaces   = alternateInterfaces
)

// Assess inspects only local configuration, executable lookup paths, network
// interface metadata, and monitor-mode support. It never contacts an endpoint.
func Assess(iface string) Report {
	report := Report{Platform: goos, Privileged: isPrivileged()}
	if !report.Privileged && goos == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		status, err := privilege.NewClient().Status(ctx)
		cancel()
		if err == nil && status.Running {
			report.Privileged = true
		}
	}
	supportedPlatform := goos == "darwin" || goos == "linux"
	report.Ready = supportedPlatform && report.Privileged

	if supportedPlatform {
		report.Capabilities = append(report.Capabilities, Capability{
			ID: "platform", Name: "Operating system", Status: StatusReady,
			Summary: fmt.Sprintf("%s supports nowifi's local network operations.", goos),
		})
	} else {
		report.Capabilities = append(report.Capabilities, Capability{
			ID: "platform", Name: "Operating system", Status: StatusUnsupported,
			Summary: fmt.Sprintf("%s is not a supported nowifi platform; use macOS or Linux.", goos),
			Action:  "Use a macOS or Linux device. " + installAction,
		})
	}
	if report.Privileged {
		report.Capabilities = append(report.Capabilities, Capability{
			ID: "privileges", Name: "Network privileges", Status: StatusReady,
			Summary: "Administrator privileges are available for local network changes.",
		})
	} else {
		report.Capabilities = append(report.Capabilities, Capability{
			ID: "privileges", Name: "Network privileges", Status: StatusSetupRequired,
			Summary: "Network changes and monitor mode require administrator privileges.",
			Action:  "Run nowifi privilege install on macOS, or use sudo on Linux, for network-changing operations. " + installAction,
		})
	}

	report.Capabilities = append(report.Capabilities, toolCapabilities()...)
	cfg, err := loadConfig()
	if err != nil || cfg == nil {
		cfg = config.Defaults()
	}
	iface = strings.TrimSpace(iface)
	if iface == "" {
		iface = cfg.Interface
	}

	report.Capabilities = append(report.Capabilities,
		monitorCapability(iface),
		alternateCapability(iface),
		endpointCapability("ssh_endpoint", "SSH endpoint", cfg.SSHServer != "",
			"Configure an SSH server before going offline to enable SSH dynamic forwarding."),
		endpointCapability("proxy_endpoint", "Proxy endpoint", cfg.UpstreamProxy != "" || cfg.H2Proxy != "" || cfg.CFWorkers != "" || cfg.CFWorkersURL != "",
			"Configure an upstream proxy before going offline to enable proxy-based methods."),
		endpointCapability("tunnel_endpoints", "Tunnel endpoints", hasTunnelEndpoint(cfg),
			"Configure tunnel servers before going offline to enable their corresponding methods."),
	)
	return report
}

func toolCapabilities() []Capability {
	statuses := listTools()
	names := make([]string, 0, len(statuses))
	for name := range statuses {
		names = append(names, name)
	}
	sort.Strings(names)

	capabilities := make([]Capability, 0, len(names))
	for _, name := range names {
		status := statuses[name]
		capability := Capability{ID: "tool_" + name, Name: "Tool: " + name}
		if status.Installed {
			capability.Status = StatusReady
			capability.Summary = "Installed locally; no runtime download is needed."
		} else {
			capability.Status = StatusSetupRequired
			if len(status.RequiredFor) > 0 {
				capability.Summary = "Not installed; optional methods unavailable: " + strings.Join(status.RequiredFor, ", ") + "."
			} else {
				capability.Summary = "Not installed; its optional methods are unavailable offline."
			}
			capability.Action = installAction
			if status.InstallHint != "" {
				capability.Action += " System-package alternative: " + status.InstallHint + "."
			}
		}
		capabilities = append(capabilities, capability)
	}
	return capabilities
}

func monitorCapability(iface string) Capability {
	capability := Capability{ID: "monitor_mode", Name: "Monitor mode"}
	if goos != "darwin" && goos != "linux" {
		capability.Status = StatusUnsupported
		capability.Summary = "Monitor mode is supported only on macOS and Linux."
		capability.Action = "Use a supported platform and adapter. " + installAction
		return capability
	}
	if goos == "darwin" && (iface == "" || iface == "en0") {
		capability.Status = StatusUnsupported
		capability.Summary = "The built-in macOS WiFi interface does not support monitor mode."
	} else if monitorSupported(iface) {
		capability.Status = StatusReady
		capability.Summary = "The selected interface reports local monitor-mode support."
		return capability
	} else {
		capability.Status = StatusUnsupported
		capability.Summary = "The selected interface does not report monitor-mode support."
	}

	alternates := monitorInterfaces()
	sort.Strings(alternates)
	capability.Action = "Connect a monitor-mode-capable adapter before using capture or cracking methods. " + installAction
	if len(alternates) > 0 {
		capability.Summary += " A potentially capable local adapter is available: " + alternates[0] + "."
		capability.Action = "Select " + alternates[0] + " for monitor mode after verifying adapter support. " + installAction
	}
	return capability
}

func alternateCapability(iface string) Capability {
	capability := Capability{ID: "alternate_interface", Name: "Alternate network interface"}
	alternates := otherInterfaces(iface)
	if len(alternates) > 0 {
		capability.Status = StatusReady
		capability.Summary = "A secondary active local interface is available: " + alternates[0] + "."
		return capability
	}
	capability.Status = StatusSetupRequired
	capability.Summary = "No secondary active interface is currently available."
	capability.Action = "Connect an authorized secondary interface before relying on secondary-interface bypass. " + installAction
	return capability
}

func endpointCapability(id, name string, configured bool, action string) Capability {
	if configured {
		return Capability{
			ID: id, Name: name, Status: StatusReady,
			Summary: "A saved endpoint is configured locally; no connection was attempted.",
		}
	}
	return Capability{
		ID: id, Name: name, Status: StatusSetupRequired,
		Summary: "No saved endpoint is configured for this optional method family.",
		Action:  action + " " + installAction,
	}
}

func hasTunnelEndpoint(cfg *config.Config) bool {
	return cfg.TunnelServer != "" || cfg.DNSDomain != "" || cfg.ICMPServer != "" ||
		cfg.QUICServer != "" || cfg.NTPServer != "" || cfg.VPNServer != "" ||
		cfg.DoQServer != "" || cfg.HTTP3Server != "" || cfg.WSServer != "" ||
		cfg.ECHServer != "" || cfg.MASQUEServer != "" || cfg.WTServer != "" ||
		cfg.SSEServer != "" || cfg.GRPCServer != "" || cfg.ConnectIPServer != ""
}

func alternateInterfaces(iface string) []string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var alternates []string
	for _, candidate := range interfaces {
		if candidate.Name == iface || candidate.Flags&net.FlagUp == 0 || candidate.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := candidate.Addrs()
		if err == nil && len(addresses) > 0 {
			alternates = append(alternates, candidate.Name)
		}
	}
	sort.Strings(alternates)
	return alternates
}
