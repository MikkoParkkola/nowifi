// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/report"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/spf13/cobra"
)

var (
	diagnoseReportFormat string
	diagnoseOutput       string
	diagnoseJSON         bool
	diagnoseFast         bool
)

var diagnoseCmd = &cobra.Command{
	Use:   "diagnose",
	Short: "Read-only network security assessment",
	Long: `Diagnose the current network without changing anything.

Reports whether you are online, need to log in, or are offline, probes which
protocols are reachable, and lists findings. No MAC changes. No tunnels. No
proxy. Pure read-only assessment.

` + "`nowifi --probe-only` and `nowifi --dry-run` run this same check.",
	RunE: runDiagnose,
}

func init() {
	diagnoseCmd.Flags().StringVarP(&diagnoseReportFormat, "format", "f", "terminal",
		"Output format: terminal, json, markdown")
	diagnoseCmd.Flags().StringVarP(&diagnoseReportFormat, "report", "r", "terminal",
		"Alias for --format")
	_ = diagnoseCmd.Flags().MarkHidden("report")
	diagnoseCmd.Flags().BoolVar(&diagnoseJSON, "json", false, "Print the report as JSON")
	diagnoseCmd.Flags().BoolVar(&diagnoseFast, "fast", false, "Skip probe delays")
	diagnoseCmd.Flags().StringVarP(&diagnoseOutput, "output", "o", "",
		"Write report to file (default: stdout)")
}

func diagnoseFormat() (string, error) {
	format := diagnoseReportFormat
	if diagnoseJSON {
		format = "json"
	}
	switch format {
	case "terminal", "markdown", "json":
	default:
		return "", fmt.Errorf("unknown report format %q: use terminal, markdown, or json", format)
	}
	if diagnoseOutput != "" && format == "terminal" {
		return "", fmt.Errorf("--output needs a file format: add --format markdown or --json")
	}
	return format, nil
}

func runDiagnose(cmd *cobra.Command, args []string) error {
	format, err := diagnoseFormat()
	if err != nil {
		return err
	}
	if cmd.Parent() != nil {
		loadConfigDefaults(cmd.Root())
		if err := validateServerFlags(); err != nil {
			return err
		}
	}
	stealth := flagStealth && !diagnoseFast && !flagFast
	report.Version = version

	var progress io.Writer = os.Stdout
	if format == "terminal" {
		printBanner("Diagnosis Mode (read-only)")
	} else {
		progress = os.Stderr
	}

	iface := flagInterface
	wifi, wifiErr := platform.GetWifiInfo(iface)
	fmt.Fprintf(progress, "  Network: %s\n", describeWifi(wifi, wifiErr))

	fmt.Fprintln(progress, "  Checking the connection...")
	portalInfo := detect.DetectPortal(iface)
	status := describeConnection(portalInfo, checkOnline(context.Background()))
	if format != "terminal" {
		printConnectionStatus(progress, status)
	}
	if status.State == stateOffline {
		rPortal := mapPortalInfo(portalInfo, wifi)
		rPortal.IsCaptive = false
		rPortal.PortalType = string(detect.PortalNone)
		rPortal.Diagnosis = buildDiagnosis(status, &probe.ProbeResults{}, portalInfo, nil)
		return emitDiagnosis(format, rPortal, report.ProbeResults{})
	}

	if stealth {
		fmt.Fprintln(progress, "  Probing protocols (add --fast to skip delays)...")
	} else {
		fmt.Fprintln(progress, "  Probing protocols...")
	}
	probes := probe.ProbeAllWithOptions(context.Background(), probe.ProbeOptions{
		Interface:      iface,
		Stealth:        stealth,
		TunnelServerIP: extractHost(flagTunnelServer),
		Timeout:        90 * time.Second,
		Parallel:       4,
		UseCache:       true,
	})

	bpConfig := buildBypassConfig(portalInfo, stealth)
	rPortal := mapPortalInfo(portalInfo, wifi)
	rPortal.Diagnosis = buildDiagnosis(status, probes, portalInfo, bpConfig)
	return emitDiagnosis(format, rPortal, mapReportProbes(probes))
}

func emitDiagnosis(format string, rPortal report.PortalInfo, rProbes report.ProbeResults) error {
	switch format {
	case "terminal":
		report.PrintTerminal(rPortal, rProbes, nil)
		return nil
	case "markdown":
		return writeOutput(report.GenerateMarkdown(rPortal, rProbes, nil))
	default:
		return writeOutput(report.GenerateJSON(rPortal, rProbes, nil))
	}
}

func openLabel(open bool) string {
	if open {
		return "reachable"
	}
	return "blocked"
}

// buildDiagnosis lists the findings of a read-only check.
func buildDiagnosis(status connectionStatus, probes *probe.ProbeResults, portal *detect.PortalInfo, cfg *bypass.Config) *report.Diagnosis {
	d := &report.Diagnosis{State: status.State, Summary: status.Summary, NextStep: status.NextStep, Findings: []report.Finding{}}
	if status.State == stateOnline || status.State == stateOffline {
		return d
	}
	for _, a := range techniques.AssessBypassTechniques(diagnoseSignalsForConfig(probes, portal, cfg)) {
		if !a.Feasible {
			continue
		}
		meta, ok := techniques.SuccessResultMetadataByID(a.ID)
		if !ok {
			meta, _ = techniques.FindingResultMetadataByID(a.ID)
		}
		if meta.Severity == "" {
			meta.Severity = "info"
		}
		d.Findings = append(d.Findings, report.Finding{
			Number:      a.Number,
			Technique:   a.Name,
			Severity:    meta.Severity,
			Reason:      a.Reason,
			Remediation: meta.Remediation,
			Labels:      techniques.Labels(a.BypassTechniqueInfo),
		})
	}
	return d
}

// assessMethods counts how many bypass techniques would be feasible
// based on probe results. This is a read-only assessment.
func assessMethods(probes *probe.ProbeResults, portal *detect.PortalInfo) int {
	return assessMethodsForConfig(probes, portal, nil)
}

func assessMethodsForConfig(probes *probe.ProbeResults, portal *detect.PortalInfo, config *bypass.Config) int {
	return techniques.CountFeasibleBypassTechniques(diagnoseSignalsForConfig(probes, portal, config))
}

func diagnoseSignalsForConfig(probes *probe.ProbeResults, portal *detect.PortalInfo, config *bypass.Config) techniques.BypassTechniqueSignals {
	whitelistReachable := false
	for _, wl := range probes.Whitelists {
		if wl.IsOpen {
			whitelistReachable = true
			break
		}
	}

	signals := techniques.BypassTechniqueSignals{
		PortalDetected:     portal != nil && portal.IsCaptive,
		IPv6Open:           probes.IPv6.IsOpen,
		DNSOpen:            probes.DNS.IsOpen,
		ICMPOpen:           probes.ICMP.IsOpen,
		CloudflareOpen:     probes.Cloudflare.IsOpen,
		QUICOpen:           probes.QUIC.IsOpen,
		NTPOpen:            probes.NTP.IsOpen,
		DoHOpen:            probes.DoH.IsOpen,
		WhitelistReachable: whitelistReachable,
		HTTP443Open:        portOpen(probes, 443),
		HTTP8080Open:       portOpen(probes, 8080),
	}
	signals.DoQOpen = probes.QUIC.IsOpen
	if config != nil {
		signals.CAPPORTAvailable = config.CAPPORTURL != ""
		signals.DHCPClasslessRoutesAvailable = len(config.DHCPClasslessRoutes) > 0
		signals.ECHServerConfigured = config.ECHServerURL != "" && config.ECHConfigListBase64 != ""
		signals.WSServerConfigured = config.WSServerURL != ""
		signals.MASQUEServerConfigured = config.MASQUEServerURL != ""
		signals.WTServerConfigured = config.WTServerURL != ""
		signals.H2ProxyConfigured = config.H2ProxyURL != ""
		signals.SSEServerConfigured = config.SSEServerURL != ""
		signals.GRPCServerConfigured = config.GRPCServerURL != ""
		signals.ConnectIPServerConfigured = config.ConnectIPServerURL != ""
		signals.SSHServerConfigured = config.SSHServer != ""
		signals.UpstreamProxyConfigured = config.UpstreamProxy != ""
		signals.HTTP3Open = probes.QUIC.IsOpen && (config.HTTP3Server != "" || config.TunnelServer != "")
	}
	return signals
}

// portOpen checks if a specific TCP port was found open in probe results.
func portOpen(probes *probe.ProbeResults, port int) bool {
	for _, p := range probes.OpenPorts {
		if p.Port == port && p.IsOpen {
			return true
		}
	}
	return false
}

// writeOutput writes content to diagnoseOutput file or stdout.
func writeOutput(content string) error {
	if diagnoseOutput != "" {
		if err := os.WriteFile(diagnoseOutput, []byte(content), 0o600); err != nil {
			return fmt.Errorf("could not write report to %s: %w", diagnoseOutput, err)
		}
		fmt.Fprintf(os.Stderr, "  Report saved to %s\n", diagnoseOutput)
		return nil
	}
	fmt.Println(content)
	return nil
}
