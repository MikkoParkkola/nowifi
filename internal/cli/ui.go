// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/MikkoParkkola/nowifi/internal/ui"
	"github.com/spf13/cobra"
)

var uiPort int

var uiCmd = &cobra.Command{
	Use:   "ui",
	Short: "Launch the web dashboard",
	Long: `Launch the embedded web dashboard.

Starts a real-time dark-themed dashboard. Open http://127.0.0.1:8321
(default port) in your browser. The dashboard shows:

  - Network overview (SSID, gateway, MAC)
  - Connection and captive portal status, including the login page
  - Configured servers
  - Protocol probe results (live updates)
  - Bypass method feasibility table
  - Action buttons (Check Connection, Diagnose, Probe Only, Clear Results)
  - Live log stream

The dashboard is read-only and does not change network settings.
It uses the servers saved in your configuration.

The dashboard binds to 127.0.0.1 only (not exposed to the network).`,
	Run: runUI,
}

func init() {
	uiCmd.Flags().IntVar(&uiPort, "port", 8321, "Dashboard listen port")
}

func runUI(cmd *cobra.Command, args []string) {
	fmt.Printf("\nnowifi v%s -- Web Dashboard\n\n", version)
	if err := configureDashboard(cmd); err != nil {
		failure(err.Error(), "Run `nowifi config list` to review saved values.")
		return
	}
	if err := ui.Serve(uiPort); err != nil {
		failure(fmt.Sprintf("could not start the dashboard: %v", err), "Try another port with `nowifi ui --port 8322`.")
	}
}

func configureDashboard(cmd *cobra.Command) error {
	loadConfigDefaults(cmd.Root())
	if err := validateServerFlags(); err != nil {
		return err
	}
	ui.SetInterface(flagInterface)
	ui.Configure(dashboardOptions())
	return nil
}

func dashboardOptions() ui.Options {
	o := ui.Options{
		TunnelHost: extractHost(flagTunnelServer),
		Describe: func(p *detect.PortalInfo) (string, string) {
			st := describeConnection(p, checkOnline(context.Background()))
			return st.State, st.Summary
		},
		Signals: func(probes *probe.ProbeResults, p *detect.PortalInfo) techniques.BypassTechniqueSignals {
			return diagnoseSignalsForConfig(probes, p, buildBypassConfig(p, false))
		},
	}
	for _, f := range serverFlags {
		switch f.name {
		case "ech-config-list", "tunnel-token", "tunnel-cert-pin":
			continue
		}
		if v := *f.value; v != "" {
			o.Servers = append(o.Servers, ui.ServerState{Name: f.name, Host: serverHost(v)})
		}
	}
	return o
}

// serverHost returns only the host part of a server address.
func serverHost(v string) string {
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			return u.Host
		}
		return "configured"
	}
	if i := strings.LastIndex(v, "@"); i >= 0 {
		v = v[i+1:]
	}
	if host, port, err := net.SplitHostPort(v); err == nil {
		return net.JoinHostPort(host, port)
	}
	host, _, _ := strings.Cut(v, "/")
	host, _, _ = strings.Cut(host, "?")
	return host
}
