// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/guard"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/toolchain"
	"github.com/spf13/cobra"
)

var doctorJSON bool

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check system health and diagnose common issues",
	Long: `Check system health and diagnose common issues.

Quick non-interactive health check. Required checks cover what nowifi needs
to run. Optional checks cover privileges, external tools, and connectivity,
and explain what each missing item affects. The exit status is non-zero only
when a required check fails.`,
	Run: runDoctor,
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

type doctorCheck struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Required bool   `json:"required"`
	Detail   string `json:"detail,omitempty"`
}

func requiredChecksOK(checks []doctorCheck) bool {
	for _, c := range checks {
		if c.Required && !c.OK {
			return false
		}
	}
	return true
}

func init() {
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "Output machine-readable JSON")
}

func runDoctor(cmd *cobra.Command, args []string) {
	checks := collectDoctorChecks()
	ok := requiredChecksOK(checks)
	if !ok {
		fail()
	}

	if doctorJSON {
		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetIndent("", "  ")
		if err := enc.Encode(doctorReport{OK: ok, Checks: checks}); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "doctor json: %v\n", err)
			fail()
		}
		return
	}

	fmt.Println("\nnowifi — Doctor")
	printDoctorChecks(checks)
	fmt.Println()
	if ok {
		fmt.Println("  Ready. All required checks passed.")
	} else {
		fmt.Println("  Not ready. Fix the failed required checks above.")
	}
	fmt.Println()
}

func printDoctorChecks(checks []doctorCheck) {
	for _, required := range []bool{true, false} {
		title := "Optional"
		if required {
			title = "Required"
		}
		fmt.Printf("\n  %s\n", bold(title))
		for _, c := range checks {
			if c.Required != required {
				continue
			}
			statusStr := green("OK  ")
			if !c.OK {
				statusStr = yellow("INFO")
				if required {
					statusStr = red("FAIL")
				}
			}
			msg := fmt.Sprintf("  %s %s", statusStr, c.Name)
			if c.Detail != "" {
				msg += "  " + c.Detail
			}
			fmt.Println(msg)
		}
	}
}

func collectDoctorChecks() []doctorCheck {
	checks := make([]doctorCheck, 0, 14)
	required := func(label string, ok bool, detail string) {
		checks = append(checks, doctorCheck{Name: label, OK: ok, Required: true, Detail: detail})
	}
	optional := func(label string, ok bool, detail string) {
		checks = append(checks, doctorCheck{Name: label, OK: ok, Detail: detail})
	}

	osOK := runtime.GOOS == "darwin" || runtime.GOOS == "linux"
	required("Operating system", osOK, fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH))

	iface := flagInterface
	if platform.InterfaceExists(iface) {
		required("Network interface", true, iface)
	} else {
		required("Network interface", false, fmt.Sprintf("%q was not found; pass --interface", iface))
	}

	if cfg, err := config.Load(); err != nil {
		required("Configuration", false, fmt.Sprintf("%s: %v", config.Path(), err))
	} else if key := invalidSavedServer(cfg); key != "" {
		required("Configuration", false, fmt.Sprintf("saved value %q is invalid; run `nowifi config unset %s`", key, key))
	} else {
		required("Configuration", true, config.Path())
	}

	if _, err := os.Lstat(guard.DefaultJournalPath(config.Dir())); err == nil {
		required("Leftover changes", false, "an earlier session left changes; run `sudo nowifi reset`")
	} else {
		required("Leftover changes", true, "none")
	}

	wifi, wifiErr := platform.GetWifiInfo(iface)
	wifiOK := wifiErr == nil && wifi != nil
	wifiDetail := "no Wi-Fi details; wired or unsupported adapter"
	if wifiOK {
		wifiDetail = describeWifi(wifi, nil)
	}
	optional("Wi-Fi connection", wifiOK, wifiDetail)

	sudoOK := os.Geteuid() == 0
	sudoDetail := "running as root"
	if !sudoOK {
		sudoDetail = "needed only for `sudo nowifi`, watch, reset, and crack"
	}
	optional("Administrator rights", sudoOK, sudoDetail)

	for _, t := range []string{"chisel", "hysteria", "cloudflared"} {
		path := toolchain.FindTool(t)
		detail := path
		if path == "" {
			detail = "missing; needed only for " + toolPurpose(t, "") + " (nowifi tools -d)"
		}
		optional("Tool: "+t, path != "", detail)
	}

	// DNS resolution.
	dnsOK := false
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	addrs, dnsErr := net.DefaultResolver.LookupHost(ctx, "cloudflare.com")
	cancel()
	if dnsErr == nil && len(addrs) > 0 {
		dnsOK = true
	}
	dnsDetail := "cloudflare.com"
	if !dnsOK {
		dnsDetail = "cannot resolve cloudflare.com (expected when offline or behind a portal)"
	}
	optional("DNS resolution", dnsOK, dnsDetail)

	// Internet reachability.
	inetOK := false
	client := &http.Client{Timeout: 5 * time.Second}
	req, reqErr := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://connectivitycheck.gstatic.com/generate_204", nil)
	inetErr := reqErr
	var resp *http.Response
	if reqErr == nil {
		resp, inetErr = client.Do(req)
	}
	if inetErr == nil {
		resp.Body.Close()
		inetOK = resp.StatusCode == 204
	}
	inetDetail := ""
	if !inetOK {
		inetDetail = "connectivity check failed (expected behind captive portal)"
	}
	optional("Internet reachable", inetOK, inetDetail)

	return checks
}

// invalidSavedServer returns the key of the first invalid saved server value.
func invalidSavedServer(cfg *config.Config) string {
	for _, f := range serverFlags {
		val := *f.field(cfg)
		if val == "" || f.validate == nil {
			continue
		}
		if _, err := f.validate(val); err != nil {
			return f.key
		}
	}
	return ""
}
