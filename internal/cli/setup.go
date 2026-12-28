// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/server"
	"github.com/MikkoParkkola/nowifi/internal/telemetry"
	"github.com/MikkoParkkola/nowifi/internal/toolchain"
	"github.com/spf13/cobra"
)

var setupWizard bool

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Interactive first-time setup wizard",
	Long: `Interactive first-time setup wizard.

Asks which network interface to use, whether to download optional tools,
and whether you have a tunnel server. Answers are saved to your
configuration. Run this once after installing nowifi.

Use --wizard for guided endpoint, consent, safety, and offline wordlist setup.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if setupWizard {
			runGuidedSetup()
			return nil
		}
		return runSetup(cmd, args)
	},
}

func init() {
	setupCmd.Flags().BoolVar(&setupWizard, "wizard", false, "Guide optional endpoints, consent, safety, and offline wordlist setup")
}

func telemetryIsEnabled() bool { return telemetry.IsEnabled() }

// setupAnswers collects the wizard's choices.
type setupAnswers struct {
	Interface    string
	TunnelServer string
	Download     bool
	Telemetry    bool
}

func askSetup(detected string, cfg *config.Config, missingTools []string) setupAnswers {
	out := os.Stdout
	var a setupAnswers

	fmt.Println("\n1. Network interface")
	for {
		answer, ok := readLine(out, fmt.Sprintf("   Use %s? Press Enter to accept, or type another name: ", detected))
		if !ok || answer == "" {
			a.Interface = detected
			break
		}
		if _, err := platform.ValidateInterface(answer); err != nil || !interfaceExists(answer) {
			fmt.Printf("   %q is not an available interface.\n", answer)
			continue
		}
		a.Interface = answer
		break
	}

	fmt.Println("\n2. Optional tools")
	if len(missingTools) == 0 {
		fmt.Println("   The recommended tunnel tools are installed.")
	} else {
		fmt.Printf("   Not installed: %s. They are only needed for some tunnel techniques.\n", strings.Join(missingTools, ", "))
		a.Download = confirm(out, "   Download them now?")
	}

	fmt.Println("\n3. Tunnel server")
	if cfg.TunnelServer != "" {
		fmt.Printf("   Saved: %s\n", server.RedactURLSecrets(cfg.TunnelServer))
	}
	fmt.Println("   Optional. You can create one later with `nowifi server create`.")
	for {
		answer, ok := readLine(out, "   Chisel tunnel URL (Enter to skip): ")
		if !ok || answer == "" {
			break
		}
		normalized, err := platform.ValidateURL(answer)
		if err != nil {
			fmt.Printf("   %v\n", err)
			continue
		}
		a.TunnelServer = normalized
		break
	}

	fmt.Println("\n4. Anonymous telemetry")
	if telemetryIsEnabled() {
		fmt.Println("   Already enabled.")
	} else {
		fmt.Println("   Collected only if enabled: technique, success, provider, duration, version, country.")
		fmt.Println("   Never collected: IP, MAC, SSID, portal URL, DNS names.")
		a.Telemetry = confirm(out, "   Enable anonymous telemetry?")
	}
	return a
}

func saveSetup(cfg *config.Config, a setupAnswers) error {
	cfg.Interface = a.Interface
	if a.TunnelServer != "" {
		cfg.TunnelServer = a.TunnelServer
	}
	return config.Save(cfg)
}

func runSetup(cmd *cobra.Command, args []string) error {
	fmt.Println("\nnowifi — Setup Wizard")
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return fmt.Errorf("unsupported OS %s: nowifi supports macOS and Linux", runtime.GOOS)
	}
	if !interactiveInput() {
		return fmt.Errorf("setup needs an interactive terminal; use `nowifi config set` in scripts")
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("could not read %s: %w", config.Path(), err)
	}

	var missing []string
	for _, t := range []string{"chisel", "hysteria", "cloudflared"} {
		if toolchain.FindTool(t) == "" {
			missing = append(missing, t)
		}
	}
	a := askSetup(flagInterface, cfg, missing)
	if err := saveSetup(cfg, a); err != nil {
		return fmt.Errorf("could not save configuration: %w", err)
	}
	flagInterface = a.Interface
	fmt.Printf("\n   Saved to %s\n", config.Path())

	if a.Download {
		for _, t := range missing {
			fmt.Printf("   Downloading %s... ", t)
			if _, err := toolchain.DownloadTool(t); err != nil {
				fmt.Printf("failed: %v\n", err)
			} else {
				fmt.Println("done")
			}
		}
	}
	if a.Telemetry {
		if err := telemetry.Enable(); err != nil {
			fmt.Printf("   Could not enable telemetry: %v\n", err)
		}
	}

	fmt.Println("\n5. Connection check")
	portalInfo := detect.DetectPortal(flagInterface)
	printConnectionStatus(os.Stdout, describeConnection(portalInfo, checkOnline(context.Background())))

	fmt.Println("\n6. Readiness")
	checks := collectDoctorChecks()
	printDoctorChecks(checks)
	fmt.Println()
	if !requiredChecksOK(checks) {
		failure("setup is not complete.", "Fix the failed required checks above and run `nowifi doctor`.")
		return nil
	}
	fmt.Println("  Ready for `nowifi diagnose` and `sudo nowifi`.")
	if !anyConfiguredServer(cfg) {
		fmt.Println("  No tunnel server is configured, so techniques that need one will be skipped.")
		fmt.Println("  Create one while online with `nowifi server create`.")
	}
	fmt.Println()
	return nil
}

func anyConfiguredServer(cfg *config.Config) bool {
	for _, f := range serverFlags {
		switch f.name {
		case "tunnel-token", "tunnel-cert-pin", "ech-config-list", "doq-server":
			continue
		}
		if *f.field(cfg) != "" {
			return true
		}
	}
	return cfg.CFWorkers != ""
}
