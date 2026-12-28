//go:build darwin && cgo

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"fmt"

	"github.com/MikkoParkkola/nowifi/internal/ui"
	"github.com/spf13/cobra"
)

var menubarPort int

var menubarCmd = &cobra.Command{
	Use:   "menubar",
	Short: "Launch macOS menubar app with web dashboard",
	Long: `Launch the macOS system tray (menubar) application.

Shows the connection status in the macOS menu bar with quick actions:
  - Connect (explicit open-network selection)
  - Recover (explicit protected-network selection)
  - Run Audit (per-method approval)
  - Diagnose
  - Probe Only
  - Open Dashboard (web browser)
  - Clear Results
  - Reset Network
  - Quit

The web dashboard also starts on the configured port.
Both the menubar and dashboard run until you choose Quit.`,
	Run: runMenubar,
}

func init() {
	menubarCmd.Flags().IntVar(&menubarPort, "port", 8321, "Dashboard listen port")
}

func runMenubar(cmd *cobra.Command, args []string) {
	fmt.Printf("\nnowifi v%s -- Menubar + Dashboard\n\n", version)

	if err := configureDashboard(cmd); err != nil {
		failure(err.Error(), "Run `nowifi config list` to review saved values.")
		return
	}
	ln, err := ui.Listen(menubarPort)
	if err != nil {
		failure(fmt.Sprintf("could not start the dashboard: %v", err), "Try another port with `nowifi menubar --port 8322`.")
		return
	}
	// Start the web dashboard in the background.
	go func() {
		if err := ui.ServeListener(ln); err != nil {
			fmt.Printf("Dashboard error: %v\n", err)
		}
	}()

	// Run the system tray (blocks until quit).
	ui.RunTray(menubarPort)
}
