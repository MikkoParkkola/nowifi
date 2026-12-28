// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/MikkoParkkola/nowifi/internal/preflight"
	"github.com/spf13/cobra"
)

var preflightJSON bool

var preflightCmd = &cobra.Command{
	Use:   "preflight",
	Short: "Check offline readiness without contacting the network",
	Run: func(cmd *cobra.Command, args []string) {
		report := preflight.Assess(flagInterface)
		if preflightJSON {
			_ = json.NewEncoder(os.Stdout).Encode(report)
			return
		}
		fmt.Println("Offline readiness (no network requests performed):")
		for _, capability := range report.Capabilities {
			fmt.Printf("  %-16s %-30s %s\n", capability.Status, capability.Name, capability.Summary)
			if capability.Action != "" {
				fmt.Printf("  %-16s %s\n", "", capability.Action)
			}
		}
	},
}

func init() {
	preflightCmd.Flags().BoolVar(&preflightJSON, "json", false, "Emit the local readiness report as JSON")
}
