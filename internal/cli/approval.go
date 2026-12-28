// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"golang.org/x/term"
)

// techniqueApproval explains consequences after probing has selected a
// feasible method and immediately before that method has active side effects.
func techniqueApproval(approveAll bool) func(techniques.BypassTechniqueInfo) bool {
	quit := false
	reader := bufio.NewReader(os.Stdin)
	return func(info techniques.BypassTechniqueInfo) bool {
		fmt.Printf("\n  Selected: %s\n", info.Name)
		fmt.Printf("    Purpose:         %s\n", info.Reason)
		fmt.Printf("    Side effects:    %s\n", info.Risk)
		fmt.Printf("    Other users:     %s\n", info.VictimImpact)
		fmt.Printf("    Detection risk:  %s\n", info.DetectionRisk)
		if info.RequiresServer {
			fmt.Println("    Infrastructure:  uses your configured external endpoint")
		}
		if approveAll {
			fmt.Println("    Approved by --approve-all")
			return true
		}
		if quit {
			return false
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Println("    Skipped: interactive approval required (or explicitly use --approve-all)")
			return false
		}
		for {
			fmt.Print("    Run this active attempt? [y/N/q] ")
			answer, err := reader.ReadString('\n')
			if err != nil {
				return false
			}
			switch strings.ToLower(strings.TrimSpace(answer)) {
			case "y", "yes":
				return true
			case "q", "quit":
				quit = true
				return false
			case "", "n", "no":
				return false
			}
		}
	}
}
