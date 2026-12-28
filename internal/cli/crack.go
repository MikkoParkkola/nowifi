// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/server"
	"github.com/spf13/cobra"
)

var (
	crackTarget   string
	crackTimeout  int
	crackWordlist string
	crackScanOnly bool
	crackYes      bool
)

var crackCmd = &cobra.Command{
	Use:   "crack",
	Short: "Crack WPA/WPA2 passwords",
	Long: `Crack WPA/WPA2 passwords with an 8-technique pipeline
(PMKID, WPS, handshake + hashcat, and smart cracking).

The implementation runs these in an effectiveness-first order:
  1. PMKID capture            — client-less, ~60% of APs vulnerable
  2. WPS Pixie-Dust           — fast (5-30s) on weak WPS implementations
  3. Handshake + hashcat      — capture a 4-way handshake, then crack offline
  4. WPS PIN brute force      — 11,000 PIN combinations, slow last resort
  5. Smart common passwords   — embedded top WiFi passwords
  6. Smart numeric masks      — ISP/router-style number patterns
  7. Smart word+number rules  — dictionary words with common numeric suffixes
  8. Online brute force       — no monitor mode needed, absolute last resort

Hashcat uses aircrack-ng as the CPU fallback when a GPU path is unavailable.

Only test networks you own or are authorized to assess. A target SSID and
an explicit confirmation are required. External tools are needed (see
` + "`nowifi tools`" + `), and nowifi does not enable monitor mode itself.

On macOS, monitor mode requires an external USB WiFi adapter
(e.g., Alfa AWUS036ACH). The built-in card does not support it.

Examples:
  sudo nowifi crack --target "MyWiFi"         # Test a specific network
  sudo nowifi crack --scan-only               # Just scan, don't attack
  sudo nowifi crack --target "MyWiFi" -w ~/wordlists/rockyou.txt`,
	Run: runCrack,
}

func init() {
	crackCmd.Flags().StringVar(&crackTarget, "target", "",
		"Target SSID (required unless --scan-only)")
	crackCmd.Flags().BoolVarP(&crackYes, "yes", "y", false,
		"Confirm in advance that you are authorized to test the target")
	crackCmd.Flags().IntVar(&crackTimeout, "timeout", 300,
		"Max time for capture phase (seconds)")
	crackCmd.Flags().StringVarP(&crackWordlist, "wordlist", "w", "",
		"Path to wordlist file")
	crackCmd.Flags().BoolVar(&crackScanOnly, "scan-only", false,
		"Only scan for targets, don't crack")
}

func runCrack(cmd *cobra.Command, args []string) {
	if !crackScanOnly && strings.TrimSpace(crackTarget) == "" {
		failure("crack needs a named target.", `Run sudo nowifi crack --target "YourNetwork", or --scan-only to list networks.`)
		return
	}
	printBanner("WPA Cracking")

	iface := flagInterface

	// --- Scan phase ---
	fmt.Printf("1. Scanning  (interface: %s)\n", iface)
	targets, err := crack.ScanTargets(iface, 10)
	if err != nil {
		failure(fmt.Sprintf("scan failed: %v", err), "Check the interface with --interface and run `nowifi tools`.")
		return
	}

	if len(targets) == 0 {
		fmt.Println("   No WPA networks found.")
		fmt.Println()
		return
	}

	// Display scan results table.
	fmt.Println()
	fmt.Printf("   %-28s  %s  %-6s  %-14s  %s\n",
		bold("SSID"), bold("Signal"), bold("Ch"), bold("Security"), bold("BSSID"))
	fmt.Printf("   %s\n", dim(strings.Repeat("-", 80)))
	for _, t := range targets {
		ssid := t.SSID
		if ssid == "" {
			ssid = dim("<hidden>")
		}
		if len(ssid) > 28 {
			ssid = ssid[:25] + "..."
		}
		fmt.Printf("   %-28s  %4ddBm  %-6d  %-14s  %s\n",
			ssid, t.Signal, t.Channel, t.Security, dim(t.BSSID))
	}
	fmt.Printf("\n   %s networks found\n", bold(fmt.Sprintf("%d", len(targets))))

	if crackScanOnly {
		fmt.Println("\n   Scan-only mode. Exiting.")
		fmt.Println()
		return
	}

	found := false
	for _, t := range targets {
		if strings.EqualFold(t.SSID, crackTarget) {
			found = true
			break
		}
	}
	if !found {
		failure(fmt.Sprintf("target %q was not found.", crackTarget), "Use one of the SSIDs listed above.")
		return
	}
	fmt.Println()
	if !crackYes && !confirm(os.Stdout, fmt.Sprintf("   Do you own or have permission to test %q?", crackTarget)) {
		fmt.Println("   Cancelled. Nothing was attempted.")
		return
	}
	server.LogAuthorization("crack", crackTarget)

	// --- Crack phase ---
	fmt.Println("\n2. Cracking")
	fmt.Printf("   Target: %s\n", crackTarget)
	if crackWordlist != "" {
		fmt.Printf("   Wordlist: %s\n", crackWordlist)
	}
	fmt.Printf("   Timeout: %ds\n\n", crackTimeout)

	timeout := time.Duration(crackTimeout) * time.Second
	results, err := crack.RunCrack(iface, crackTarget, crackWordlist, timeout)
	if err != nil {
		failure(fmt.Sprintf("crack failed: %v", err), "Run `nowifi tools` to check the external tools.")
		return
	}

	// --- Results ---
	fmt.Println("\n3. Results")
	fmt.Println()
	fmt.Printf("   %-24s  %-10s  %s\n", bold("Technique"), bold("Result"), bold("Details"))
	fmt.Printf("   %s\n", dim(strings.Repeat("-", 70)))

	successCount := 0
	for _, r := range results {
		resultStr := red("failed")
		if r.Success {
			resultStr = green("SUCCESS")
			successCount++
		}
		details := r.Details
		if r.Password != "" {
			details = fmt.Sprintf("Password: %s", green(r.Password))
		}
		fmt.Printf("   %-24s  %-10s  %s\n", string(r.Method), resultStr, details)
	}

	fmt.Println()
	if successCount > 0 {
		fmt.Printf("   %s — %d technique(s) succeeded\n", green("Done"), successCount)
	} else {
		failure("no cracking technique recovered a password.", "Review the results above and check `nowifi tools`.")
	}
	fmt.Println()
}
