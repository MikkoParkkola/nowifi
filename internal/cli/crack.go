// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/server"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	crackTarget      string
	crackTimeout     int
	crackWordlist    string
	crackScanOnly    bool
	crackYes         bool
	crackAllowActive bool
	crackNoConnect   bool
	crackResume      bool
)

var crackCmd = &cobra.Command{
	Use:   "crack",
	Short: "Crack WPA/WPA2 passwords",
	Long: `Recover WPA/WPA2 passwords using passive capture and offline cracking.

By default, nowifi does not scan or attack WPS, perform online password
attempts, send active beacons, or deauthenticate clients. PMKID and handshake
capture are passive. Use --allow-active to opt in to those disruptive or
online techniques. Only audit networks you own or are authorized to test.

Offline SmartCrack, dictionary, rules, and mask attacks remain available.
A recovered password is used to join the target network unless --no-connect
is supplied. Passwords are redacted from terminal output and logs.

Only test networks you own or are authorized to assess. A target SSID and
an explicit confirmation are required. External tools are needed (see
` + "`nowifi tools`" + `), and nowifi does not enable monitor mode itself.

On macOS, monitor mode requires an external USB WiFi adapter
(e.g., Alfa AWUS036ACH). The built-in card does not support it.

Examples:
  sudo nowifi crack -t "MyWiFi"                  # Passive capture + offline cracking
  sudo nowifi crack -t "MyWiFi" --allow-active   # Explicitly allow active attacks
  sudo nowifi crack -t "MyWiFi" --no-connect     # Recover without joining
  sudo nowifi crack --scan-only                  # Just scan, don't crack
  sudo nowifi crack -w ~/wordlists/rockyou.txt   # Use specific wordlist`,
	Run: runCrack,
}

func init() {
	crackCmd.Flags().StringVarP(&crackTarget, "target", "t", "",
		"Target SSID (empty = scan and ask you to select)")
	crackCmd.Flags().BoolVarP(&crackYes, "yes", "y", false,
		"Confirm in advance that you are authorized to test the target and skip the approval prompt")
	crackCmd.Flags().IntVar(&crackTimeout, "timeout", 300,
		"Max time for capture phase (seconds)")
	crackCmd.Flags().StringVarP(&crackWordlist, "wordlist", "w", "",
		"Path to wordlist file")
	crackCmd.Flags().BoolVar(&crackScanOnly, "scan-only", false,
		"Only scan for targets, don't crack")
	crackCmd.Flags().BoolVar(&crackAllowActive, "allow-active", false,
		"Allow WPS, online guessing, active beacons, and deauthentication")
	crackCmd.Flags().BoolVar(&crackNoConnect, "no-connect", false,
		"Do not join the network after recovering its password")
	crackCmd.Flags().BoolVar(&crackResume, "resume", false,
		"Resume offline auditing from a preserved capture without new radio capture")
}

func crackOptionsFromFlags() crack.Options {
	return crack.Options{AllowActive: crackAllowActive, Connect: !crackNoConnect}
}

func runCrack(cmd *cobra.Command, args []string) {
	runCrackWithOptions(crackOptionsFromFlags(), crackYes)
}

// runPassiveCrack is the integrated bare-command path. It keeps all active
// operations opt-in, uses any configured target/wordlist, and joins only after
// recovering the credential internally. The password is never printed.
func runPassiveCrack() {
	runCrackWithOptions(crack.Options{Connect: true}, flagApproveAll)
}

func isOpenWiFi(security string) bool {
	switch strings.ToLower(strings.TrimSpace(security)) {
	case "", "open", "none", "unsecured":
		return true
	default:
		return false
	}
}

func selectWiFiTarget(targets []crack.WifiTarget) string {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Println("Select a network with --target <SSID>; unattended runs never guess a target.")
		return ""
	}
	fmt.Print("Select a Wi-Fi network by number or exact SSID: ")
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return ""
	}
	answer = strings.TrimSpace(answer)
	return parseWiFiTargetSelection(answer, targets)
}

func parseWiFiTargetSelection(answer string, targets []crack.WifiTarget) string {
	if number, err := strconv.Atoi(answer); err == nil && number >= 1 && number <= len(targets) {
		return targets[number-1].SSID
	}
	for _, target := range targets {
		if strings.EqualFold(target.SSID, answer) {
			return target.SSID
		}
	}
	fmt.Println("No matching network selected.")
	return ""
}

func runCrackWithOptions(opts crack.Options, preapproved bool) {
	printBanner("WPA Cracking")
	if crackWordlist == "" {
		if saved, err := config.Load(); err == nil {
			crackWordlist = saved.Wordlist
		}
	}
	iface := flagInterface

	// --- Scan phase ---
	fmt.Printf("1. Scanning  (interface: %s)\n", iface)
	targets, err := crack.ScanTargets(iface, 10)
	if err != nil {
		failure(fmt.Sprintf("scan failed: %v", err), "Check the interface with --interface and run `nowifi tools`.")
		return
	}

	if len(targets) == 0 {
		fmt.Println("   No Wi-Fi networks found.")
		fmt.Println()
		return
	}

	// Display scan results table.
	fmt.Println()
	fmt.Printf("   %-28s  %s  %-6s  %-14s  %s\n",
		bold("SSID"), bold("Signal"), bold("Ch"), bold("Security"), bold("BSSID"))
	fmt.Printf("   %s\n", dim(strings.Repeat("-", 80)))
	for index, t := range targets {
		ssid := t.SSID
		if ssid == "" {
			ssid = dim("<hidden>")
		}
		if len(ssid) > 25 {
			ssid = ssid[:22] + "..."
		}
		fmt.Printf("   %2d) %-25s  %4ddBm  %-6d  %-14s  %s\n",
			index+1, ssid, t.Signal, t.Channel, t.Security, dim(t.BSSID))
	}
	fmt.Printf("\n   %s networks found\n", bold(fmt.Sprintf("%d", len(targets))))

	if crackScanOnly {
		fmt.Println("\n   Scan-only mode. Exiting.")
		fmt.Println()
		return
	}

	if crackTarget == "" {
		crackTarget = selectWiFiTarget(targets)
		if crackTarget == "" {
			return
		}
	}
	if crackResume {
		opts.ResumeFile = crack.LatestResumeFile(crackTarget)
		if opts.ResumeFile == "" {
			fmt.Println("No preserved offline capture is available for the selected network.")
			return
		}
		fmt.Println("Resuming from a preserved capture; no new radio capture will occur.")
	} else {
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
	}
	for _, target := range targets {
		if !strings.EqualFold(target.SSID, crackTarget) || !isOpenWiFi(target.Security) {
			continue
		}
		if !preapproved && !techniqueApproval(false)(techniques.BypassTechniqueInfo{
			Name: "Join open Wi-Fi " + target.SSID, Reason: "Connect to the selected open network",
			Risk:         "Changes the current Wi-Fi association and network configuration; portal restrictions may still apply",
			VictimImpact: techniques.VictimImpactNone, DetectionRisk: techniques.DetectionRiskActive,
		}) {
			return
		}
		if err := platform.JoinWiFi(iface, target.SSID, ""); err != nil {
			fmt.Printf("Could not join %s: %v\n", target.SSID, err)
			return
		}
		fmt.Printf("Joined open network %s. Continue with `nowifi` to probe portal restrictions.\n", target.SSID)
		return
	}

	if !preapproved {
		risk := "Passive monitor-mode capture and local CPU/GPU auditing"
		detection := techniques.DetectionRiskPassive
		impact := techniques.VictimImpactNone
		name := "Passive WPA password auditing"
		if opts.ResumeFile != "" {
			name = "Resume offline WPA password auditing"
			risk = "Local CPU/GPU auditing using a preserved capture; no new radio capture"
		}
		if opts.Connect {
			risk += "; automatically joins the selected network after recovery"
		}
		if opts.AllowActive {
			name = "Active WPA/WPS password auditing"
			risk += "; may transmit association/WPS attempts, active beacons, or deauthentication and trigger lockouts"
			detection = techniques.DetectionRiskDisruptive
			impact = techniques.VictimImpactDisruptive
		}
		if !techniqueApproval(false)(techniques.BypassTechniqueInfo{
			Name: name, Reason: "Recover access only to the selected network you are authorized to assess",
			Risk: risk, VictimImpact: impact, DetectionRisk: detection,
		}) {
			fmt.Println("Password audit not approved; exiting without capture or connection.")
			return
		}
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
	results, err := crack.RunCrackWithOptions(iface, crackTarget, crackWordlist, timeout, opts)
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
		fmt.Printf("   %-24s  %-10s  %s\n", string(r.Method), resultStr, r.Details)
	}

	fmt.Println()
	if successCount > 0 {
		fmt.Printf("   %s — %d technique(s) succeeded\n", green("Done"), successCount)
	} else {
		failure("no cracking technique recovered a password.", "Review the results above and check `nowifi tools`.")
	}
	fmt.Println()
}
