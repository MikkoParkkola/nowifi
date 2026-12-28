// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"runtime"
	"sort"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/toolchain"
	"github.com/spf13/cobra"
)

var toolsDownload bool

type toolsInstallOptions struct {
	all           bool
	yes           bool
	dryRun        bool
	offlineBundle string
	passwordFile  string
}

var installOpts toolsInstallOptions

var toolsInstallCmd = &cobra.Command{
	Use:   "install --all",
	Short: "Install all supported tools while online",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runToolsInstall(cmd, installOpts, nil)
	},
}

var toolsCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Check tool availability without installing anything",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		jsonOutput, err := cmd.Flags().GetBool("json")
		if err != nil {
			return err
		}
		checks := toolchain.CheckTools()
		if jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(checks)
		}
		for _, check := range checks {
			state := "missing"
			if check.Installed {
				state = check.Path
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%-18s %s\n", check.Name, state)
		}
		return nil
	},
}

var toolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "List optional external tools and their install status",
	Long: `List optional external tools and their install status.

nowifi runs without any of these. Each tool enables specific techniques.
Use -d to download the recommended tunnel tools before you go offline.`,
	Run: runTools,
}

func init() {
	toolsCmd.Flags().BoolVarP(&toolsDownload, "download", "d", false,
		"Auto-download missing tools that support it")
	toolsInstallCmd.Flags().BoolVar(&installOpts.all, "all", false, "Install every supported third-party tool (required)")
	toolsInstallCmd.Flags().BoolVar(&installOpts.yes, "yes", false, "Install without an interactive confirmation")
	toolsInstallCmd.Flags().BoolVar(&installOpts.dryRun, "dry-run", false, "Print the installation plan without changing the system")
	toolsInstallCmd.Flags().StringVar(&installOpts.offlineBundle, "offline-bundle", "", "Write prepared downloads and local resources to this tar.gz file")
	toolsInstallCmd.Flags().StringVar(&installOpts.passwordFile, "password-file", "", "Copy password data from this local file; never downloads a corpus")
	toolsCheckCmd.Flags().Bool("json", false, "Write machine-readable JSON")
	toolsCmd.AddCommand(toolsInstallCmd, toolsCheckCmd)
}

func runToolsInstall(cmd *cobra.Command, opts toolsInstallOptions, executor *toolchain.InstallExecutor) error {
	if !opts.all {
		return fmt.Errorf("tools install requires --all so the complete plan is explicit")
	}
	plan, err := toolchain.PlanInstall(runtime.GOOS, opts.passwordFile, opts.offlineBundle, nil)
	if err != nil {
		return err
	}
	return executeToolsInstallPlan(cmd, opts, plan, executor)
}

func executeToolsInstallPlan(cmd *cobra.Command, opts toolsInstallOptions, plan toolchain.InstallPlan, executor *toolchain.InstallExecutor) error {
	fmt.Fprint(cmd.OutOrStdout(), plan.Summary())
	if opts.dryRun {
		fmt.Fprintln(cmd.OutOrStdout(), "Dry run: no packages, downloads, files, or permissions were changed.")
		return nil
	}
	if !opts.yes {
		fmt.Fprint(cmd.OutOrStdout(), "Proceed with this online installation? [y/N] ")
		answer, readErr := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if readErr != nil {
			return fmt.Errorf("read confirmation: %w", readErr)
		}
		if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
			return fmt.Errorf("installation cancelled; nothing was changed")
		}
	}
	if executor == nil {
		executor = toolchain.NewInstallExecutor()
	}
	if err := executor.Execute(cmd.Context(), plan); err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Online installation finished; available tools are discoverable for offline use.")
	fmt.Fprintln(cmd.OutOrStdout(), "Run 'nowifi tools check --json' for exact installed paths and any manual-install items.")
	if opts.offlineBundle != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "Offline bundle: %s\n", opts.offlineBundle)
	}
	fmt.Fprintln(cmd.OutOrStdout(), toolchain.DriverLimitation)
	return nil
}

var toolPurposes = map[string]string{
	"chisel":         "the HTTPS/WebSocket tunnel",
	"hysteria":       "the QUIC tunnel",
	"cloudflared":    "Cloudflare tunnels and the DoH check",
	"iodine":         "the DNS tunnel",
	"hans":           "the ICMP tunnel",
	"ntpescape":      "the NTP tunnel",
	"dnscrypt-proxy": "the DoH check",
	"hashcat":        "nowifi crack",
	"hcxdumptool":    "nowifi crack",
	"hcxpcapngtool":  "nowifi crack",
	"aircrack-ng":    "nowifi crack",
	"reaver":         "nowifi crack",
}

func toolPurpose(name, fallback string) string {
	if p, ok := toolPurposes[name]; ok {
		return p
	}
	if fallback != "" {
		return fallback
	}
	return "specific techniques"
}

func runTools(cmd *cobra.Command, args []string) {
	fmt.Printf("\nnowifi — External Tools\n\n")
	fmt.Println("  Required: none. Diagnosis and the built-in techniques work without these.")

	allTools := toolchain.ListTools()
	names := make([]string, 0, len(allTools))
	for name := range allTools {
		names = append(names, name)
	}
	sort.Strings(names)

	installedCount, missingCount, downloadedCount, failedCount := 0, 0, 0, 0
	for _, recommended := range []bool{true, false} {
		if recommended {
			fmt.Printf("\n  %s\n", bold("Recommended (downloadable)"))
		} else {
			fmt.Printf("\n  %s\n", bold("Optional"))
		}
		for _, name := range names {
			ts := allTools[name]
			if ts.Downloadable != recommended {
				continue
			}
			purpose := toolPurpose(name, ts.Description)
			switch {
			case ts.Installed:
				installedCount++
				fmt.Printf("  %s  %-16s %s\n", green("OK"), name, dim(ts.Path))
			case toolsDownload && ts.Downloadable:
				fmt.Printf("  %s  %-16s downloading...\n", yellow("DL"), name)
				path, err := toolchain.DownloadTool(name)
				if err != nil {
					fmt.Printf("  %s  %-16s %v\n", red("!!"), name, err)
					missingCount++
					failedCount++
				} else {
					fmt.Printf("  %s  %-16s %s\n", green("OK"), name, path)
					downloadedCount++
				}
			default:
				missingCount++
				hint := ts.InstallHint
				if hint == "" && ts.Downloadable {
					hint = "nowifi tools -d"
				}
				fmt.Printf("  %s  %-16s needed for %s\n", dim("--"), name, purpose)
				fmt.Printf("      %-16s %s\n", "", dim("install: "+hint))
			}
		}
	}

	fmt.Println()
	fmt.Printf("  %d installed", installedCount)
	if downloadedCount > 0 {
		fmt.Printf(", %s downloaded", green(fmt.Sprintf("%d", downloadedCount)))
	}
	if missingCount > 0 {
		fmt.Printf(", %d not installed", missingCount)
	}
	fmt.Println()

	if failedCount > 0 {
		failure(fmt.Sprintf("%d tool download(s) failed.", failedCount), "Check your internet connection and run `nowifi tools -d` again.")
		return
	}
	if missingCount > 0 && !toolsDownload {
		fmt.Println(dim("  Before going offline, run 'nowifi tools -d' and consider 'nowifi server create'."))
	}
	fmt.Println()
}
