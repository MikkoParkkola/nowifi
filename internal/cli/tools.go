// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"fmt"
	"sort"

	"github.com/MikkoParkkola/nowifi/internal/toolchain"
	"github.com/spf13/cobra"
)

var toolsDownload bool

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
