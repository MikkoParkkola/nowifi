// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/MikkoParkkola/nowifi/internal/failreport"
	"github.com/spf13/cobra"
)

var (
	reportList      bool
	reportDryRun    bool
	reportYes       bool
	reportDeleteYes bool
)

var reportPreviewCmd = &cobra.Command{
	Use:   "preview <report-id>",
	Short: "Print a sanitized forensic report without uploading it",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		pkg, _, err := failreport.Preview(args[0])
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(pkg)
	},
}

var reportExportCmd = &cobra.Command{
	Use:   "export <report-id> [destination.json]",
	Short: "Export a sanitized forensic report to a new local file",
	Args:  cobra.RangeArgs(1, 2),
	RunE: func(cmd *cobra.Command, args []string) error {
		destination := ""
		if len(args) == 2 {
			destination = args[1]
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			destination = filepath.Join(home, "Downloads")
		}
		path, err := failreport.Export(args[0], destination)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(cmd.OutOrStdout(), path)
		return err
	},
}

var reportDeleteCmd = &cobra.Command{
	Use:   "delete <report-id>",
	Short: "Delete a queued local forensic report after confirmation",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if !reportDeleteYes {
			return fmt.Errorf("deletion requires --yes after reviewing the report ID")
		}
		return failreport.Delete(args[0])
	},
}

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Review and submit queued unsolved-network forensic reports",
	Long: `Review and submit forensic reports captured when nowifi could not bypass a
captive portal.

When bypass fails you are offline, so the forensic package is queued locally.
The next time nowifi runs with internet it automatically offers to file a
GitHub issue (with your consent) — you normally never need this command. Use it
to review pending reports, preview exactly what would be posted, or submit
non-interactively.

  nowifi report             # interactive: preview + consent prompt per report
  nowifi report --list      # list pending reports (no submit)
  nowifi report --dry-run   # print the sanitized issue body (no submit)
  nowifi report --yes       # submit all pending without prompting (scripted)

Privacy: the network name is left out, and nearby device MACs and your own MAC are redacted to vendor IDs before
anything is posted. Filing uses your own authenticated 'gh' CLI; nothing is
ever uploaded without an explicit confirmation.`,
	Run: runReport,
}

func init() {
	reportCmd.Flags().BoolVar(&reportList, "list", false, "List pending reports without submitting")
	reportCmd.Flags().BoolVar(&reportDryRun, "dry-run", false, "Print the sanitized issue body without submitting")
	reportCmd.Flags().BoolVarP(&reportYes, "yes", "y", false, "Submit all pending reports without prompting")
	reportDeleteCmd.Flags().BoolVar(&reportDeleteYes, "yes", false, "Confirm deletion of this exact report ID")
	reportCmd.AddCommand(reportPreviewCmd, reportExportCmd, reportDeleteCmd)
}

func runReport(cmd *cobra.Command, args []string) {
	entries, err := failreport.List()
	if err != nil {
		fmt.Fprintf(os.Stderr, "report: %v\n", err)
		os.Exit(1)
	}
	var pending []failreport.Entry
	for _, e := range entries {
		if !e.Submitted {
			pending = append(pending, e)
		}
	}

	if len(pending) == 0 {
		fmt.Println("No pending unsolved-network reports.")
		return
	}

	switch {
	case reportList:
		fmt.Printf("%d pending report(s):\n", len(pending))
		for _, e := range pending {
			fmt.Printf("  %s  provider=%s  %d open channels\n",
				e.TS, dash(e.Provider), e.HolesCount)
		}
	case reportDryRun:
		for _, e := range pending {
			pkg, _, lerr := failreport.Load(e.ID)
			if lerr != nil {
				continue
			}
			san := failreport.Sanitize(pkg)
			fmt.Printf("===== %s =====\nTitle: %s\n\n%s\n",
				e.TS, failreport.IssueTitle(san, ""), failreport.IssueBody(san, ""))
		}
	case reportYes:
		for _, e := range pending {
			if e.Declined {
				fmt.Printf("%s: skipped because you declined it earlier. Use `nowifi report` to reconsider it.\n", e.TS)
				continue
			}
			url, body, serr := failreport.SubmitEntry(e.ID)
			if serr != nil {
				fail()
				fmt.Printf("%s: could not file (%v). Create manually at https://github.com/MikkoParkkola/nowifi/issues/new\n\n%s\n", e.TS, serr, body)
				continue
			}
			fmt.Printf("Filed: %s\n", url)
		}
	default:
		// Interactive: preview each report and ask for consent.
		if err := failreport.Review(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "report: %v\n", err)
			os.Exit(1)
		}
	}
}

func dash(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
