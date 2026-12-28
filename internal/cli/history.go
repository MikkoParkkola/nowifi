// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/capture"
	"github.com/spf13/cobra"
)

var historyCmd = &cobra.Command{
	Use:   "history",
	Short: "Show past sessions",
	Long: `Display a table of past nowifi sessions.

Each row shows the SSID, gateway, portal vendor, bypass used,
whether it succeeded, and the session duration.

  nowifi history show latest   Show every attempt of the latest session
  nowifi history --json        Export history as JSON
  nowifi history clear         Delete saved history`,
	Run: runHistory,
}

var (
	historyJSON bool
	historyYes  bool
)

func init() {
	historyCmd.Flags().BoolVar(&historyJSON, "json", false, "Print history as JSON")
	show := &cobra.Command{
		Use:   "show <id|latest>",
		Short: "Show the details of one session",
		Args:  cobra.ExactArgs(1),
		RunE:  runHistoryShow,
	}
	clear := &cobra.Command{
		Use:   "clear",
		Short: "Delete all saved sessions",
		RunE:  runHistoryClear,
	}
	show.Flags().BoolVar(&historyJSON, "json", false, "Print the session as JSON")
	clear.Flags().BoolVarP(&historyYes, "yes", "y", false, "Delete without asking")
	historyCmd.AddCommand(show, clear)
}

func runHistoryShow(cmd *cobra.Command, args []string) error {
	records, err := capture.ListAudits()
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return fmt.Errorf("no saved sessions")
	}
	var rec *capture.AuditRecord
	if args[0] == "latest" {
		rec = &records[0]
	} else {
		for i := range records {
			if records[i].ID == args[0] {
				rec = &records[i]
				break
			}
		}
	}
	if rec == nil {
		return fmt.Errorf("no session %q; run `nowifi history` to list sessions", args[0])
	}
	out := cmd.OutOrStdout()
	if historyJSON {
		data, err := json.MarshalIndent(rec, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(out, string(data))
		return nil
	}
	fmt.Fprintf(out, "Session %s\n", rec.ID)
	fmt.Fprintf(out, "  Network:  %s\n  Gateway:  %s\n  Vendor:   %s\n  Duration: %s\n", dash(rec.SSID), dash(rec.Gateway), dash(rec.Vendor), dash(rec.Duration))
	if rec.Success {
		fmt.Fprintf(out, "  Result:   connected via %s (%d reconnections)\n", rec.BypassUsed, rec.Renewals)
	} else {
		fmt.Fprintln(out, "  Result:   no connection")
	}
	if len(rec.Attempts) == 0 {
		fmt.Fprintln(out, "  No per-technique details were saved for this session.")
	}
	for _, a := range rec.Attempts {
		fmt.Fprintf(out, "  %-8s %-22s %s\n", a.Outcome, a.Technique, a.Details)
	}
	return nil
}

func runHistoryClear(cmd *cobra.Command, _ []string) error {
	if !historyYes && !confirm(os.Stdout, "Delete all saved sessions?") {
		fmt.Fprintln(cmd.OutOrStdout(), "History kept.")
		return nil
	}
	if err := capture.ClearAudits(); err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), "History deleted.")
	return nil
}

func runHistory(cmd *cobra.Command, args []string) {
	records, err := capture.ListAudits()
	if err != nil {
		failure(fmt.Sprintf("could not load history: %v", err), "Check the files in ~/.nowifi/captures, or run `nowifi history clear`.")
		return
	}
	if historyJSON {
		if records == nil {
			records = []capture.AuditRecord{}
		}
		data, _ := json.MarshalIndent(records, "", "  ")
		fmt.Println(string(data))
		return
	}
	printBanner("Session History")

	if len(records) == 0 {
		fmt.Println("  No sessions found.")
		fmt.Println()
		fmt.Println(dim("  Sessions from 'sudo nowifi' are saved automatically."))
		fmt.Println()
		return
	}

	// Table header.
	fmt.Printf("  %-19s  %-20s  %-15s  %-14s  %-20s  %-7s  %s\n",
		bold("Session"), bold("SSID"), bold("Gateway"), bold("Vendor"), bold("Bypass"), bold("Result"), bold("Duration"))
	fmt.Printf("  %s\n", dim(strings.Repeat("-", 110)))

	for _, r := range records {
		ts := r.ID
		if ts == "" {
			ts = r.Timestamp.Local().Format("2006-01-02 15:04")
		}

		ssid := r.SSID
		if ssid == "" {
			ssid = dim("<unknown>")
		}
		if len(ssid) > 20 {
			ssid = ssid[:17] + "..."
		}

		gw := r.Gateway
		if gw == "" {
			gw = dim("-")
		}

		vendor := r.Vendor
		if vendor == "" {
			vendor = dim("-")
		}
		if len(vendor) > 14 {
			vendor = vendor[:11] + "..."
		}

		bypass := r.BypassUsed
		if bypass == "" {
			bypass = dim("none")
		}
		if len(bypass) > 20 {
			bypass = bypass[:17] + "..."
		}

		result := red("FAIL")
		if r.Success {
			result = green("OK")
		}

		duration := r.Duration
		if duration == "" {
			duration = dim("-")
		}

		fmt.Printf("  %-19s  %-20s  %-15s  %-14s  %-20s  %-7s  %s\n",
			ts, ssid, gw, vendor, bypass, result, duration)
	}

	// Summary.
	successCount := 0
	for _, r := range records {
		if r.Success {
			successCount++
		}
	}

	fmt.Println()
	fmt.Printf("  %s sessions, %s successful\n",
		bold(fmt.Sprintf("%d", len(records))),
		green(fmt.Sprintf("%d", successCount)))
	fmt.Println(dim("  Details: nowifi history show <session>"))
	fmt.Println()
}
