//go:build darwin && cgo

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	"github.com/getlantern/systray"
)

// RunTray starts the macOS system tray / menubar application.
// It blocks until the user quits.
func RunTray(dashboardPort int) {
	onReady := func() {
		systray.SetTitle("NW")
		systray.SetTooltip("nowifi -- No WiFi? Now WiFi.")

		mStatus := systray.AddMenuItem("Connection not checked", "Current connection status")
		mStatus.Disable()
		systray.AddSeparator()
		mCheck := systray.AddMenuItem("Check Connection", "Refresh network and portal status")
		mDiagnose := systray.AddMenuItem("Diagnose", "Read-only network assessment")
		mProbe := systray.AddMenuItem("Probe Only", "Probe protocols only")
		systray.AddSeparator()
		mDashboard := systray.AddMenuItem("Open Dashboard", fmt.Sprintf("http://127.0.0.1:%d", dashboardPort))
		systray.AddSeparator()
		mClear := systray.AddMenuItem("Clear Results", "Clear the dashboard results")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("Quit", "Exit nowifi menubar")

		refresh := func() {
			title, line, busy := trayStatus()
			systray.SetTitle(title)
			systray.SetTooltip("nowifi: " + line)
			mStatus.SetTitle(line)
			for _, item := range []*systray.MenuItem{mCheck, mDiagnose, mProbe, mClear} {
				if busy {
					item.Disable()
				} else {
					item.Enable()
				}
			}
		}
		start := func(label, status string, task func()) {
			if begin(status, task) {
				AppendLog("Menubar: " + label + " started")
			} else {
				AppendLog("Menubar: busy, ignoring " + label)
			}
			refresh()
		}

		go func() {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			refresh()
			for {
				select {
				case <-ticker.C:
					refresh()
				case <-mCheck.ClickedCh:
					start("Check Connection", "checking", runCheckBackground)
				case <-mDiagnose.ClickedCh:
					start("Diagnose", "diagnosing", runDiagnoseBackground)
				case <-mProbe.ClickedCh:
					start("Probe Only", "probing", runProbeBackground)
				case <-mDashboard.ClickedCh:
					url := fmt.Sprintf("http://127.0.0.1:%d", dashboardPort)
					AppendLog(fmt.Sprintf("Menubar: Opening %s", url))
					_ = exec.CommandContext(context.Background(), "open", url).Start()
				case <-mClear.ClickedCh:
					if !clearResults() {
						AppendLog("Menubar: busy, cannot clear results")
					}
					refresh()
				case <-mQuit.ClickedCh:
					systray.Quit()
					return
				}
			}
		}()
	}

	onExit := func() {
		AppendLog("Menubar: exiting")
	}

	systray.Run(onReady, onExit)
}
