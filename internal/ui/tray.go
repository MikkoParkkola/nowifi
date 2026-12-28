//go:build darwin && cgo

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"context"
	"fmt"
	"os/exec"

	"github.com/getlantern/systray"
)

// RunTray starts the macOS system tray / menubar application.
// It blocks until the user quits.
func RunTray(dashboardPort int) {
	onReady := func() {
		systray.SetTitle("NW")
		systray.SetTooltip("nowifi -- No WiFi? Now WiFi.")

		mConnectNow := systray.AddMenuItem("Connect now", "One-click autopilot; opens network selection when no Wi-Fi is associated")
		mDashboard := systray.AddMenuItem("Open nowifi", fmt.Sprintf("http://127.0.0.1:%d", dashboardPort))
		systray.AddSeparator()
		mReset := systray.AddMenuItem("Reset Network", "Emergency network cleanup")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("Quit", "Exit nowifi menubar")

		go func() {
			for {
				select {
				case <-mConnectNow.ClickedCh:
					go func() {
						AppendLog("Menubar: Connect now triggered")
						if ConnectNowOrHint() {
							return
						}
						url := fmt.Sprintf("http://127.0.0.1:%d/#connect", dashboardPort)
						AppendLog("Menubar: opening network selection")
						_ = exec.CommandContext(context.Background(), "open", url).Start()
					}()

				case <-mDashboard.ClickedCh:
					url := fmt.Sprintf("http://127.0.0.1:%d", dashboardPort)
					AppendLog(fmt.Sprintf("Menubar: Opening %s", url))
					_ = exec.CommandContext(context.Background(), "open", url).Start()

				case <-mReset.ClickedCh:
					go func() {
						AppendLog("Menubar: Reset triggered")
						runResetBackground()
					}()

				case <-mQuit.ClickedCh:
					systray.Quit()
					return
				}
			}
		}()
	}

	onExit := func() {
		cleanupActiveBypass()
		AppendLog("Menubar: exiting")
	}

	systray.Run(onReady, onExit)
}
