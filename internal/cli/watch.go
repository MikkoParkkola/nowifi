// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/failreport"
	"github.com/MikkoParkkola/nowifi/internal/guard"
	"github.com/MikkoParkkola/nowifi/internal/history"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/portal"
	"github.com/MikkoParkkola/nowifi/internal/portalcred"
	"github.com/MikkoParkkola/nowifi/internal/server"
	"github.com/spf13/cobra"
)

var (
	watchInterval  int
	watchAutoLogin bool
	watchYes       bool
)

var detectPortal = detect.DetectPortal

var watchCmd = &cobra.Command{
	Use:   "watch",
	Short: "Maintain persistent access -- auto-reconnect on session expiry",
	Long: `Monitors connection and automatically rotates MAC and re-authenticates
when kicked by the captive portal.

Loop:
  1. Check internet (canary URL)
  2. If connected: sleep, repeat
  3. If disconnected: rotate MAC and renew DHCP
  4. If auto_login is enabled: try the portal's automatic login
     - Saved credentials ("nowifi portal login") are used first, so a portal
       that needs your account re-authenticates without any prompt.
  5. Ctrl+C to stop and restore the original MAC address

Enable automatic login with --auto-login or "nowifi config set auto_login true".`,
	Run: runWatch,
}

func init() {
	watchCmd.Flags().IntVar(&watchInterval, "interval", 60, "Check interval in seconds")
	watchCmd.Flags().BoolVar(&watchAutoLogin, "auto-login", false, "Try the portal's automatic login after reconnecting")
	watchCmd.Flags().BoolVarP(&watchYes, "yes", "y", false, "Confirm in advance that you are authorized")
}

func resolveWatchPortalURL(iface string) string {
	if flagPortalURL != "" {
		return flagPortalURL
	}
	portalInfo := detectPortal(iface)
	if portalInfo == nil || portalInfo.PortalURL == "" {
		return ""
	}
	flagPortalURL = portalInfo.PortalURL
	return flagPortalURL
}

func runWatch(cmd *cobra.Command, args []string) {
	iface := flagInterface
	printBanner("Watch Mode")

	if watchInterval <= 0 {
		failure("--interval must be a positive number of seconds.", "Try `sudo nowifi watch --interval 60`.")
		return
	}
	if os.Geteuid() != 0 {
		failure("watch needs administrator rights to change the MAC address.", "Run `sudo nowifi watch`.")
		return
	}
	autoLogin := watchAutoLogin
	if !cmd.Flags().Changed("auto-login") {
		if cfg, err := config.Load(); err == nil {
			autoLogin = cfg.AutoLogin
		}
	}
	if !watchYes && !confirm(os.Stdout, "  Watch changes your MAC address when the connection drops. Are you authorized on this network?") {
		fmt.Println("  Cancelled. No changes were made.")
		return
	}
	server.LogAuthorization("watch", iface)

	g, err := guard.New(iface)
	if err != nil {
		failure(fmt.Sprintf("could not record the current state of %s: %v", iface, err), "Check the interface name and pass it with --interface.")
		return
	}
	if err := g.EnableJournal(guard.DefaultJournalPath(config.Dir())); err != nil {
		failure(err.Error(), "Run `sudo nowifi reset`, then try again.")
		return
	}
	ctx, stop := g.NotifyContext(context.Background())
	defer stop()
	defer func() {
		fmt.Println("\n  Watch mode stopped.")
		printRestoreReport(g.RestoreWithReport())
		fmt.Println()
	}()

	interval := time.Duration(watchInterval) * time.Second
	disconnectCount := 0

	fmt.Printf("  Interface:  %s\n", bold(iface))
	fmt.Printf("  Interval:   %s\n", bold(fmt.Sprintf("%ds", watchInterval)))
	if autoLogin {
		fmt.Println("  Auto-login: on")
	} else {
		fmt.Println("  Auto-login: off (enable with --auto-login)")
	}
	if key, ok := watchNetworkKey(iface); ok {
		if _, err := portalcred.Get(key); err == nil {
			fmt.Println("  Portal creds: stored (re-authentication will use them)")
		}
	}
	fmt.Printf("  Press Ctrl+C to stop.\n\n")

	online := func() bool { return bypass.HasInternetVia(ctx, 0) }
	pause := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}

	for ctx.Err() == nil {
		ts := time.Now().Format("15:04:05")
		if online() {
			fmt.Printf("  %s  %s  Connected\n", dim(ts), green("OK"))
			wasDown := disconnectCount > 0
			disconnectCount = 0
			if wasDown {
				_ = failreport.MaybeOfferPending(os.Stdin, os.Stdout)
			}
		} else if ctx.Err() == nil {
			disconnectCount++
			fmt.Printf("  %s  %s  Session expired (attempt %d)\n", dim(ts), red("DOWN"), disconnectCount)

			newMAC := platform.GenerateRandomMAC()
			fmt.Printf("  %s  %s  Rotating MAC to %s\n", dim(ts), yellow("MAC"), newMAC)
			if err := platform.SetMAC(iface, newMAC); err != nil {
				fmt.Printf("  %s  %s  MAC set failed: %v\n", dim(ts), red("ERR"), err)
			} else {
				fmt.Printf("  %s  %s  Renewing DHCP...\n", dim(ts), yellow("DHCP"))
				if err := platform.RenewDHCP(iface); err != nil {
					fmt.Printf("  %s  %s  DHCP renew failed: %v\n", dim(ts), red("ERR"), err)
				}
				if !pause(3 * time.Second) {
					return
				}
				if autoLogin && !online() && ctx.Err() == nil {
					watchLogin(ts, iface)
				}
				if !pause(2 * time.Second) {
					return
				}
				if online() {
					fmt.Printf("  %s  %s  Reconnected!\n", dim(ts), green("OK"))
				} else {
					fmt.Printf("  %s  %s  Still disconnected\n", dim(ts), red("FAIL"))
				}
			}
		}
		if !pause(interval) {
			return
		}
	}
}

func watchLogin(ts, iface string) {
	portalURL := flagPortalURL
	if portalURL == "" {
		fmt.Printf("  %s  %s  Detecting portal URL...\n", dim(ts), yellow("DETECT"))
		portalURL = resolveWatchPortalURL(iface)
	}
	if portalURL == "" {
		fmt.Printf("  %s  %s  No portal URL detected; manual login may be required\n", dim(ts), yellow("INFO"))
		return
	}
	fmt.Printf("  %s  %s  Trying auto-login...\n", dim(ts), yellow("LOGIN"))
	result, err := portal.AutoLoginWithOptions(portalURL, watchLoginOptions(iface))
	switch {
	case err != nil:
		fmt.Printf("  %s  %s  Auto-login error: %v\n", dim(ts), red("ERR"), err)
	case result.Success:
		fmt.Printf("  %s  %s  %s\n", dim(ts), green("OK"), result.Details)
	default:
		fmt.Printf("  %s  %s  %s\n", dim(ts), yellow("INFO"), result.Details)
	}
}

// watchLoginOptions mirrors the consent flags the audit path uses, and
// attaches stored portal credentials when this network has them. Stored
// credentials imply the caller's consent: they were saved explicitly with
// "nowifi portal login", so the login form's terms checkbox may be accepted
// on the user's behalf.
func watchLoginOptions(iface string) portal.Options {
	options := portal.Options{}
	if cfg, err := config.Load(); err == nil {
		options.AutoAcceptTerms = cfg.AutoAcceptTerms
		options.AutoRegister = cfg.AutoRegister
	}
	if key, ok := watchNetworkKey(iface); ok {
		if creds, err := portalcred.Get(key); err == nil {
			options.AutoAcceptTerms = true
			options.Username = creds.Username
			options.Password = creds.Password
		}
	}
	return options
}

// Seams so tests can stub the OS lookouts behind watchNetworkKey.
var (
	watchWifiInfo = platform.GetWifiInfo
	watchGateway  = platform.GetGateway
)

// watchNetworkKey derives the history pseudonym for the network iface is
// currently associated with. It is false when the association is unknown.
func watchNetworkKey(iface string) (string, bool) {
	wifi, err := watchWifiInfo(iface)
	if err != nil || wifi == nil || wifi.SSID == "" {
		return "", false
	}
	gateway, _ := watchGateway(iface)
	return history.NetworkKey(wifi.SSID, wifi.BSSID, gateway), true
}

// flagPortalURL is used by watch mode to remember the portal URL for auto-login.
var flagPortalURL string
