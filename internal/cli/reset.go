// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/guard"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/spf13/cobra"
)

var resetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Reset network to clean state after a crash or forced kill",
	Long: `Reset network to clean state after a crash or forced kill.

Run this if nowifi was killed (kill -9, crash) and your network is broken.
It stops orphaned tunnel processes and replays the restore journal that the
interrupted session left behind, putting back the recorded proxy, routes,
TTL, firewall rules, and MAC address.

If no journal exists, reset removes leftover nowifi firewall rules and a
local SOCKS proxy, offers to restore the hardware MAC address,
flushes the DNS cache, and reconnects Wi-Fi.`,
	Run: runReset,
}

func runReset(cmd *cobra.Command, args []string) {
	iface := flagInterface
	fmt.Printf("\nnowifi — Network Reset\n\n")
	if os.Geteuid() != 0 {
		failure("reset needs administrator rights.", "Run `sudo nowifi reset`.")
		return
	}

	var problems []string
	problem := func(format string, a ...any) {
		msg := fmt.Sprintf(format, a...)
		problems = append(problems, msg)
		fmt.Printf("  %s %s\n", yellow("WARN"), msg)
	}

	tunnelProcesses := []string{
		"chisel", "iodine", "iodined", "hans", "ptunnel",
		"wstunnel", "hysteria", "ntpescape", "dnscrypt-proxy",
	}
	killed, warnings := stopOrphanedProcesses(tunnelProcesses)
	for _, warning := range warnings {
		problem("%v", warning)
	}
	if killed > 0 {
		fmt.Printf("  Stopped %d orphaned tunnel process(es)\n", killed)
	} else {
		fmt.Println("  No orphaned tunnel processes found")
	}

	path := guard.DefaultJournalPath(config.Dir())
	g, err := guard.FromJournal(path)
	switch {
	case err == nil:
		fmt.Printf("  Replaying the restore journal for %s\n", g.Interface())
		r := g.RestoreWithReport()
		printRestoreReport(r)
		if r.JournalRetained {
			if interactiveInput() && confirm(os.Stdout, "  Discard the restore journal anyway?") {
				if err := os.Remove(path); err != nil {
					failure(fmt.Sprintf("could not remove the restore journal: %v", err), "Delete "+path+" manually.")
					return
				}
				fmt.Println("  Restore journal discarded.")
				return
			}
			fmt.Printf("  To discard it without a prompt, delete %s.\n", path)
			return
		}
		if len(problems) > 0 {
			fail()
			fmt.Print("\nNetwork reset finished with warnings.\n\n")
			return
		}
		fmt.Print("\nNetwork reset complete.\n\n")
		return
	case !errors.Is(err, os.ErrNotExist):
		problem("could not read the restore journal: %v", err)
		if rmErr := os.Remove(path); rmErr == nil {
			fmt.Println("  Removed the unreadable journal")
		}
	default:
		fmt.Println("  No restore journal found; cleaning up known leftovers")
	}

	if st := platform.CaptureSystemProxy(iface); st.Enabled && (st.Host == "127.0.0.1" || st.Host == "localhost") {
		if err := platform.ClearSystemProxy(iface); err != nil {
			problem("could not disable the local SOCKS proxy: %v", err)
		} else {
			fmt.Println("  Local SOCKS proxy disabled")
		}
	}

	if removed, err := platform.RemoveLeftoverStealth(iface); err != nil {
		problem("could not remove firewall rules: %v", err)
	} else if removed {
		fmt.Println("  Removed leftover firewall rules")
	}

	if platform.WireGuardUp() {
		if err := platform.StopWireGuard(); err != nil {
			problem("%v", err)
		} else {
			fmt.Println("  Stopped WireGuard")
		}
	}

	current, err := platform.GetCurrentMAC(iface)
	if err != nil {
		problem("could not read the MAC address of %s: %v", iface, err)
	} else if hw, hwErr := platform.HardwareMAC(iface); hwErr == nil && hw != "" && !strings.EqualFold(hw, current) {
		// A private Wi-Fi address also looks locally administered, so ask.
		if locallyAdministered(current) && interactiveInput() &&
			confirm(os.Stdout, fmt.Sprintf("  MAC address is %s. Restore the hardware address %s?", current, hw)) {
			if err := platform.SetMAC(iface, hw); err != nil {
				problem("could not restore MAC address %s: %v", hw, err)
			} else {
				fmt.Printf("  Restored hardware MAC address %s\n", hw)
			}
		}
	}

	if err := platform.FlushDNS(); err != nil {
		problem("DNS cache flush failed: %v", err)
	} else {
		fmt.Println("  DNS cache flushed")
	}

	fmt.Println("  Reconnecting Wi-Fi...")
	if err := platform.DisconnectWifi(iface); err != nil {
		problem("could not turn Wi-Fi off: %v", err)
	} else {
		time.Sleep(2 * time.Second)
		if err := platform.ConnectWifi(iface); err != nil {
			problem("could not turn Wi-Fi on: %v", err)
		} else {
			time.Sleep(3 * time.Second)
		}
	}

	if err := platform.RenewDHCP(iface); err != nil {
		problem("DHCP renewal failed: %v", err)
	} else {
		fmt.Println("  DHCP renewed")
	}

	if len(problems) > 0 {
		failure(fmt.Sprintf("reset finished with %d problem(s).", len(problems)),
			"Check the warnings above, then reconnect to Wi-Fi from your system settings.")
		return
	}
	fmt.Print("\nNetwork reset complete.\n\n")
}

func locallyAdministered(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && len(hw) > 0 && hw[0]&0x02 != 0
}
