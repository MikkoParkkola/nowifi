// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/report"
	"github.com/spf13/cobra"
)

// Connection states shown to the user.
const (
	stateOnline  = "online"
	stateLogin   = "login_required"
	stateBlocked = "blocked"
	stateOffline = "offline"
)

type connectionStatus struct {
	State    string
	Summary  string
	NextStep string
}

var checkOnline = func(ctx context.Context) bool { return bypass.HasInternetVia(ctx, 0) }

// describeConnection turns detection results into a plain-language status.
func describeConnection(p *detect.PortalInfo, online bool) connectionStatus {
	switch {
	case online:
		return connectionStatus{stateOnline, "You are online. Internet traffic works.", "Nothing to do."}
	case p.Offline || (p.NoResponse && p.Gateway == ""):
		return connectionStatus{stateOffline, "You appear to be offline. This interface has no working network connection.",
			"Join a Wi-Fi network, or choose another interface with --interface."}
	case p.NoResponse || p.Type == detect.PortalFirewall:
		return connectionStatus{stateBlocked, "The network is connected, but internet traffic is blocked.",
			"Open http://neverssl.com in a browser to look for a login page."}
	case p.IsCaptive:
		summary := "This network requires a login: " + report.PortalTypeLabel(string(p.Type)) + "."
		if len(p.AuthMethods) > 0 {
			summary += " It asks for: " + strings.Join(p.AuthMethods, ", ") + "."
		}
		next := "Open http://neverssl.com in a browser to reach the login page."
		if p.PortalURL != "" {
			next = "Open the login page: " + p.PortalURL
		}
		return connectionStatus{stateLogin, summary, next}
	default:
		return connectionStatus{stateBlocked, "No login page was found, but internet traffic does not work.",
			"Check the Wi-Fi connection, or run `nowifi diagnose` for details."}
	}
}

func printConnectionStatus(w io.Writer, s connectionStatus) {
	fmt.Fprintf(w, "  %s %s\n", bold("Status:"), s.Summary)
	if s.State != stateOnline {
		fmt.Fprintf(w, "  %s   %s\n", bold("Next:"), s.NextStep)
	}
}

// networkName returns the SSID, or "" when the OS hides it.
func networkName(wifi *platform.WifiInfo) string {
	return wifi.NetworkName()
}

func describeWifi(wifi *platform.WifiInfo, err error) string {
	if err != nil || wifi == nil {
		return fmt.Sprintf("interface %s (no Wi-Fi details: %v)", flagInterface, err)
	}
	if wifi.SSID == platform.UnknownSSID {
		return "interface " + flagInterface + " (no Wi-Fi network name)"
	}
	name := networkName(wifi)
	if name == "" {
		name = "hidden network name"
		if wifi.NameHint != "" {
			name += ", possibly " + wifi.NameHint + " (from DNS)"
		}
		if wifi.SSID == platform.RedactedSSID {
			name += " (allow Location Services for your terminal to show it)"
		}
	}
	return fmt.Sprintf("%s on %s (channel %s, %d dBm)", name, flagInterface, wifi.Channel, wifi.RSSI)
}

// statusCmd answers one question in one command: what is the state of this
// connection, and what is the next step. It is read-only; it changes nothing
// on the network and takes no flags.
var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show whether you are connected and what to do next",
	Long: `Prints the current connection state in plain language, plus the next
step to get online. Nothing on the network is changed.`,
	Run: runStatus,
}

func runStatus(_ *cobra.Command, _ []string) {
	wifi, wifiErr := platform.GetWifiInfo(flagInterface)
	if wifiErr == nil && wifi != nil && wifi.SSID != "" {
		fmt.Printf("  %s %s\n", bold("Network:"), describeWifi(wifi, nil))
	}
	online := checkOnline(context.Background())
	printConnectionStatus(os.Stdout, describeConnection(detectPortal(flagInterface), online))
}

// input is shared so consecutive prompts do not lose buffered input.
var input = bufio.NewReader(os.Stdin)

var interactiveInput = stdinIsTerminal

func readLine(w io.Writer, prompt string) (string, bool) {
	fmt.Fprint(w, prompt)
	line, err := input.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(w)
		return "", false
	}
	return strings.TrimSpace(line), true
}

// confirm returns true only for an explicit yes.
func confirm(w io.Writer, question string) bool {
	answer, ok := readLine(w, question+" [y/N]: ")
	if !ok {
		return false
	}
	answer = strings.ToLower(answer)
	return answer == "y" || answer == "yes"
}

// failure prints why something failed and what to do next, and sets a
// non-zero exit status.
func failure(reason string, next ...string) {
	fail()
	fmt.Fprintf(os.Stderr, "\n  %s %s\n", red("Failed:"), reason)
	for i, n := range next {
		prefix := "Next step:"
		if i > 0 {
			prefix = "          "
		}
		fmt.Fprintf(os.Stderr, "  %s %s\n", yellow(prefix), n)
	}
	fmt.Fprintln(os.Stderr)
}
