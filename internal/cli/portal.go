// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/portal"
	"github.com/MikkoParkkola/nowifi/internal/portalcred"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var portalCmd = &cobra.Command{
	Use:   "portal",
	Short: "Save or forget portal credentials for automatic re-login",
	Long: `Save the login for a captive portal so "nowifi watch" can re-authenticate
by itself after a session expires.

Credentials are stored under ~/.nowifi/ keyed by a one-way digest of the
network, so your network names are never saved. Passwords are never shown
back or sent anywhere except the portal itself.`,
}

var portalLoginCmd = &cobra.Command{
	Use:   "login",
	Short: "Verify and store the login for the current captive portal",
	Long: `Logs in to the portal on the current network with the credentials you
provide, verifies that internet works, and stores the credentials so
"nowifi watch" can re-authenticate after every session expiry.`,
	Run: runPortalLogin,
}

var portalForgetCmd = &cobra.Command{
	Use:   "forget",
	Short: "Remove stored portal credentials",
	Run:   runPortalForget,
}

var portalListCmd = &cobra.Command{
	Use:   "list",
	Short: "Show which networks have stored portal credentials",
	Run:   runPortalList,
}

func init() {
	portalCmd.AddCommand(portalLoginCmd, portalForgetCmd, portalListCmd)
}

func runPortalLogin(cmd *cobra.Command, _ []string) {
	iface := flagInterface
	info := detectPortal(iface)
	if info == nil || info.PortalURL == "" {
		failure(fmt.Sprintf("no captive portal detected on %s.", iface),
			"Connect to the network, open any site to trigger the portal, then run this again.")
		return
	}

	username, ok := readLine(os.Stdout, "  Portal username or email: ")
	if !ok || username == "" {
		failure("a username is required to store portal credentials.")
		return
	}
	password, err := readPassword("  Portal password: ")
	if err != nil {
		failure(fmt.Sprintf("could not read the password: %v", err))
		return
	}
	if password == "" {
		failure("a password is required to store portal credentials.")
		return
	}

	fmt.Printf("  %s  Logging in to %s...\n", yellow("LOGIN"), info.PortalURL)
	result, err := portal.AutoLoginWithOptions(info.PortalURL, portal.Options{
		AutoAcceptTerms: true,
		Username:        username,
		Password:        password,
	})
	if err != nil {
		failure(fmt.Sprintf("portal login failed: %v", err),
			"Check your username and password, then try again.")
		return
	}
	if !result.Success {
		failure(fmt.Sprintf("portal did not complete: %s", result.Details),
			"Check your username and password, then try again.")
		return
	}

	key, ok := watchNetworkKey(iface)
	if !ok {
		failure("could not identify the current Wi-Fi network, so the credentials were not stored.",
			"Make sure Location Services can show the network name, then try again.")
		return
	}
	if err := portalcred.Save(portalcred.Credentials{
		NetworkKey: key,
		Username:   username,
		Password:   password,
	}); err != nil {
		failure(fmt.Sprintf("could not store the credentials: %v", err))
		return
	}
	fmt.Printf("  %s  %s\n", green("OK"), result.Details)
	fmt.Println("  Credentials saved. nowifi watch will re-authenticate with them after session expiry.")
}

// runPortalForget forgets the current network's credentials. When nothing is
// stored for the current network but other networks have entries, it offers
// to clear the whole store, so there is no separate --all flag to remember.
func runPortalForget(cmd *cobra.Command, _ []string) {
	forgetAll := func() bool {
		entries, err := portalcred.List()
		if err != nil && !isNotExistErr(err) {
			failure(fmt.Sprintf("could not read the credential store: %v", err))
			return false
		}
		if len(entries) == 0 {
			fmt.Println("  No stored portal credentials.")
			return true
		}
		if !confirm(os.Stdout, "  Forget every stored network?") {
			fmt.Println("  Cancelled. Nothing was removed.")
			return true
		}
		for _, entry := range entries {
			if err := portalcred.Forget(entry.NetworkKey); err != nil {
				failure(fmt.Sprintf("could not remove a stored entry: %v", err))
				return false
			}
		}
		fmt.Printf("  %s  Forgot %d stored %s.\n", green("OK"), len(entries), plural(len(entries), "network", "networks"))
		return true
	}

	key, ok := watchNetworkKey(flagInterface)
	if !ok {
		if !forgetAll() {
			return
		}
		return
	}
	err := portalcred.Forget(key)
	switch {
	case err == nil:
		fmt.Printf("  %s  Forgot the stored portal credentials for this network.\n", green("OK"))
	case isNotExistErr(err):
		if !forgetAll() {
			return
		}
	default:
		failure(fmt.Sprintf("could not remove the stored credentials: %v", err))
	}
}

func runPortalList(cmd *cobra.Command, _ []string) {
	entries, err := portalcred.List()
	if err != nil {
		if isNotExistErr(err) {
			fmt.Println("  No stored portal credentials. Save some with `nowifi portal login`.")
			return
		}
		failure(fmt.Sprintf("could not read the credential store: %v", err))
		return
	}
	if len(entries) == 0 {
		fmt.Println("  No stored portal credentials. Save some with `nowifi portal login`.")
		return
	}
	fmt.Printf("  %d stored %s:\n", len(entries), plural(len(entries), "network", "networks"))
	for _, entry := range entries {
		fmt.Printf("    %s  %-24s  saved %s\n",
			entry.NetworkKey[:12],
			entry.Username,
			entry.Updated.Format(time.RFC3339))
	}
	fmt.Println("  Passwords are never printed; the network key is a one-way digest.")
}

// readPassword reads a password from the terminal without echoing it. When
// stdin is not a terminal it falls back to a plain line, matching how the
// other prompts degrade under redirection.
func readPassword(prompt string) (string, error) {
	fmt.Print(prompt)
	if stdinIsTerminal() {
		data, err := term.ReadPassword(stdinFD())
		fmt.Println()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	line, ok := readLine(os.Stdout, "")
	if !ok {
		return "", fmt.Errorf("no input")
	}
	return line, nil
}

func isNotExistErr(err error) bool {
	return err != nil && (err == portalcred.ErrNotFound || strings.Contains(err.Error(), "no such file"))
}

func plural(count int, one, many string) string {
	if count == 1 {
		return one
	}
	return many
}
