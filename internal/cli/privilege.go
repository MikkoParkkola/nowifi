// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/privilege"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	privilegeInstallYes   bool
	privilegeUninstallYes bool
)

var privilegeCmd = &cobra.Command{
	Use:   "privilege",
	Short: "Manage the narrowly scoped macOS privileged helper",
	Args:  cobra.NoArgs,
}

var privilegeInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install the root-owned launchd helper",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if runtime.GOOS != "darwin" {
			return fmt.Errorf("privilege install is unsupported on %s: the helper requires macOS launchd", runtime.GOOS)
		}
		printInstallEffects(cmd)
		if err := privilegeConsent(cmd, privilegeInstallYes, "Install the privileged helper?"); err != nil {
			return err
		}
		if err := privilege.InstallWithAdministrator(cmd.Context()); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Privileged helper installed and started by launchd.")
		return nil
	},
}

var privilegeStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show privileged helper installation status",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if runtime.GOOS != "darwin" {
			return fmt.Errorf("privilege status is unsupported on %s: the helper requires macOS launchd", runtime.GOOS)
		}
		local := privilege.LocalStatus()
		fmt.Fprintf(cmd.OutOrStdout(), "Installed: %t\nRunning: %t\n", local.Installed, local.Running)
		if local.Installed {
			fmt.Fprintf(cmd.OutOrStdout(), "Helper: %s\nPlist: %s\nSocket: %s\n",
				privilege.DefaultPaths().Helper, privilege.DefaultPaths().Plist, privilege.DefaultPaths().Socket)
		}
		if !local.Running {
			return nil
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 3*time.Second)
		defer cancel()
		status, err := privilege.NewClient().Status(ctx)
		if err != nil {
			return fmt.Errorf("query privileged helper: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Authorized helper responded: %t\n", status.Running)
		return nil
	},
}

var privilegeUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Remove the launchd helper and restore saved proxy settings",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if runtime.GOOS != "darwin" {
			return fmt.Errorf("privilege uninstall is unsupported on %s: the helper requires macOS launchd", runtime.GOOS)
		}
		fmt.Fprintf(cmd.OutOrStdout(), `%s

Network effect:
  Restores the SOCKS proxy settings saved before nowifi changed them.
  Does not select or join a Wi-Fi network.

Removal:
  Stops launchd job %s.
  Removes %s and %s.
  Removes the privileged socket and root-only restoration state.

`, "This uninstalls the nowifi privileged helper.", privilege.Label,
			privilege.DefaultPaths().Helper, privilege.DefaultPaths().Plist)
		if err := privilegeConsent(cmd, privilegeUninstallYes, "Uninstall the privileged helper?"); err != nil {
			return err
		}
		if err := privilege.UninstallWithAdministrator(cmd.Context()); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Privileged helper uninstalled.")
		return nil
	},
}

func init() {
	privilegeInstallCmd.Flags().BoolVar(&privilegeInstallYes, "yes", false, "Proceed after displaying all side effects")
	privilegeUninstallCmd.Flags().BoolVar(&privilegeUninstallYes, "yes", false, "Proceed after displaying all side effects")
	privilegeCmd.AddCommand(privilegeInstallCmd, privilegeStatusCmd, privilegeUninstallCmd)
	rootCmd.AddCommand(privilegeCmd)
}

func printInstallEffects(cmd *cobra.Command) {
	paths := privilege.DefaultPaths()
	fmt.Fprintf(cmd.OutOrStdout(), `%s

Authorization:
  macOS will prompt for administrator credentials.

Installed files and permissions:
  %s: root:wheel, mode 0755.
  %s: root:wheel, mode 0644.
  %s: root:wheel, mode 0755.
  %s: root:admin, mode 0660; never world-writable.
  %s: root:wheel, mode 0700; proxy restoration state only.

launchd:
  Loads %s at boot and keeps it running as root.
  Accepts requests only from root or members of the macOS admin group.
  Exposes status, Wi-Fi scan/join, proxy set/restore, and network restore.
  Does not expose arbitrary command or shell execution.

Network side effects:
  Installation itself does not scan, join, disconnect, or reconfigure Wi-Fi.
  Later explicit requests can scan or join the selected SSID.
  Proxy requests save current settings, then set a loopback SOCKS proxy.
  Restore requests restore saved proxy settings.
  Network restore additionally flushes DNS, cycles Wi-Fi power, and renews DHCP.
  Wi-Fi passwords cross only the local socket and are never logged.

`, "Install the nowifi privileged helper with these exact side effects:",
		paths.Helper, paths.Plist, "/var/run/nowifi", paths.Socket, paths.StateDir, privilege.Label)
}

func privilegeConsent(cmd *cobra.Command, yes bool, question string) error {
	if yes {
		fmt.Fprintln(cmd.OutOrStdout(), "Approved by --yes.")
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("interactive consent required; rerun with --yes after reviewing the side effects")
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s [y/N] ", question)
	answer, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil {
		return errors.New("could not read consent")
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return nil
	default:
		return errors.New("cancelled; no changes requested")
	}
}
