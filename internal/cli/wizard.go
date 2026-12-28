// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	cfgpkg "github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"golang.org/x/term"
)

func wizardPrompt(reader *bufio.Reader, label, fallback string) string {
	fmt.Printf("%s", label)
	if fallback != "" {
		fmt.Printf(" [%s]", fallback)
	}
	fmt.Print(": ")
	answer, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(answer) == "" {
		return fallback
	}
	return strings.TrimSpace(answer)
}

func wizardBool(reader *bufio.Reader, label string, fallback bool) bool {
	fallbackText := "y/N"
	if fallback {
		fallbackText = "Y/n"
	}
	answer := strings.ToLower(wizardPrompt(reader, label+" ("+fallbackText+")", ""))
	if answer == "" {
		return fallback
	}
	return answer == "y" || answer == "yes"
}

func offerSSHHostTrust(reader *bufio.Reader, raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	fmt.Println("\nSSH host verification prevents a network attacker from impersonating your server.")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	keyscan, err := exec.CommandContext(ctx, "ssh-keyscan", "-T", "5", "-p", port, u.Hostname()).Output()
	if err != nil || len(keyscan) == 0 {
		fmt.Println("Could not retrieve the SSH host key. nowifi will keep requiring a known_hosts entry.")
		return
	}
	fingerprintCmd := exec.Command("ssh-keygen", "-lf", "-")
	fingerprintCmd.Stdin = bytes.NewReader(keyscan)
	fingerprint, err := fingerprintCmd.Output()
	if err != nil {
		fmt.Println("Could not calculate the SSH host-key fingerprint.")
		return
	}
	fmt.Printf("Server: %s\nFingerprint:\n%s\n", u.Hostname(), fingerprint)
	if !wizardBool(reader, "Trust this host key after verifying it with your server provider", false) {
		fmt.Println("Host key not saved. The SSH method will remain unavailable until it is trusted.")
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return
	}
	file, err := os.OpenFile(filepath.Join(sshDir, "known_hosts"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Printf("Cannot update known_hosts: %v\n", err)
		return
	}
	defer file.Close()
	if _, err := file.Write(keyscan); err != nil {
		fmt.Printf("Cannot save host key: %v\n", err)
		return
	}
	fmt.Println("Host key saved to known_hosts.")
}

// runGuidedSetup configures optional capabilities without requiring users to
// understand tunnel protocols or edit JSON. Every choice defaults to the
// least disruptive behavior.
func runGuidedSetup() {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Println("Guided setup needs an interactive terminal. Use nowifi config set for scripted configuration.")
		return
	}
	reader := bufio.NewReader(os.Stdin)
	cfg, err := cfgpkg.Load()
	if err != nil {
		fmt.Printf("Cannot load configuration: %v\n", err)
		return
	}

	fmt.Println("\nnowifi guided setup")
	fmt.Println("Use this only on networks you own or are authorized to assess.")
	fmt.Println("Passive probing is first. Active methods always show their side effects and ask approval.")
	fmt.Println("No tool can guarantee that a network operator will not detect or log an attempt.")

	choice := wizardPrompt(reader, "\nOptional endpoint: 1=zero-config, 2=SSH, 3=HTTP/SOCKS proxy", "1")
	switch choice {
	case "2":
		destination := wizardPrompt(reader, "SSH destination ([user@]host[:port])", cfg.SSHServer)
		if destination != "" {
			if !strings.HasPrefix(destination, "ssh://") {
				destination = "ssh://" + destination
			}
			u, parseErr := url.Parse(destination)
			if parseErr != nil || u.Hostname() == "" {
				fmt.Println("Invalid SSH destination; keeping previous value.")
			} else {
				cfg.SSHServer = destination
				cfg.UpstreamProxy = ""
				fmt.Println("SSH will use your SSH agent and default key files; no password guessing.")
				offerSSHHostTrust(reader, destination)
			}
		}
	case "3":
		proxy := wizardPrompt(reader, "Proxy URL (http://, https://, or socks5://)", cfg.UpstreamProxy)
		u, parseErr := url.Parse(proxy)
		if proxy != "" && (parseErr != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5")) {
			fmt.Println("Invalid proxy URL; keeping previous value.")
		} else if proxy != "" {
			cfg.UpstreamProxy = proxy
			cfg.SSHServer = ""
		}
	default:
		fmt.Println("Keeping zero-config operation. Existing saved endpoints remain available.")
	}

	fmt.Println("\nPortal completion choices")
	fmt.Println("Terms acceptance can create a contract with the network operator. Registration shares an identity with them.")
	cfg.AutoAcceptTerms = wizardBool(reader, "Allow automatic acceptance of free network terms", cfg.AutoAcceptTerms)
	cfg.AutoRegister = wizardBool(reader, "Allow automatic registration when no verification is required", cfg.AutoRegister)
	cfg.AllowDisruption = wizardBool(reader, "Allow methods that may interrupt other clients or trigger active defenses", cfg.AllowDisruption)

	wordlist := wizardPrompt(reader, "\nOptional offline WPA wordlist path (blank keeps built-in candidates)", cfg.Wordlist)
	if wordlist != "" {
		expanded, expandErr := filepath.Abs(filepath.Clean(wordlist))
		if expandErr != nil {
			fmt.Println("Invalid wordlist path; keeping previous value.")
		} else if info, statErr := os.Stat(expanded); statErr != nil || info.IsDir() {
			fmt.Println("Wordlist is not a readable file; keeping previous value.")
		} else {
			cfg.Wordlist = expanded
		}
	}

	if err := cfgpkg.Save(cfg); err != nil {
		fmt.Printf("Cannot save configuration: %v\n", err)
		return
	}
	if cfg.Interface != "" {
		if _, err := platform.ValidateInterface(cfg.Interface); err != nil {
			fmt.Printf("Warning: saved interface is invalid: %v\n", err)
		}
	}
	fmt.Printf("\nSaved %s\n", cfgpkg.Path())
	fmt.Println("Next: sudo nowifi probes once, then explains and asks before each active attempt.")
	fmt.Println("For an authorized password-protected network: sudo nowifi crack (passive and offline by default).")
}
