// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

const sshHandshakeTimeout = 15 * time.Second

// StartSSHDynamicForward authenticates to an SSH server with local key files
// and/or SSH_AUTH_SOCK, then exposes SSH direct-tcpip channels through a
// local SOCKS5 listener. Server host keys must match ~/.ssh/known_hosts;
// unknown hosts are never accepted implicitly and passwords are never read
// from the URL or tried online.
func StartSSHDynamicForward(serverURL string, localPort int, timeout time.Duration) (*Handle, error) {
	homeDir, homeErr := os.UserHomeDir()
	currentUser := ""
	if current, err := user.Current(); err == nil {
		currentUser = current.Username
	}
	if homeErr != nil {
		return nil, fmt.Errorf("ssh dynamic forward: locate home directory: %w", homeErr)
	}
	return startSSHDynamicForward(serverURL, localPort, timeout, currentUser, homeDir, os.Getenv("SSH_AUTH_SOCK"))
}

func startSSHDynamicForward(serverURL string, localPort int, timeout time.Duration, currentUser, homeDir, agentSocket string) (*Handle, error) {
	if timeout <= 0 {
		timeout = sshHandshakeTimeout
	}
	username, address, err := parseSSHServerURL(serverURL, currentUser)
	if err != nil {
		return nil, err
	}

	sshDir := filepath.Join(homeDir, ".ssh")
	hostKeyCallback, err := knownhosts.New(filepath.Join(sshDir, "known_hosts"))
	if err != nil {
		return nil, fmt.Errorf("ssh dynamic forward: known_hosts verification unavailable: %w", err)
	}
	authMethods, closeAgent, err := loadSSHAuthMethods(sshDir, agentSocket, timeout)
	if err != nil {
		return nil, err
	}
	if closeAgent != nil {
		defer closeAgent()
	}

	clientConfig := &ssh.ClientConfig{
		User:            username,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}
	raw, err := (&net.Dialer{Timeout: timeout}).DialContext(context.Background(), "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("ssh dynamic forward: dial: %w", err)
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	connection, channels, requests, err := ssh.NewClientConn(raw, address, clientConfig)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("ssh dynamic forward: handshake: %w", err)
	}
	client := ssh.NewClient(connection, channels, requests)
	if err := raw.SetDeadline(time.Time{}); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ssh dynamic forward: clear handshake deadline: %w", err)
	}

	handle, err := startLocalSOCKSForwarder(localPort, "ssh_dynamic_forward", func(ctx context.Context, target string) (net.Conn, error) {
		_, _, normalized, err := normalizeProxyTarget(target)
		if err != nil {
			return nil, err
		}
		conn, err := client.DialContext(ctx, "tcp", normalized)
		if err != nil {
			return nil, fmt.Errorf("ssh direct-tcpip: %w", err)
		}
		return conn, nil
	}, func() { _ = client.Close() })
	if err != nil {
		_ = client.Close()
		return nil, err
	}
	return handle, nil
}

func parseSSHServerURL(raw, currentUser string) (username, address string, err error) {
	u, parseErr := url.Parse(raw)
	if parseErr != nil {
		// A url.Error may echo userinfo. Avoid exposing it through logs.
		return "", "", errors.New("ssh dynamic forward: invalid URL")
	}
	if !strings.EqualFold(u.Scheme, "ssh") {
		return "", "", errors.New("ssh dynamic forward: URL scheme must be ssh")
	}
	if u.Host == "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", errors.New("ssh dynamic forward: URL must be ssh://[user@]host[:port]")
	}
	username = currentUser
	if u.User != nil {
		username = u.User.Username()
		if _, hasPassword := u.User.Password(); hasPassword {
			return "", "", errors.New("ssh dynamic forward: URL passwords are unsupported; use a key file or SSH agent")
		}
	}
	if username == "" {
		return "", "", errors.New("ssh dynamic forward: no SSH username available")
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", "", errors.New("ssh dynamic forward: invalid port")
	}
	return username, net.JoinHostPort(u.Hostname(), strconv.Itoa(portNumber)), nil
}

func loadSSHAuthMethods(sshDir, agentSocket string, timeout time.Duration) ([]ssh.AuthMethod, func(), error) {
	var methods []ssh.AuthMethod
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		keyBytes, err := os.ReadFile(filepath.Join(sshDir, name))
		if err != nil {
			continue
		}
		signer, err := ssh.ParsePrivateKey(keyBytes)
		if err != nil {
			// Encrypted, malformed, and unsupported keys are not prompted for
			// or guessed. Other local keys and the agent may still be used.
			continue
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	var agentConn net.Conn
	if agentSocket != "" {
		conn, err := net.DialTimeout("unix", agentSocket, timeout) //nolint:gosec,noctx // local AF_UNIX agent socket dial, not an HTTP fetch.
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(timeout))
			agentClient := agent.NewClient(conn)
			if signers, err := agentClient.Signers(); err == nil && len(signers) > 0 {
				methods = append(methods, ssh.PublicKeys(signers...))
				agentConn = conn
			} else {
				_ = conn.Close()
			}
		}
	}
	if len(methods) == 0 {
		if agentConn != nil {
			_ = agentConn.Close()
		}
		return nil, nil, errors.New("ssh dynamic forward: no usable key files or SSH agent identities")
	}
	if agentConn != nil {
		return methods, func() { _ = agentConn.Close() }, nil
	}
	return methods, nil, nil
}
