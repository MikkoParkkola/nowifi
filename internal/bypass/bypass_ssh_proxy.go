// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"fmt"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/tunnel"
)

// trySSHDynamicForward uses only the explicitly configured SSH endpoint and
// existing local credentials. It never probes passwords or relaxes host-key
// verification to make a connection succeed.
func trySSHDynamicForward(config *Config, _ *ProbeResults) Result {
	if config == nil || config.SSHServer == "" {
		return Result{Method: SSHDynamicForward, Details: "No SSH server configured (use ssh://[user@]host[:port])."}
	}
	handle, err := tunnel.StartSSHDynamicForward(config.SSHServer, 0, 15*time.Second)
	if err != nil {
		return Result{Method: SSHDynamicForward, Details: fmt.Sprintf("SSH dynamic forward failed: %v", err)}
	}
	if tunnel.VerifySOCKS(handle.LocalPort) {
		return successResult(
			SSHDynamicForward,
			fmt.Sprintf("SSH dynamic forward active. SOCKS5 at 127.0.0.1:%d.", handle.LocalPort),
			withTunnel(handle),
		)
	}
	handle.Stop()
	return Result{Method: SSHDynamicForward, Details: "SSH dynamic forward established but SOCKS verification failed."}
}

// tryUpstreamProxy chains through the explicitly configured HTTP CONNECT,
// HTTPS CONNECT, or SOCKS5 proxy. URL credentials are used by the transport
// but are deliberately omitted from status and error messages.
func tryUpstreamProxy(config *Config, _ *ProbeResults) Result {
	if config == nil || config.UpstreamProxy == "" {
		return Result{Method: UpstreamProxy, Details: "No upstream proxy configured."}
	}
	handle, err := tunnel.StartUpstreamProxy(config.UpstreamProxy, 0, 15*time.Second)
	if err != nil {
		return Result{Method: UpstreamProxy, Details: fmt.Sprintf("Upstream proxy setup failed: %v", err)}
	}
	if tunnel.VerifySOCKS(handle.LocalPort) {
		return successResult(
			UpstreamProxy,
			fmt.Sprintf("Upstream proxy chain active. SOCKS5 at 127.0.0.1:%d.", handle.LocalPort),
			withTunnel(handle),
		)
	}
	handle.Stop()
	return Result{Method: UpstreamProxy, Details: "Upstream proxy chain established but SOCKS verification failed."}
}
