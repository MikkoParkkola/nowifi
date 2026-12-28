// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/tunnel"
	"github.com/spf13/cobra"
)

var (
	serverListenAddr     string
	serverListenCert     string
	serverListenKey      string
	serverListenHostname string
)

// serverListenCmd runs the HTTP/3-ALPN tunnel server that pairs with the
// Wave 20 HTTP3Tunnel client. Each incoming QUIC bidi stream carries a
// length-prefixed "host:port" target followed by the tunneled payload.
var serverListenCmd = &cobra.Command{
	Use:   "listen",
	Short: "Run an authenticated built-in tunnel server",
	Long: `Run a built-in tunnel server for nowifi clients.

Clients must present this server's credential. A per-user credential is
generated on first start and kept in ~/.nowifi/server/token. Set
NOWIFI_TUNNEL_TOKEN to supply your own.

Forwarding to private and local addresses is refused unless you pass
--allow-private-targets.

Certificate: pass --cert and --key to use an existing TLS certificate
(for example from Let's Encrypt). Omit both to use a self-signed
certificate kept in ~/.nowifi/server/. Clients pin that certificate with
the fingerprint printed at startup.

Examples:
  sudo nowifi server listen
  nowifi server listen --mode h2 --addr 0.0.0.0:8443
  sudo nowifi server listen --cert fullchain.pem --key privkey.pem
  nowifi server listen --write-cert /tmp/self.crt --write-key /tmp/self.key --hostname h3.example.com
`,
	RunE: runServerListen,
}

var (
	serverListenWriteCert string
	serverListenWriteKey  string
	serverListenMode      string
	serverListenPrivate   bool
)

func init() {
	serverListenCmd.Flags().StringVar(&serverListenAddr, "addr", "0.0.0.0:443",
		"Listen address (UDP for quic/h3/connectip, TCP otherwise)")
	serverListenCmd.Flags().StringVar(&serverListenCert, "cert", "",
		"TLS certificate PEM file (uses a stored self-signed certificate if omitted)")
	serverListenCmd.Flags().StringVar(&serverListenKey, "key", "",
		"TLS private key PEM file (uses a stored self-signed key if omitted)")
	serverListenCmd.Flags().StringVar(&serverListenHostname, "hostname", "nowifi.local",
		"SNI hostname for auto-generated certs")
	serverListenCmd.Flags().StringVar(&serverListenWriteCert, "write-cert", "",
		"Write a fresh self-signed cert to this path and exit")
	serverListenCmd.Flags().StringVar(&serverListenWriteKey, "write-key", "",
		"Write a fresh self-signed key to this path and exit (use with --write-cert)")
	serverListenCmd.Flags().StringVar(&serverListenMode, "mode", "quic",
		`Server mode: "quic" (raw QUIC, #22), "h3" (MASQUE+WT, #27-28), "h2" (HTTP/2 CONNECT, #29), "sse" (SSE relay, #30), "grpc" (gRPC tunnel, #31), "connectip" (CONNECT-IP, #32), "all" (H2+gRPC on one port, plus an experimental SSE relay)`)
	serverListenCmd.Flags().BoolVar(&serverListenPrivate, "allow-private-targets", false,
		"Allow clients to reach private and local addresses through this server")

	serverCmd.AddCommand(serverListenCmd)
}

func runServerListen(cmd *cobra.Command, _ []string) error {
	// Shortcut: --write-cert --write-key just materializes a cert pair.
	if serverListenWriteCert != "" || serverListenWriteKey != "" {
		if serverListenWriteCert == "" || serverListenWriteKey == "" {
			return fmt.Errorf("--write-cert and --write-key must be provided together")
		}
		if err := os.MkdirAll(filepath.Dir(serverListenWriteCert), 0o755); err != nil {
			return fmt.Errorf("mkdir cert dir: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(serverListenWriteKey), 0o700); err != nil {
			return fmt.Errorf("mkdir key dir: %w", err)
		}
		if err := tunnel.WriteSelfSignedCertFiles(serverListenHostname, serverListenWriteCert, serverListenWriteKey); err != nil {
			return fmt.Errorf("generate cert: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s (cert) and %s (key) for %s\n",
			serverListenWriteCert, serverListenWriteKey, serverListenHostname)
		if pin, err := tunnel.CertFingerprint(serverListenWriteCert); err == nil {
			fmt.Fprintf(cmd.OutOrStdout(), "Certificate pin: %s\n", pin)
		}
		return nil
	}

	switch serverListenMode {
	case "quic", "h3", "h2", "sse", "grpc", "connectip", "all":
	default:
		return fmt.Errorf("unknown --mode %q (want quic, h3, h2, sse, grpc, connectip, or all)", serverListenMode)
	}
	cfg, err := prepareServerConfig(cmd)
	if err != nil {
		return err
	}

	switch serverListenMode {
	case "h3":
		return runH3UnifiedServer(cmd, cfg)
	case "h2":
		return runH2ProxyServer(cmd, cfg)
	case "sse":
		return runSSERelayServer(cmd, cfg)
	case "grpc":
		return runGRPCTunnelServer(cmd, cfg)
	case "connectip":
		return runConnectIPServer(cmd, cfg)
	case "all":
		return runAllModesServer(cmd, cfg)
	}

	srv, err := tunnel.ListenHTTP3Tunnel(cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(cmd.OutOrStdout(), "nowifi HTTP/3 tunnel server listening on %s (ALPN h3, raw QUIC mode)\n", srv.Addr())
	fmt.Fprintln(cmd.OutOrStdout(), "Tip: use --mode h3 for MASQUE + WebTransport client support")
	if serverListenCert == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Using self-signed certificate (pass --cert/--key for a real cert)")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(cmd.OutOrStdout(), "\nshutting down...")
	return nil
}

func runH2ProxyServer(cmd *cobra.Command, cfg tunnel.HTTP3ServerConfig) error {
	srv, err := tunnel.ListenH2Proxy(cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(cmd.OutOrStdout(), "nowifi HTTP/2 CONNECT proxy listening on %s\n", srv.Addr())
	fmt.Fprintln(cmd.OutOrStdout(), "Accepts HTTP/2 CONNECT requests — pairs with --h2-proxy clients (#29)")
	if serverListenCert == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Using self-signed certificate (pass --cert/--key for a real cert)")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(cmd.OutOrStdout(), "\nshutting down...")
	return nil
}

func runSSERelayServer(cmd *cobra.Command, cfg tunnel.HTTP3ServerConfig) error {
	srv, err := tunnel.ListenSSERelay(cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(cmd.OutOrStdout(), "nowifi SSE relay listening on %s\n", srv.Addr())
	fmt.Fprintln(cmd.OutOrStdout(), "Endpoints: /stream (SSE downlink), /send (POST uplink) — pairs with --sse-server clients (#30)")
	if serverListenCert == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Using self-signed certificate (pass --cert/--key for a real cert)")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(cmd.OutOrStdout(), "\nshutting down...")
	return nil
}

func runConnectIPServer(cmd *cobra.Command, cfg tunnel.HTTP3ServerConfig) error {
	srv, err := tunnel.ListenConnectIP(cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(cmd.OutOrStdout(), "nowifi CONNECT-IP server listening on %s (UDP)\n", srv.Addr())
	fmt.Fprintln(cmd.OutOrStdout(), "Full IP tunnel via QUIC datagrams — traffic looks like Apple Private Relay")
	if serverListenCert == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Using self-signed certificate (pass --cert/--key for a real cert)")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(cmd.OutOrStdout(), "\nshutting down...")
	return nil
}

func runGRPCTunnelServer(cmd *cobra.Command, cfg tunnel.HTTP3ServerConfig) error {
	srv, err := tunnel.ListenGRPCTunnel(cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(cmd.OutOrStdout(), "nowifi gRPC tunnel server listening on %s\n", srv.Addr())
	fmt.Fprintln(cmd.OutOrStdout(), "Path: /grpc.tunnel.v1.Tunnel/Bidi — traffic looks like cloud API (application/grpc)")
	if serverListenCert == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Using self-signed certificate (pass --cert/--key for a real cert)")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(cmd.OutOrStdout(), "\nshutting down...")
	return nil
}

func runAllModesServer(cmd *cobra.Command, cfg tunnel.HTTP3ServerConfig) error {
	// Start all TCP-based servers (H2, SSE, gRPC) on the same TLS listener.
	// Each uses a different HTTP path prefix so they can share one port.
	srv, err := tunnel.ListenAllModes(cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(cmd.OutOrStdout(), "nowifi unified server listening on %s\n", srv.Addr())
	fmt.Fprintln(cmd.OutOrStdout(), "Serving: HTTP/2 CONNECT (#29) + SSE relay (#30) + gRPC tunnel (#31)")
	fmt.Fprintln(cmd.OutOrStdout(), "Note: the SSE relay in this mode does not match the --sse-server client; use --mode sse for that.")
	if serverListenCert == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Using self-signed certificate (pass --cert/--key for a real cert)")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(cmd.OutOrStdout(), "\nshutting down...")
	return nil
}

func runH3UnifiedServer(cmd *cobra.Command, cfg tunnel.HTTP3ServerConfig) error {
	srv, err := tunnel.ListenH3Unified(cfg)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer func() { _ = srv.Close() }()

	fmt.Fprintf(cmd.OutOrStdout(), "nowifi unified HTTP/3 server listening on %s\n", srv.Addr())
	fmt.Fprintf(cmd.OutOrStdout(), "Protocols: %v\n", srv.Protocols())
	if serverListenCert == "" {
		fmt.Fprintln(cmd.OutOrStdout(), "Using self-signed certificate (pass --cert/--key for a real cert)")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(cmd.OutOrStdout(), "\nshutting down...")
	return nil
}

// prepareServerConfig loads or creates the per-user credential and certificate.
func prepareServerConfig(cmd *cobra.Command) (tunnel.HTTP3ServerConfig, error) {
	cfg := tunnel.HTTP3ServerConfig{
		Listen:              serverListenAddr,
		CertFile:            serverListenCert,
		KeyFile:             serverListenKey,
		Hostname:            serverListenHostname,
		AllowPrivateTargets: serverListenPrivate,
	}
	if (cfg.CertFile == "") != (cfg.KeyFile == "") {
		return cfg, fmt.Errorf("--cert and --key must be provided together")
	}
	dir := filepath.Join(config.Dir(), "server")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return cfg, fmt.Errorf("create %s: %w", dir, err)
	}

	token := strings.TrimSpace(os.Getenv("NOWIFI_TUNNEL_TOKEN"))
	tokenPath := filepath.Join(dir, "token")
	if token == "" {
		if data, err := os.ReadFile(tokenPath); err == nil {
			token = strings.TrimSpace(string(data))
		}
		if len(token) < tunnel.MinTokenLength {
			var err error
			if token, err = tunnel.GenerateToken(); err != nil {
				return cfg, err
			}
			if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
				return cfg, fmt.Errorf("save server credential: %w", err)
			}
		}
	}
	if len(token) < tunnel.MinTokenLength {
		return cfg, fmt.Errorf("NOWIFI_TUNNEL_TOKEN must be at least %d characters", tunnel.MinTokenLength)
	}
	cfg.AuthToken = token

	selfSigned := cfg.CertFile == ""
	if selfSigned {
		cfg.CertFile = filepath.Join(dir, "cert.pem")
		cfg.KeyFile = filepath.Join(dir, "key.pem")
		if !certUsable(cfg.CertFile, cfg.KeyFile) {
			if err := tunnel.WriteSelfSignedCertFiles(serverListenHostname, cfg.CertFile, cfg.KeyFile); err != nil {
				return cfg, fmt.Errorf("generate cert: %w", err)
			}
		}
	}
	pin, err := tunnel.CertFingerprint(cfg.CertFile)
	if err != nil {
		return cfg, err
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "Client credential and certificate pin for this server:")
	fmt.Fprintf(out, "  nowifi config set tunnel_token %s\n", token)
	if selfSigned {
		fmt.Fprintf(out, "  nowifi config set tunnel_cert_pin %s\n", pin)
	} else {
		fmt.Fprintf(out, "  (optional pin) nowifi config set tunnel_cert_pin %s\n", pin)
	}
	if serverListenPrivate {
		fmt.Fprintln(out, "Warning: clients may reach private and local addresses through this server.")
	}
	return cfg, nil
}

func certUsable(certPath, keyPath string) bool {
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	return err == nil && time.Now().Add(24*time.Hour).Before(cert.NotAfter)
}
