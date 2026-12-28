// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/MikkoParkkola/nowifi/internal/server"
	"github.com/MikkoParkkola/nowifi/internal/server/udpws"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/spf13/cobra"
)

// --- server group ---

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Manage tunnel server infrastructure",
	Long:  buildServerCommandLongDescription(),
}

// --- server create ---

var (
	serverProvider string
	serverToken    string
	serverTTL      int
	serverTarget   string
	serverUDP      bool
)

var serverCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a tunnel server (CF Worker, Quick Tunnel, Codespace, or VPS)",
	Long: `Create a tunnel server.

Cloudflare Worker, Codespace, and VPS addresses are saved to your
configuration for reuse and removed again when you destroy the server.
A VPS keeps running and billing until you destroy it with
"nowifi server destroy". Its chisel services stop after --ttl hours.

Examples:
  nowifi server create                                  # Free CF Worker
  nowifi server create -p digitalocean --token do_xxx   # DO droplet
  nowifi server create -p hetzner --token htz_xxx --ttl 6 # Hetzner, 6h lifetime
  nowifi server create -p cloudflare-quick --target http://localhost:8080`,
	Run: runServerCreate,
}

// --- server list ---

var serverListCmd = &cobra.Command{
	Use:   "list",
	Short: "List active tunnel servers",
	Run:   runServerList,
}

// --- server rotate-token ---

var serverRotateTokenCmd = &cobra.Command{
	Use:   "rotate-token",
	Short: "Rotate the Cloudflare Worker authentication token",
	Long: `Rotate the Cloudflare Worker authentication token.

This redeploys the managed Worker with a new nowifi_token and persists the new
token-bearing URL in ~/.nowifi/config.json.`,
	Run: runServerRotateToken,
}

// --- server destroy ---

var (
	serverDestroyAll bool
)

var serverDestroyCmd = &cobra.Command{
	Use:   "destroy [server-id]",
	Short: "Destroy a tunnel server",
	Long: `Destroy a tunnel server.

Examples:
  nowifi server destroy 12345678 --token do_xxx # Destroy a VPS
  nowifi server destroy nowifi-proxy      # Destroy CF Worker
  nowifi server destroy --all             # Destroy everything`,
	Run: runServerDestroy,
}

// --- server client ---

var (
	serverClientURL      string
	serverClientUDPLocal string
)

var serverClientCmd = &cobra.Command{
	Use:   "client",
	Short: "Start UDP-over-WebSocket client (peer side of --udp tunnel)",
	Long: `Start the UDP-over-WebSocket client on the remote peer.

The client listens on a local UDP port and tunnels all datagrams to the
Quick Tunnel WebSocket endpoint opened by 'nowifi server create --udp'.

Examples:
  # Peer connects WireGuard via the Quick Tunnel (printed by server create):
  NOWIFI_UDP_TOKEN=... nowifi server client --url wss://shiny-river-42.trycloudflare.com --udp-local 127.0.0.1:51820

  # Custom local bind (e.g. to avoid conflicts):
  NOWIFI_UDP_TOKEN=... nowifi server client --url wss://... --udp-local 127.0.0.1:5182`,
	Run: runServerClient,
}

// --- server info ---

var serverInfoCmd = &cobra.Command{
	Use:   "info",
	Short: "Show which techniques need a server and which don't",
	Long:  buildServerInfoLongDescription(),
	Run:   runServerInfo,
}

func buildServerCommandLongDescription() string {
	return fmt.Sprintf(`Manage your tunnel server infrastructure.

Options for getting a tunnel endpoint:
  A. Cloudflare Workers (FREE) — HTTPS proxy on CF edge, 100K req/day
  B. VPS                      — DigitalOcean ($0.007/hr) or Hetzner ($0.005/hr)
  C. Your own machine         — nowifi server listen
  D. No server at all         — %d of %d portal techniques need no server`,
		len(serverlessTechniqueNames()),
		techniques.BypassTechniqueCount(),
	)
}

func buildServerInfoLongDescription() string {
	return fmt.Sprintf(`Show which portal techniques need a server and which don't.

%d of %d portal techniques need no server infrastructure.
The remaining %d need an external endpoint.`,
		len(serverlessTechniqueNames()),
		techniques.BypassTechniqueCount(),
		len(serverRequiredTechniqueNames()),
	)
}

func serverlessTechniqueNames() []string {
	names := make([]string, 0, len(techniques.ServerlessBypassTechniqueInfos()))
	for _, info := range techniques.ServerlessBypassTechniqueInfos() {
		names = append(names, info.Name)
	}
	return names
}

func serverRequiredTechniqueNames() []string {
	names := make([]string, 0, len(techniques.ServerRequiredBypassTechniqueInfos()))
	for _, info := range techniques.ServerRequiredBypassTechniqueInfos() {
		names = append(names, info.Name)
	}
	return names
}

func init() {
	// server create flags.
	serverCreateCmd.Flags().StringVarP(&serverProvider, "provider", "p", "cloudflare",
		"Infrastructure provider: cloudflare, cloudflare-quick, github-codespace, digitalocean, hetzner")
	serverCreateCmd.Flags().StringVar(&serverToken, "token", "",
		"API token for cloud provider")
	serverCreateCmd.Flags().IntVar(&serverTTL, "ttl", 24,
		"Expected lifetime in hours; VPS chisel services stop then, but the VPS is not deleted")
	serverCreateCmd.Flags().StringVar(&serverTarget, "target", "",
		"Local service to expose (required for cloudflare-quick) or relay repo (github-codespace)")
	serverCreateCmd.Flags().BoolVar(&serverUDP, "udp", false,
		"Enable UDP-over-WebSocket mode (cloudflare-quick only); starts in-process udpws bridge")

	// server destroy flags.
	serverDestroyCmd.Flags().StringVar(&serverToken, "token", "",
		"API token for cloud provider")
	serverDestroyCmd.Flags().BoolVar(&serverDestroyAll, "all", false,
		"Destroy all active servers")

	// server client flags.
	serverClientCmd.Flags().StringVar(&serverClientURL, "url", "",
		"Quick Tunnel URL (wss://... or https://...) printed by server create --udp")
	serverClientCmd.Flags().StringVar(&serverClientUDPLocal, "udp-local", "127.0.0.1:51820",
		"Local UDP address to listen on (WireGuard/VPN peer endpoint)")
	_ = serverClientCmd.MarkFlagRequired("url")

	// Register subcommands under server.
	serverCmd.AddCommand(serverCreateCmd)
	serverCmd.AddCommand(serverListCmd)
	serverCmd.AddCommand(serverRotateTokenCmd)
	serverCmd.AddCommand(serverDestroyCmd)
	serverCmd.AddCommand(serverInfoCmd)
	serverCmd.AddCommand(serverClientCmd)
}

func runServerCreate(cmd *cobra.Command, args []string) {
	switch serverProvider {
	case "github-codespace":
		fmt.Println("\nnowifi — GitHub Codespace Relay")
		fmt.Println("  Note: GitHub logs your account and source IP. This relay is not anonymous.")
		fmt.Println()
		p, ok := server.Get("github_codespace")
		if !ok {
			fmt.Printf("  %s provider not registered\n", red("ERROR"))
			os.Exit(1)
		}
		extra := map[string]string{"repo": serverTarget}
		if repo := os.Getenv("NOWIFI_CODESPACE_REPO"); repo != "" {
			extra["repo"] = repo
		}
		info, err := p.Create(context.Background(), server.CreateOpts{
			TTLHours: serverTTL,
			Extra:    extra,
		})
		if err != nil {
			fmt.Printf("  %s %v\n", red("ERROR"), err)
			fmt.Println()
			os.Exit(1)
		}
		fmt.Printf("  %s Codespace: %s\n", green("OK"), info.ServerID)
		fmt.Printf("  URL: %s\n", info.URL)
		fmt.Println("  Saved to your configuration as tunnel_server; later runs use it automatically.")
		fmt.Printf("  %s The Codespace keeps running until you run: nowifi server destroy %s\n", yellow("NOTE"), info.ServerID)
	case "cloudflare-quick":
		fmt.Println("\nnowifi — Cloudflare Quick Tunnel")
		if serverTarget == "" {
			fmt.Printf("  %s Choose the local service to expose with --target.\n", red("ERROR"))
			fmt.Println("  Example: nowifi server create -p cloudflare-quick --target http://localhost:8080")
			fmt.Println("  UDP:     nowifi server create -p cloudflare-quick --udp --target udp://127.0.0.1:51820")
			os.Exit(1)
		}
		fmt.Printf("  Target: %s\n", serverTarget)
		fmt.Println("  Note: Cloudflare logs the source IP of this tunnel. It is not anonymous.")
		if serverUDP {
			fmt.Println("  Mode: UDP-over-WebSocket")
		}
		fmt.Println()
		extra := map[string]string{}
		if serverUDP {
			extra["udp"] = "true"
		}
		// Use a cancellable context so cloudflared (launched via exec.CommandContext)
		// is killed when the context is cancelled on Ctrl-C / SIGTERM.
		tunnelCtx, tunnelCancel := context.WithCancel(context.Background())
		defer tunnelCancel()

		info, stop, err := server.SetupCloudflareQuickTunnelWithOpts(tunnelCtx, server.CreateOpts{
			Target:   serverTarget,
			TTLHours: serverTTL,
			Extra:    extra,
		})
		if err != nil {
			fmt.Printf("  %s %v\n", red("ERROR"), err)
			fmt.Println()
			os.Exit(1)
		}
		fmt.Printf("  %s Tunnel active: %s\n", green("OK"), info.URL)
		fmt.Printf("  Tunnel name: %s\n", info.ServerID)
		if info.Extra["udp_mode"] == "true" {
			fmt.Printf("  UDP bridge: ws://%s/udp\n", info.Extra["udp_listen"])
			fmt.Printf("  Client cmd: NOWIFI_UDP_TOKEN=%s nowifi server client --url %s --udp-local 127.0.0.1:51820\n", info.Extra["udp_token"], info.URL)
		}
		fmt.Println()
		fmt.Println("  Press Ctrl-C to stop tunnel.")

		// Block until SIGINT or SIGTERM.
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		<-sigCh

		fmt.Println("\n  Stopping tunnel…")
		tunnelCancel() // cancels exec.CommandContext → cloudflared exits
		stop()         // SIGTERM/SIGKILL + udpws shutdown
		_ = server.DestroyServer(info, "")
		fmt.Println("  Tunnel stopped.")
	case "cloudflare":
		fmt.Println("\nnowifi — Deploying Cloudflare Worker")
		fmt.Println()
		info, err := server.SetupCloudflareWorker()
		if err != nil {
			fmt.Printf("  %s %v\n", red("ERROR"), err)
			fmt.Println()
			os.Exit(1)
		}
		fmt.Printf("  %s Worker deployed: %s\n", green("OK"), server.RedactURLSecrets(info.URL))
		fmt.Println("  Free tier: 100,000 requests/day")
		fmt.Println("  Saved to your configuration; later runs use it automatically.")
	case "digitalocean", "hetzner":
		fmt.Printf("\nnowifi — Creating %s VPS\n\n", serverProvider)
		info, err := server.CreateVPS(serverProvider, serverToken, serverTTL)
		if err != nil {
			fmt.Printf("  %s %v\n", red("ERROR"), err)
			fmt.Println()
			os.Exit(1)
		}
		fmt.Printf("  %s Server created: %s (ID %s)\n", green("OK"), info.IP, info.ServerID)
		fmt.Printf("  Tunnel URL: %s\n", server.RedactURLSecrets(info.URL))
		fmt.Println("  Saved to your configuration with its credential; later runs use it automatically.")
		if serverTTL > 0 {
			fmt.Printf("  Lifetime: chisel services stop after %dh.\n", serverTTL)
		}
		fmt.Printf("  %s The VPS keeps running and billing until you run: nowifi server destroy %s --token <api-token>\n", yellow("NOTE"), info.ServerID)
	default:
		fmt.Printf("  Unknown provider %q. Available: cloudflare, cloudflare-quick, github-codespace, digitalocean, hetzner\n", serverProvider)
		os.Exit(1)
	}
	fmt.Println()
}

func runServerList(cmd *cobra.Command, args []string) {
	fmt.Println("\nnowifi — Tunnel Servers")
	fmt.Println()

	servers, err := server.ListServers()
	if err != nil {
		fail()
		fmt.Printf("  %s %v\n", red("ERROR"), err)
		fmt.Println()
		return
	}

	if len(servers) == 0 {
		fmt.Println("  No active servers.")
		fmt.Println("  Create one: nowifi server create")
		fmt.Println()
		return
	}

	fmt.Printf("  %-20s  %-16s  %-16s  %-20s  %-8s  %s\n",
		bold("Provider"), bold("ID"), bold("IP"), bold("URL"), bold("TTL"), bold("Created"))
	for _, s := range servers {
		ip := s.IP
		if ip == "" {
			ip = dim("(edge)")
		}
		ttl := "-"
		if s.TTLHours > 0 {
			ttl = fmt.Sprintf("%dh", s.TTLHours)
		}
		created := s.CreatedAt
		if len(created) > 19 {
			created = created[:19]
		}
		fmt.Printf("  %-20s  %-16s  %-16s  %-20s  %-8s  %s\n",
			s.Provider, s.ServerID, ip, server.RedactURLSecrets(s.URL), ttl, dim(created))
	}

	// Check for expired servers.
	expired := server.CheckExpiredServers()
	if len(expired) > 0 {
		fmt.Println()
		fmt.Printf("  %s %d server(s) past their expected lifetime. They are not deleted automatically; run nowifi server destroy <id>.\n",
			yellow("WARN"), len(expired))
	}

	fmt.Println()
}

func runServerRotateToken(cmd *cobra.Command, args []string) {
	fmt.Println("\nnowifi — Rotating Cloudflare Worker Token")
	fmt.Println()
	info, err := server.SetupCloudflareWorker()
	if err != nil {
		fmt.Printf("  %s %v\n", red("ERROR"), err)
		fmt.Println()
		os.Exit(1)
	}
	fmt.Printf("  %s Worker token rotated: %s\n", green("OK"), server.RedactURLSecrets(info.URL))
	fmt.Println("  Saved to your configuration.")
	fmt.Println()
}

func runServerDestroy(cmd *cobra.Command, args []string) {
	serverID := ""
	if len(args) > 0 {
		serverID = args[0]
	}

	if serverID == "" && !serverDestroyAll {
		fmt.Println("\n  Specify a server ID or use --all.")
		fmt.Println("  List servers: nowifi server list")
		fmt.Println()
		os.Exit(1)
	}

	fmt.Println("\nnowifi — Destroying Server(s)")
	fmt.Println()

	if serverDestroyAll {
		servers, err := server.ListServers()
		if err != nil {
			fail()
			fmt.Printf("  %s %v\n", red("ERROR"), err)
			fmt.Println()
			return
		}
		if len(servers) == 0 {
			fmt.Println("  No active servers to destroy.")
			fmt.Println()
			return
		}
		for _, s := range servers {
			if err := server.DestroyServer(&s, serverToken); err != nil {
				fail()
				fmt.Printf("  %s %s (%s): %v\n", red("FAIL"), s.ServerID, s.Provider, err)
			} else {
				fmt.Printf("  %s %s (%s) destroyed\n", green("OK"), s.ServerID, s.Provider)
			}
		}
	} else {
		// Find the specific server.
		servers, _ := server.LoadServers()
		var target *server.Info
		for i := range servers {
			if servers[i].ServerID == serverID {
				target = &servers[i]
				break
			}
		}
		if target == nil {
			fmt.Printf("  Server %s not found. Run: nowifi server list\n", serverID)
			fmt.Println()
			os.Exit(1)
		}
		if err := server.DestroyServer(target, serverToken); err != nil {
			fail()
			fmt.Printf("  %s %v\n", red("ERROR"), err)
		} else {
			fmt.Printf("  %s %s (%s) destroyed\n", green("OK"), target.ServerID, target.Provider)
		}
	}
	fmt.Println()
}

func runServerInfo(cmd *cobra.Command, args []string) {
	fmt.Println("\nnowifi — Server Requirements")
	fmt.Println()

	serverless := serverlessTechniqueNames()
	serverRequired := serverRequiredTechniqueNames()

	fmt.Printf("  %d techniques need NO server:\n", len(serverless))
	for _, t := range serverless {
		fmt.Printf("    o  %s\n", t)
	}

	fmt.Printf("\n  %d techniques NEED a server:\n", len(serverRequired))
	for _, t := range serverRequired {
		fmt.Printf("    *  %s\n", t)
	}

	fmt.Println()
	fmt.Println("  Create a VPS:      nowifi server create -p digitalocean --token <api-token>")
	fmt.Println("  Run your own:      nowifi server listen")
	fmt.Println("  Or use your own:   sudo nowifi -t https://your-server.example.com")
	fmt.Println()
}

func runServerClient(cmd *cobra.Command, args []string) {
	fmt.Println("\nnowifi — UDP-over-WebSocket Client")
	fmt.Println()

	// Normalise URL: accept https:// or wss:// or bare hostname.
	// The udpws client needs a ws:// or wss:// URL.
	wsURL := serverClientURL
	switch {
	case strings.HasPrefix(wsURL, "https://"):
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	case strings.HasPrefix(wsURL, "http://"):
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	case !strings.HasPrefix(wsURL, "ws://") && !strings.HasPrefix(wsURL, "wss://"):
		wsURL = "wss://" + wsURL
	}

	token := os.Getenv("NOWIFI_UDP_TOKEN")
	if u, err := url.Parse(wsURL); err == nil {
		q := u.Query()
		if t := q.Get("nowifi_token"); t != "" {
			token = t
			q.Del("nowifi_token")
			u.RawQuery = q.Encode()
			wsURL = u.String()
		}
	}
	if token == "" {
		fmt.Printf("  %s Set NOWIFI_UDP_TOKEN to the credential printed by server create --udp.\n\n", red("ERROR"))
		os.Exit(1)
	}

	// Append /udp path if not already present.
	if !strings.HasSuffix(wsURL, "/udp") {
		wsURL = strings.TrimRight(wsURL, "/") + "/udp"
	}

	fmt.Printf("  WebSocket: %s\n", wsURL)
	fmt.Printf("  Local UDP: %s\n\n", serverClientUDPLocal)

	cli := &udpws.Client{
		UDPListenAddr: serverClientUDPLocal,
		RemoteURL:     wsURL,
		OriginURL:     wsURL,
		Token:         token,
	}

	listenAddr, stop, err := cli.Start()
	if err != nil {
		fmt.Printf("  %s %v\n\n", red("ERROR"), err)
		os.Exit(1)
	}
	defer stop()

	fmt.Printf("  %s Listening on %s\n", green("OK"), listenAddr)
	fmt.Println("  Ctrl+C to stop.")
	fmt.Println()

	// Block until SIGINT/SIGTERM.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	<-sigCh

	fmt.Println("\n  Stopping UDP client.")
	fmt.Println()
	_ = context.Background() // keep context import used
}
