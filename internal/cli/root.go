// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package cli implements the nowifi command-line interface using cobra.
//
// The root command (bare `nowifi`) checks the connection, asks for
// confirmation, probes the network, attempts bypass techniques, and keeps a
// working session alive. Subcommands provide targeted functionality
// (diagnose, crack, tools, etc.).
package cli

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/report"
	"github.com/MikkoParkkola/nowifi/internal/server"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/MikkoParkkola/nowifi/internal/tunnel"
	"github.com/spf13/cobra"
)

var version = "dev"

// SetVersion sets the version string (called from main with ldflags value).
func SetVersion(v string) {
	version = v
}

var rootCmd = &cobra.Command{
	Use:               "nowifi",
	Short:             "No WiFi? Now WiFi.",
	Long:              buildRootLongDescription(),
	Version:           version,
	PersistentPreRunE: validateFlags,
	Run:               runAudit,
	SilenceUsage:      true,
}

func buildRootLongDescription() string {
	var b strings.Builder
	totalTechniqueCount := techniques.BypassTechniqueCount() + crack.UserVisibleTechniqueCount

	fmt.Fprintln(&b, "nowifi — WiFi security assessment tool for authorized use.")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "Start with: nowifi diagnose   (read-only)")
	fmt.Fprintln(&b, "Then run:   sudo nowifi")
	fmt.Fprintln(&b, "Optional guided setup: nowifi setup --wizard")
	fmt.Fprintf(&b, "Detects the portal, probes for leaks, and tries up to %d portal bypass techniques.\n", techniques.BypassTechniqueCount())
	fmt.Fprintln(&b, "Active attempts show side effects and require approval.")
	fmt.Fprintln(&b, "Ctrl+C stops the run and restores the network changes it made.")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "%d techniques overall (see `nowifi techniques`):\n", totalTechniqueCount)
	fmt.Fprintf(&b, "  Portal bypass (%d): nowifi\n", techniques.BypassTechniqueCount())
	fmt.Fprintf(&b, "  WPA cracking (%d):   nowifi crack\n", crack.WPAGroupTechniqueCount)
	fmt.Fprintf(&b, "  Smart cracking (%d): nowifi crack\n", crack.SmartGroupTechniqueCount)
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "Before going offline, run `nowifi setup` and `nowifi tools -d`.")
	fmt.Fprintln(&b, "Server options are listed by `nowifi server flags`.")

	return strings.TrimRight(b.String(), "\n")
}

// Flags shared across commands or used by the root audit command.
var (
	flagInterface       string
	flagTunnelServer    string
	flagDNSDomain       string
	flagICMPServer      string
	flagCFWorkers       string
	flagQUICServer      string
	flagNTPServer       string
	flagVPNServer       string
	flagHTTP3Server     string
	flagDoQServer       string
	flagWSServer        string
	flagMASQUEServer    string
	flagWTServer        string
	flagH2Proxy         string
	flagSSEServer       string
	flagGRPCServer      string
	flagConnectIPServer string
	flagECHServer       string
	flagECHConfigB64    string
	flagTunnelToken     string
	flagTunnelCertPin   string
	flagSSHServer       string
	flagUpstreamProxy   string
	flagStealth         bool
	flagFast            bool
	flagProbeOnly       bool
	flagDryRun          bool
	flagAutoBypass      bool
	flagAllowOthers     bool
	flagPlain           bool
	flagQuiet           bool
	flagVerbose         bool
	flagApproveAll      bool
	flagAcceptTerms     bool
	flagAutoRegister    bool
	flagAllowDisruption bool
)

// serverFlag ties a root flag to its saved config key and validator.
type serverFlag struct {
	name     string
	short    string
	key      string
	usage    string
	value    *string
	field    func(*config.Config) *string
	validate func(string) (string, error)
	hidden   bool
}

var serverFlags = []serverFlag{
	{"tunnel-server", "t", "tunnel_server", "Chisel tunnel endpoint URL", &flagTunnelServer, func(c *config.Config) *string { return &c.TunnelServer }, platform.ValidateURL, false},
	{"dns-domain", "d", "dns_domain", "DNS tunnel domain", &flagDNSDomain, func(c *config.Config) *string { return &c.DNSDomain }, platform.ValidateDomain, true},
	{"icmp-server", "", "icmp_server", "ICMP tunnel server IP", &flagICMPServer, func(c *config.Config) *string { return &c.ICMPServer }, platform.ValidateIP, true},
	{"cf-workers", "", "cf_workers_url", "Authenticated Cloudflare Workers proxy URL", &flagCFWorkers, func(c *config.Config) *string { return &c.CFWorkersURL }, validateCFWorkersConfigURL, true},
	{"quic-server", "", "quic_server", "QUIC/Hysteria2 server address", &flagQUICServer, func(c *config.Config) *string { return &c.QUICServer }, platform.ValidateServerAddr, true},
	{"ntp-server", "", "ntp_server", "NTP tunnel server IP", &flagNTPServer, func(c *config.Config) *string { return &c.NTPServer }, platform.ValidateIP, true},
	{"vpn-server", "", "vpn_server", "VPN server (host:port) for VPN-on-port-53 technique", &flagVPNServer, func(c *config.Config) *string { return &c.VPNServer }, platform.ValidateServerAddr, true},
	{"http3-server", "", "http3_server", "HTTP/3 tunnel server URL or host:port", &flagHTTP3Server, func(c *config.Config) *string { return &c.HTTP3Server }, validateURLOrServerAddr, true},
	{"doq-server", "", "doq_server", "DNS-over-QUIC resolver host:port (default: dns.adguard.com:853)", &flagDoQServer, func(c *config.Config) *string { return &c.DoQServer }, platform.ValidateServerAddr, true},
	{"ws-server", "", "ws_server", "WebSocket tunnel server URL (wss://...)", &flagWSServer, func(c *config.Config) *string { return &c.WSServer }, validateWSURL, true},
	{"masque-server", "", "masque_server", "MASQUE proxy URL (https://...)", &flagMASQUEServer, func(c *config.Config) *string { return &c.MASQUEServer }, platform.ValidateURL, true},
	{"wt-server", "", "wt_server", "WebTransport tunnel server URL (https://...)", &flagWTServer, func(c *config.Config) *string { return &c.WTServer }, platform.ValidateURL, true},
	{"h2-proxy", "", "h2_proxy", "HTTP/2 CONNECT proxy URL (https://...)", &flagH2Proxy, func(c *config.Config) *string { return &c.H2Proxy }, platform.ValidateURL, true},
	{"sse-server", "", "sse_server", "SSE relay server URL (https://...)", &flagSSEServer, func(c *config.Config) *string { return &c.SSEServer }, platform.ValidateURL, true},
	{"grpc-server", "", "grpc_server", "gRPC tunnel server URL (https://...)", &flagGRPCServer, func(c *config.Config) *string { return &c.GRPCServer }, platform.ValidateURL, true},
	{"connectip-server", "", "connectip_server", "CONNECT-IP proxy URL (https://...)", &flagConnectIPServer, func(c *config.Config) *string { return &c.ConnectIPServer }, platform.ValidateURL, true},
	{"ech-server", "", "ech_server", "HTTPS URL of ECH-capable bypass proxy", &flagECHServer, func(c *config.Config) *string { return &c.ECHServer }, platform.ValidateURL, true},
	{"ech-config-list", "", "ech_config_list", "Base64 ECHConfigList from the server's HTTPS DNS RR", &flagECHConfigB64, func(c *config.Config) *string { return &c.ECHConfigList }, nil, true},
	{"tunnel-token", "", "tunnel_token", "Credential for your built-in tunnel server", &flagTunnelToken, func(c *config.Config) *string { return &c.TunnelToken }, validateTunnelToken, true},
	{"tunnel-cert-pin", "", "tunnel_cert_pin", "SHA-256 fingerprint of your tunnel server certificate", &flagTunnelCertPin, func(c *config.Config) *string { return &c.TunnelCertPin }, tunnel.NormalizePin, true},
	{"ssh-server", "", "ssh_server", "SSH endpoint (ssh://[user@]host[:port]) for dynamic SOCKS forwarding", &flagSSHServer, func(c *config.Config) *string { return &c.SSHServer }, validateSSHConfigURL, true},
	{"upstream-proxy", "", "upstream_proxy", "Upstream HTTP, HTTPS, or SOCKS5 proxy URL", &flagUpstreamProxy, func(c *config.Config) *string { return &c.UpstreamProxy }, validateUpstreamProxyConfigURL, true},
}

// savedFlags records which flags were filled from saved configuration.
var savedFlags = map[string]bool{}

func init() {
	// Persistent flags (available to all subcommands).
	rootCmd.PersistentFlags().StringVarP(&flagInterface, "interface", "i", "", "Network interface (default: saved or detected Wi-Fi interface)")

	for _, f := range serverFlags {
		rootCmd.Flags().StringVarP(f.value, f.name, f.short, "", f.usage)
		if f.hidden {
			_ = rootCmd.Flags().MarkHidden(f.name)
		}
	}
	rootCmd.Flags().BoolVar(&flagStealth, "stealth", true, "Randomized probe timing (default)")
	rootCmd.Flags().BoolVar(&flagFast, "fast", false, "Skip stealth delays")
	rootCmd.Flags().BoolVarP(&flagProbeOnly, "probe-only", "p", false, "Read-only diagnosis (same as nowifi diagnose)")
	rootCmd.Flags().BoolVar(&diagnoseJSON, "json", false, "Print the --probe-only or --dry-run report as JSON")
	rootCmd.Flags().BoolVar(&flagDryRun, "dry-run", false, "Read-only diagnosis listing feasible techniques (same as nowifi diagnose)")
	rootCmd.Flags().BoolVarP(&flagAutoBypass, "auto", "y", true, "Automatically select feasible bypasses after probing (default; use --auto=false to choose interactively)")
	rootCmd.Flags().BoolVar(&flagApproveAll, "approve-all", false, "Pre-approve all selected active attempts after displaying their side effects")
	rootCmd.Flags().BoolVar(&flagAllowOthers, "allow-affects-others", false, "Alias for --allow-disruption")
	rootCmd.Flags().BoolVar(&flagAcceptTerms, "accept-terms", false, "Allow automatic acceptance of network terms after a first-run acknowledgement")
	rootCmd.Flags().BoolVar(&flagAutoRegister, "auto-register", false, "Allow automatic registration on free portals without verification")
	rootCmd.Flags().BoolVar(&flagAllowDisruption, "allow-disruption", false, "Allow methods that may interrupt other clients or trigger active defenses (includes --allow-affects-others)")
	rootCmd.PersistentFlags().BoolVar(&flagPlain, "plain", false, "Use plain text output without color or the full-screen view")
	rootCmd.Flags().BoolVarP(&flagQuiet, "quiet", "q", false, "Print only the outcome")
	rootCmd.Flags().BoolVarP(&flagVerbose, "verbose", "V", false, "Print detailed progress")

	groups := []struct {
		id, title string
		cmds      []*cobra.Command
	}{
		{"assess", "Assess a network:", []*cobra.Command{diagnoseCmd, scanCmd, scoreCmd, reconCmd, forensicsCmd}},
		{"connect", "Connect and recover:", []*cobra.Command{statusCmd, watchCmd, resetCmd, portalCmd, crackCmd, historyCmd, reportCmd}},
		{"setup", "Set up:", []*cobra.Command{setupCmd, updateCmd, preflightCmd, privilegeCmd, doctorCmd, toolsCmd, configCmd, serverCmd, techniquesCmd}},
		{"other", "Other:", []*cobra.Command{uiCmd, menubarCmd, telemetryCmd, ecosystemCmd}},
	}
	for _, g := range groups {
		rootCmd.AddGroup(&cobra.Group{ID: g.id, Title: g.title})
		for _, c := range g.cmds {
			c.GroupID = g.id
			if c != telemetryCmd {
				rootCmd.AddCommand(c)
			}
		}
	}
	serverCmd.AddCommand(serverFlagsCmd)
}

var techniquesCmd = &cobra.Command{
	Use:   "techniques",
	Short: "List portal techniques and what each one needs",
	Run: func(cmd *cobra.Command, _ []string) {
		out := cmd.OutOrStdout()
		fmt.Fprintln(out, "Portal techniques, in the order they run:")
		for _, info := range techniques.BypassTechniqueInfos() {
			line := fmt.Sprintf("  %2d. %s", info.Number, info.HelpName)
			if labels := techniques.Labels(info); len(labels) > 0 {
				line += " [" + strings.Join(labels, ", ") + "]"
			}
			fmt.Fprintln(out, line)
		}
		fmt.Fprintln(out)
		fmt.Fprintln(out, "finding only: reports a condition and does not carry your traffic.")
		fmt.Fprintln(out, "needs server: requires an external endpoint (see `nowifi server`).")
		fmt.Fprintln(out, "opt-in:       off unless --allow-affects-others is set.")
	},
}

var serverFlagsCmd = &cobra.Command{
	Use:   "flags",
	Short: "List the server options accepted by `nowifi`",
	Run: func(cmd *cobra.Command, _ []string) {
		out := cmd.OutOrStdout()
		fmt.Fprintln(out, "Server options for `nowifi`. Values are saved after they pass validation.")
		for _, f := range serverFlags {
			fmt.Fprintf(out, "  --%-18s %s\n", f.name, f.usage)
		}
	},
}

var (
	detectInterface = platform.DefaultInterface
	interfaceExists = platform.InterfaceExists
)

// resolveInterface picks the interface: flag, then saved config, then detection.
func resolveInterface(cmd *cobra.Command) error {
	if flagInterface != "" || cmd.Root().PersistentFlags().Changed("interface") {
		if _, err := platform.ValidateInterface(flagInterface); err != nil {
			return fmt.Errorf("--interface: %w", err)
		}
		return nil
	}
	if cfg, err := config.Load(); err == nil && cfg.Interface != "" {
		if _, err := platform.ValidateInterface(cfg.Interface); err != nil {
			return savedValueError("interface", err)
		}
		if interfaceExists(cfg.Interface) {
			flagInterface = cfg.Interface
			return nil
		}
		flagInterface = detectInterface()
		if cfg.Interface != "en0" {
			fmt.Fprintf(cmd.ErrOrStderr(), "nowifi: saved interface %q was not found; using %s\n", cfg.Interface, flagInterface)
		}
		return nil
	}
	flagInterface = detectInterface()
	return nil
}

func savedValueError(key string, err error) error {
	return fmt.Errorf("saved config value %q in %s is invalid: %w\nFix it with `nowifi config set %s <value>` or remove it with `nowifi config unset %s`",
		key, config.Path(), err, key, key)
}

// loadConfigDefaults fills unset CLI flags from ~/.nowifi/config.json.
// This is the "configure once, use forever" mechanism: any flag the user
// has previously set is automatically reused in subsequent runs.
func loadConfigDefaults(cmd *cobra.Command) {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "nowifi: warning: could not read %s: %v\n", config.Path(), err)
		return
	}
	for _, f := range serverFlags {
		val := *f.field(cfg)
		if f.name == "cf-workers" && val == "" {
			val = cfg.CFWorkers
		}
		if val != "" && !cmd.Flags().Changed(f.name) && *f.value == "" {
			*f.value = val
			savedFlags[f.name] = true
		}
	}
	if !cmd.Flags().Changed("stealth") {
		flagStealth = cfg.Stealth
	}
	if !cmd.Flags().Changed("allow-affects-others") {
		flagAllowOthers = cfg.AllowAffectsOthers
	}
	if !cmd.Flags().Changed("accept-terms") {
		flagAcceptTerms = cfg.AutoAcceptTerms
	}
	if !cmd.Flags().Changed("auto-register") {
		flagAutoRegister = cfg.AutoRegister
	}
	if !cmd.Flags().Changed("allow-disruption") {
		flagAllowDisruption = cfg.AllowDisruption
	}
}

// saveConfigFromFlags persists any newly-set server flags to config.
// Only saves fields that were explicitly set via CLI (cmd.Flags().Changed).
// Call it only after the flags have been validated.
func saveConfigFromFlags(cmd *cobra.Command) {
	cfg, err := config.Load()
	if err != nil {
		return
	}
	changed := false
	if cmd.Flags().Changed("accept-terms") && cfg.AutoAcceptTerms != flagAcceptTerms {
		cfg.AutoAcceptTerms = flagAcceptTerms
		changed = true
	}
	if cmd.Flags().Changed("auto-register") && cfg.AutoRegister != flagAutoRegister {
		cfg.AutoRegister = flagAutoRegister
		changed = true
	}
	if cmd.Flags().Changed("allow-disruption") && cfg.AllowDisruption != flagAllowDisruption {
		cfg.AllowDisruption = flagAllowDisruption
		changed = true
	}
	for _, f := range serverFlags {
		val := *f.value
		if !cmd.Flags().Changed(f.name) || savedFlags[f.name] || val == "" {
			continue
		}
		target := f.field(cfg)
		if val != *target {
			*target = val
			changed = true
		}
		if f.name == "cf-workers" && cfg.CFWorkers != val {
			cfg.CFWorkers = val
			changed = true
		}
	}
	if changed {
		_ = config.Save(cfg)
	}
}

var discoverServers = tunnel.DiscoverServers

// autoDiscoverServers offers a nowifi tunnel server advertised on the local
// network. It is used only when the user agrees.
func autoDiscoverServers(cmd *cobra.Command) {
	// Only discover if no server flags are set at all.
	serverFlagNames := []string{
		"ssh-server", "upstream-proxy",
		"tunnel-server", "masque-server", "wt-server", "h2-proxy",
		"sse-server", "grpc-server", "connectip-server", "http3-server",
		"ws-server", "ech-server",
	}
	for _, name := range serverFlagNames {
		if f := cmd.Flags().Lookup(name); f != nil && f.Value.String() != "" {
			return // at least one server configured, skip discovery
		}
	}

	servers, err := discoverServers(2 * time.Second)
	if err != nil || len(servers) == 0 {
		return
	}

	flagMap := map[string]string{
		"quic":      "http3-server",
		"h3":        "masque-server",
		"h2":        "h2-proxy",
		"sse":       "sse-server",
		"grpc":      "grpc-server",
		"connectip": "connectip-server",
	}

	out := cmd.ErrOrStderr()
	for _, srv := range servers {
		flagName, ok := flagMap[srv.Mode]
		if !ok {
			continue
		}
		f := cmd.Flags().Lookup(flagName)
		if f == nil || f.Value.String() != "" {
			continue
		}
		if _, err := platform.ValidateURL(srv.URL); err != nil {
			continue
		}
		fmt.Fprintf(out, "Found a nowifi %s server on this network: %s\n", srv.Mode, srv.URL)
		if !interactiveInput() || !confirm(out, "Send your traffic through this server?") {
			fmt.Fprintln(out, "Not using the discovered server.")
			continue
		}
		_ = f.Value.Set(srv.URL)
	}
}

// validateFlags validates all user-provided CLI flags at the boundary
// before they can reach any exec.Command call. Rejects invalid input early.
func validateFlags(cmd *cobra.Command, args []string) error {
	if flagPlain {
		useColor = false
		report.DisableColor()
	}
	if err := resolveInterface(cmd); err != nil {
		// Let the user repair a bad saved interface with `nowifi config`.
		if cmd == configCmd || cmd.Parent() == configCmd {
			flagInterface = detectInterface()
		} else {
			return err
		}
	}
	if cmd.Parent() != nil {
		if cfg, err := config.Load(); err == nil {
			flagStealth = cfg.Stealth
		}
		return nil
	}

	if diagnoseJSON && !flagDryRun && !flagProbeOnly {
		return fmt.Errorf("--json needs --probe-only or --dry-run; for example: nowifi --dry-run --json")
	}
	// Load saved config as defaults for unset flags.
	loadConfigDefaults(cmd)
	if err := validateServerFlags(); err != nil {
		return err
	}
	// Save new flag values only once they are known to be valid.
	saveConfigFromFlags(cmd)
	return configureClientSecurity()
}

func validateServerFlags() error {
	for _, f := range serverFlags {
		val := *f.value
		if val == "" || f.validate == nil {
			continue
		}
		if _, err := f.validate(val); err != nil {
			msg := strings.ReplaceAll(err.Error(), val, server.RedactURLSecrets(val))
			if f.name == "tunnel-token" {
				msg = "invalid tunnel credential"
			}
			clean := errors.New(msg)
			if savedFlags[f.name] {
				return savedValueError(f.key, clean)
			}
			return fmt.Errorf("--%s: %w", f.name, clean)
		}
	}
	return nil
}

func configureClientSecurity() error {
	return tunnel.SetClientSecurity(flagTunnelToken, flagTunnelCertPin,
		flagTunnelServer, flagHTTP3Server, flagMASQUEServer, flagWTServer,
		flagH2Proxy, flagSSEServer, flagGRPCServer, flagConnectIPServer)
}

func cfWorkersURLHasToken(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Query().Get("nowifi_token") != ""
}

// exitCode is set by commands that report a failure without returning an error.
var exitCode int

func fail() { exitCode = 1 }

// Execute runs the root command. Called from main.
func Execute() {
	// Override version template to match the style: "nowifi v0.2.0".
	rootCmd.SetVersionTemplate(fmt.Sprintf("nowifi v%s\n", version))

	err := rootCmd.Execute()
	config.RestoreOwnership()
	if err != nil {
		os.Exit(1)
	}
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}
