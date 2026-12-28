// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/capture"
	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/failreport"
	"github.com/MikkoParkkola/nowifi/internal/forensics"
	"github.com/MikkoParkkola/nowifi/internal/guard"
	"github.com/MikkoParkkola/nowifi/internal/history"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/report"
	"github.com/MikkoParkkola/nowifi/internal/server"
	"github.com/MikkoParkkola/nowifi/internal/techniques"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"
)

// realPlatformOps delegates PlatformOps to the platform package.
type realPlatformOps struct{}

func (r *realPlatformOps) GetGateway(iface string) string {
	gw, _ := platform.GetGateway(iface)
	return gw
}

func (r *realPlatformOps) GetCurrentMAC(iface string) string {
	mac, _ := platform.GetCurrentMAC(iface)
	return mac
}

func (r *realPlatformOps) GetArpTable() []platform.ArpEntry {
	entries, _ := platform.GetARPTable()
	return entries
}

func (r *realPlatformOps) SetMAC(iface, mac string) bool {
	return platform.SetMAC(iface, mac) == nil
}

func (r *realPlatformOps) RenewDHCP(iface string) {
	_ = platform.RenewDHCP(iface)
}

func (r *realPlatformOps) GenerateRandomMAC() string {
	return platform.GenerateRandomMAC()
}

func buildBypassConfig(portalInfo *detect.PortalInfo, stealth bool) *bypass.Config {
	capportURL, _ := platform.GetCAPPORTURL(flagInterface)
	dhcpRoutes, _ := platform.GetDHCPClasslessRoutes(flagInterface)
	networkKey := ""
	if wifi, err := platform.GetWifiInfo(flagInterface); err == nil {
		gateway, _ := platform.GetGateway(flagInterface)
		networkKey = history.NetworkKey(wifi.SSID, wifi.BSSID, gateway)
	}
	return &bypass.Config{
		Interface:           flagInterface,
		NetworkKey:          networkKey,
		PortalURL:           portalInfo.PortalURL,
		PortalVendor:        portalInfo.Vendor,
		AutoAcceptTerms:     flagAcceptTerms,
		AutoRegister:        flagAutoRegister,
		AllowDisruption:     flagAllowDisruption || flagAllowOthers,
		Autopilot:           true,
		ApprovalRequired:    true,
		Approve:             techniqueApproval(flagApproveAll),
		SSHServer:           flagSSHServer,
		UpstreamProxy:       flagUpstreamProxy,
		TunnelServer:        flagTunnelServer,
		DNSDomain:           flagDNSDomain,
		ICMPServer:          flagICMPServer,
		QUICServer:          flagQUICServer,
		NTPServer:           flagNTPServer,
		VPNServer:           flagVPNServer,
		CFWorkersURL:        flagCFWorkers,
		CAPPORTURL:          capportURL,
		HTTP3Server:         flagHTTP3Server,
		DoQServer:           flagDoQServer,
		DHCPClasslessRoutes: dhcpRoutes,
		WSServerURL:         flagWSServer,
		ECHServerURL:        flagECHServer,
		ECHConfigListBase64: flagECHConfigB64,
		MASQUEServerURL:     flagMASQUEServer,
		WTServerURL:         flagWTServer,
		H2ProxyURL:          flagH2Proxy,
		SSEServerURL:        flagSSEServer,
		GRPCServerURL:       flagGRPCServer,
		ConnectIPServerURL:  flagConnectIPServer,
		InflightProvider:    detectInflightProvider(portalInfo),
		Stealth:             stealth,
		AllowAffectsOthers:  flagAllowOthers || flagAllowDisruption,
	}
}

// runAudit is the default command. It reports the connection status, stops
// when the user is online, asks for confirmation, and then runs a session.
func runAudit(cmd *cobra.Command, args []string) {
	startTime := time.Now()
	report.Version = version

	if flagDryRun || flagProbeOnly {
		if err := runDiagnose(cmd, nil); err != nil {
			failure(err.Error(), "Run `nowifi diagnose --help` to see the options.")
		}
		return
	}

	// Offer queued failure reports once the terminal is free again.
	defer func() {
		if !flagQuiet {
			_ = failreport.MaybeOfferPending(os.Stdin, os.Stdout)
		}
	}()

	stealth := flagStealth && !flagFast
	if !flagQuiet {
		printBanner("No WiFi? Now WiFi.")
	}

	wifi, wifiErr := platform.GetWifiInfo(flagInterface)
	if !flagQuiet {
		fmt.Printf("  Network: %s\n", describeWifi(wifi, wifiErr))
		fmt.Println("  Checking the connection...")
	}
	portalInfo := detect.DetectPortal(flagInterface)
	status := describeConnection(portalInfo, checkOnline(context.Background()))
	printConnectionStatus(os.Stdout, status)

	switch status.State {
	case stateOnline:
		fmt.Println("  No changes were made. For a read-only assessment, run `nowifi diagnose`.")
		return
	case stateOffline:
		failure("there is no network connection to work with.", status.NextStep, "Run `nowifi doctor` to check your setup.")
		return
	}

	if os.Geteuid() != 0 {
		fmt.Println()
		fmt.Println("  nowifi needs administrator rights to change network settings.")
		fmt.Println("  Rerun the same command with sudo, for example: sudo nowifi")
		if !flagAutoBypass {
			if !interactiveInput() || !confirm(os.Stdout, "  Continue without sudo anyway?") {
				failure("nowifi was started without administrator rights.", "Run `sudo nowifi`, or `nowifi diagnose` for a read-only check.")
				return
			}
		}
	}

	if !flagAutoBypass {
		switch promptBypassChoice() {
		case choiceDiagnose:
			if err := runDiagnose(cmd, nil); err != nil {
				failure(err.Error(), "Run `nowifi diagnose --help` to see the options.")
			}
			return
		case choiceRun:
		default:
			fmt.Println("  Cancelled. No changes were made.")
			return
		}
	}
	target := networkName(wifi)
	if target == "" {
		target = flagInterface
	}
	server.LogAuthorization("bypass", target)
	if flagAllowOthers {
		server.LogAuthorization("bypass-affects-others", target)
	}

	autoDiscoverServers(cmd)
	_ = configureClientSecurity()

	g := startGuard(flagInterface, guard.DefaultJournalPath(config.Dir()))
	if g == nil {
		return
	}

	sigCtx, stop := g.NotifyContext(context.Background())
	defer stop()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()

	s := newSession(g, wifi, portalInfo, status, stealth, startTime)
	// Interactive per-method approval uses the plain interface. The full-screen
	// TUI remains available for explicitly pre-approved unattended runs.
	if useColor && flagApproveAll && interactiveInput() && !flagPlain && !flagQuiet && !flagVerbose {
		s.runTUI(ctx, cancel)
	} else {
		s.view = &plainView{}
		s.run(ctx)
	}
	s.finish()
}

// startGuard records the state to restore. It returns nil when a session
// must not start.
func startGuard(iface, journal string) *guard.Guard {
	g, err := guard.New(iface)
	if err != nil {
		failure(fmt.Sprintf("could not record the current state of %s: %v", iface, err),
			"Check the interface name and pass it with --interface.", "Run `nowifi doctor` to check your setup.")
		return nil
	}
	if err := g.EnableJournal(journal); err != nil {
		if errors.Is(err, guard.ErrPendingJournal) {
			failure(err.Error(), "Run `sudo nowifi reset`, then try again.")
			return nil
		}
		fmt.Fprintf(os.Stderr, "  %s could not create the restore journal: %v\n", yellow("WARN"), err)
	}
	return g
}

const (
	choiceQuit = iota
	choiceRun
	choiceDiagnose
)

// promptBypassChoice asks before acting. Only an explicit "1" proceeds.
func promptBypassChoice() int {
	fmt.Println()
	fmt.Println(bold("  What would you like to do?"))
	fmt.Println("  [1] Try to get online. Only do this on a network you are authorized to test.")
	fmt.Println("  [2] Diagnose only (read-only)")
	fmt.Println("  [3] Quit")
	if flagAllowOthers {
		fmt.Println(yellow("  Techniques that affect other devices are enabled."))
	} else {
		fmt.Println(dim("  Techniques that affect other devices stay off."))
	}
	answer, ok := readLine(os.Stdout, "  Choice [3]: ")
	if !ok {
		return choiceQuit
	}
	switch answer {
	case "1":
		return choiceRun
	case "2":
		return choiceDiagnose
	default:
		return choiceQuit
	}
}

// sessionView receives progress from a session.
type sessionView interface {
	status(text string)
	probe(name string, done, open bool)
	network(gateway string, clients, rtt int)
	techniqueStart(name string, index, total int)
	techniqueResult(r bypass.Result)
	connected(method string, proxyPort int, stealth bool)
	tick(uptime time.Duration, renewals int)
	dropped()
}

// session owns every network change of one run.
type session struct {
	g       *guard.Guard
	wifi    *platform.WifiInfo
	portal  *detect.PortalInfo
	status  connectionStatus
	stealth bool
	start   time.Time
	view    sessionView

	cfg     *bypass.Config
	probes  *probe.ProbeResults
	results []bypass.Result
	active  *bypass.Result
	closer  *onceCloser
	record  *capture.AuditRecord

	interrupted bool
	connectedAt time.Time
	renewals    int
	captured    string

	// Injected for tests.
	probeFn   func(ctx context.Context, progress probe.ProgressFunc) *probe.ProbeResults
	bypassFn  func(*bypass.ProbeResults, *bypass.Config, bypass.PlatformOps) []bypass.Result
	onlineFn  func(ctx context.Context, port int) bool
	captureFn func(ctx context.Context, probes *probe.ProbeResults) string
	interval  time.Duration
	isRoot    bool
}

func newSession(g *guard.Guard, wifi *platform.WifiInfo, portal *detect.PortalInfo, status connectionStatus, stealth bool, start time.Time) *session {
	s := &session{g: g, wifi: wifi, portal: portal, status: status, stealth: stealth, start: start,
		bypassFn: bypass.RunBypasses, onlineFn: bypass.HasInternetVia, interval: 30 * time.Second, isRoot: os.Geteuid() == 0}
	s.cfg = buildBypassConfig(portal, stealth)
	s.probeFn = func(ctx context.Context, progress probe.ProgressFunc) *probe.ProbeResults {
		return probe.ProbeAllWithProgress(ctx, flagInterface, stealth, extractHost(flagTunnelServer), progress)
	}
	s.captureFn = func(ctx context.Context, probes *probe.ProbeResults) string {
		return captureFailure(ctx, flagInterface, stealth, probes)
	}
	return s
}

func (s *session) runTUI(ctx context.Context, cancel context.CancelFunc) {
	m := newTuiModel()
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithoutSignalHandler())
	s.view = &tuiView{p: p}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if s.wifi != nil {
			name := networkName(s.wifi)
			if name == "" {
				name = "hidden name"
			}
			p.Send(wifiMsg{ssid: name, channel: s.wifi.Channel, rssi: s.wifi.RSSI})
		} else {
			p.Send(wifiErrMsg{text: flagInterface})
		}
		p.Send(portalMsg{portalType: report.PortalTypeLabel(string(s.portal.Type)), vendor: s.portal.Vendor, captive: s.portal.IsCaptive})
		s.run(ctx)
		p.Send(doneMsg{})
	}()
	go func() {
		select {
		case <-ctx.Done():
			p.Quit()
		case <-done:
		}
	}()

	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "TUI error: %v\n", err)
	}
	select {
	case <-done:
	default:
		fmt.Println("  Stopping and restoring network settings...")
		cancel()
		<-done
	}
}

func (s *session) run(ctx context.Context) {
	bypass.SetSuppressLog(!flagVerbose)
	defer bypass.SetSuppressLog(false)
	if flagVerbose {
		flags := log.Flags()
		log.SetFlags(0)
		defer log.SetFlags(flags)
	}

	s.cfg.Context = ctx
	s.cfg.State = s.g
	s.cfg.OnStart = s.view.techniqueStart
	s.cfg.OnResult = s.view.techniqueResult

	s.view.status("Probing the network...")
	s.probes = s.probe(ctx)
	if ctx.Err() != nil {
		s.interrupted = true
		return
	}
	if _, ok := s.view.(*tuiView); ok {
		arp, _ := platform.GetARPTable()
		s.view.network(s.portal.Gateway, len(arp), measureGatewayRTT(s.portal.Gateway))
	}

	s.view.status("Trying techniques...")
	s.results = s.attempt()
	s.record = s.newRecord()
	if ctx.Err() != nil {
		s.interrupted = true
		return
	}
	if s.active == nil {
		if cfg, err := config.Load(); err == nil && cfg.ReportFailures {
			s.view.status("Saving a local report of this failed run...")
		}
		s.captured = s.captureFn(ctx, s.probes)
		s.interrupted = ctx.Err() != nil
		return
	}

	stealthOn := false
	if s.isRoot {
		if err := s.g.EnableStealth(); err != nil {
			s.view.status(fmt.Sprintf("Traffic normalization only partly applied: %v", err))
		} else {
			stealthOn = true
		}
	}
	s.view.connected(string(s.active.Method), s.g.ProxyPort(), stealthOn)
	s.maintain(ctx, stealthOn)
}

// probe runs the probe sweep and returns as soon as ctx is cancelled.
func (s *session) probe(ctx context.Context) *probe.ProbeResults {
	ch := make(chan *probe.ProbeResults, 1)
	var mu sync.Mutex
	abandoned := false
	go func() {
		ch <- s.probeFn(ctx, func(name string, done, open bool) {
			mu.Lock()
			defer mu.Unlock()
			if !abandoned {
				s.view.probe(name, done, open)
			}
		})
	}()
	select {
	case r := <-ch:
		return r
	case <-ctx.Done():
		mu.Lock()
		abandoned = true
		mu.Unlock()
		return &probe.ProbeResults{}
	}
}

func (s *session) attempt() []bypass.Result {
	start := time.Now()
	results := s.bypassFn(mapProbeResults(s.probes), s.cfg, &realPlatformOps{})
	submitBypassTelemetry(results, s.cfg.InflightProvider, int(time.Since(start).Milliseconds()))
	for i := range results {
		r := results[i]
		if !r.Success {
			continue
		}
		s.closer = &onceCloser{fn: r.Release}
		if r.Tunnel != nil && r.Tunnel.Active {
			s.g.RegisterTunnel(s.closer)
		}
		s.active = &r
		break
	}
	return results
}

// release drops the current connection before reconnecting.
func (s *session) release() {
	_ = s.g.ReleaseProxy()
	if s.active != nil {
		_ = s.g.ReleaseTunnel(s.closer)
		s.active = nil
	}
}

func (s *session) newRecord() *capture.AuditRecord {
	p := s.probes
	rec := &capture.AuditRecord{
		ID:        s.start.Format("20060102-150405"),
		Timestamp: s.start,
		SSID:      networkName(s.wifi),
		Gateway:   s.portal.Gateway,
		Portal:    s.portal.IsCaptive,
		Vendor:    s.portal.Vendor,
		Probes: map[string]bool{
			"dns": p.DNS.IsOpen, "icmp": p.ICMP.IsOpen, "ipv6": p.IPv6.IsOpen,
			"quic": p.QUIC.IsOpen, "ntp": p.NTP.IsOpen, "doh": p.DoH.IsOpen,
		},
	}
	for _, r := range s.results {
		outcome := "failed"
		switch {
		case r.Success:
			outcome = "success"
			rec.BypassUsed = string(r.Method)
			rec.Success = true
		case r.Finding:
			outcome = "finding"
		case strings.HasPrefix(r.Details, "Skipped:"):
			outcome = "skipped"
		}
		rec.Attempts = append(rec.Attempts, capture.Attempt{Technique: string(r.Method), Outcome: outcome, Details: r.Details})
	}
	return rec
}

func (s *session) maintain(ctx context.Context, stealthOn bool) {
	s.connectedAt = time.Now()
	interval := s.interval
	okCount := 0
	check := time.NewTimer(interval)
	defer check.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	captured := false

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if s.active != nil {
				s.view.tick(time.Since(s.connectedAt).Round(time.Second), s.renewals)
			}
		case <-check.C:
			if s.active != nil && s.onlineFn(ctx, s.g.ProxyPort()) {
				okCount++
				if okCount > 5 && interval < 2*s.interval {
					interval = 2 * s.interval
				}
				check.Reset(interval)
				continue
			}
			if ctx.Err() != nil {
				return
			}
			okCount = 0
			interval = s.interval
			s.view.dropped()
			s.release()

			s.view.status("Reconnecting...")
			s.attempt()
			if s.active == nil && ctx.Err() == nil {
				s.view.status("Probing the network again...")
				s.probes = s.probe(ctx)
				if ctx.Err() == nil {
					s.attempt()
				}
			}
			if ctx.Err() != nil {
				return
			}
			if s.active != nil {
				s.renewals++
				s.connectedAt = time.Now()
				s.view.connected(string(s.active.Method), s.g.ProxyPort(), stealthOn)
			} else {
				if !captured {
					captured = true
					s.captured = s.captureFn(ctx, s.probes)
				}
				s.view.status(fmt.Sprintf("Could not reconnect. Trying again in %s.", interval))
			}
			check.Reset(interval)
		}
	}
}

// finish restores network state and prints the outcome.
func (s *session) finish() {
	restored := s.g.RestoreWithReport()
	if s.record != nil {
		s.record.Duration = time.Since(s.start).Round(time.Second).String()
		s.record.Renewals = s.renewals
		if err := capture.SaveAudit(s.record); err != nil {
			fmt.Fprintf(os.Stderr, "  %s could not save history: %v\n", yellow("WARN"), err)
		}
	}

	fmt.Println()
	switch {
	case !s.connectedAt.IsZero():
		fmt.Printf("  Session ended after %s (%d reconnections).\n", time.Since(s.start).Round(time.Second), s.renewals)
	case s.interrupted:
		fmt.Println("  Stopped before a connection was made.")
		exitCode = 130
	}
	if !flagQuiet {
		printFindings(s.results)
		if flagVerbose && len(s.results) > 0 {
			report.PrintTerminal(mapPortalInfo(s.portal, s.wifi), mapReportProbes(s.probes), s.results)
		}
	}
	printRestoreReport(restored)

	if s.connectedAt.IsZero() && !s.interrupted {
		reason, next := failureAdvice(s.results, s.status, s.isRoot, anyServerConfigured(), flagAllowOthers)
		if s.captured != "" {
			next = append(next, "A local report was saved. Review it later with `nowifi report`.")
		}
		failure(reason, next...)
	}
	fmt.Println()
}

func printFindings(results []bypass.Result) {
	shown := false
	for _, r := range results {
		if !r.Success && !r.Finding {
			continue
		}
		if !shown {
			fmt.Println("\n  " + bold("Findings:"))
			shown = true
		}
		sev := r.Severity
		if sev == "" {
			sev = "info"
		}
		impact := r.Impact
		if impact == "" {
			impact = r.Details
		}
		fmt.Printf("  [%s] %s: %s\n", strings.ToUpper(sev), r.Method, impact)
		if r.Remediation != "" {
			fmt.Printf("    %s %s\n", dim("Fix:"), r.Remediation)
		}
	}
	if shown {
		fmt.Println()
	}
}

func anyServerConfigured() bool {
	for _, f := range serverFlags {
		switch f.name {
		case "tunnel-token", "tunnel-cert-pin", "ech-config-list", "doq-server":
			continue
		}
		if *f.value != "" {
			return true
		}
	}
	return false
}

// failureAdvice explains why a run did not connect and what to try next.
func failureAdvice(results []bypass.Result, status connectionStatus, root, hasServer, allowOthers bool) (string, []string) {
	tried, skipped := 0, 0
	for _, r := range results {
		if strings.HasPrefix(r.Details, "Skipped:") {
			skipped++
			continue
		}
		tried++
	}
	reason := fmt.Sprintf("none of the %d techniques tried produced working internet traffic.", tried)
	var next []string
	if status.State == stateLogin {
		next = append(next, status.NextStep)
	}
	if !root {
		next = append(next, "Rerun with `sudo nowifi` so network changes are allowed.")
	}
	if !hasServer {
		next = append(next, fmt.Sprintf("%d techniques need a server of your own. Set one up with `nowifi server create` while you are online.",
			len(techniques.ServerRequiredBypassTechniqueInfos())))
	} else {
		next = append(next, "Check your saved servers with `nowifi config list`.")
	}
	if skipped > 0 && !allowOthers {
		next = append(next, fmt.Sprintf("%d techniques that affect other devices were skipped.", skipped))
	}
	next = append(next, "See each attempt with `nowifi history show latest`.")
	return reason, next
}

// captureFailure queues a local forensic report for a failed run.
func captureFailure(ctx context.Context, iface string, stealth bool, probes *probe.ProbeResults) string {
	cfg, err := config.Load()
	if err != nil || !cfg.ReportFailures || ctx.Err() != nil {
		return ""
	}
	ch := make(chan *forensics.Package, 1)
	go func() {
		defer func() {
			if recover() != nil {
				ch <- nil
			}
		}()
		ch <- forensics.Collect(forensics.Options{Iface: iface, Stealth: stealth, TotalTimeout: 15 * time.Second}.WithProbes(probes))
	}()
	select {
	case <-ctx.Done():
		return ""
	case pkg := <-ch:
		id, err := failreport.Enqueue(pkg, "")
		if err != nil {
			return ""
		}
		return id
	}
}

func printRestoreReport(r guard.RestoreReport) {
	var parts []string
	if r.TunnelsStopped > 0 {
		parts = append(parts, fmt.Sprintf("stopped %d tunnel(s)", r.TunnelsStopped))
	}
	if r.ProxyCleared {
		parts = append(parts, "restored the previous proxy settings")
	}
	if len(r.RoutesRemoved) > 0 {
		parts = append(parts, "removed routes "+strings.Join(r.RoutesRemoved, ", "))
	}
	if r.WireGuardStopped {
		parts = append(parts, "stopped WireGuard")
	}
	if r.StealthRestored {
		parts = append(parts, "restored TTL and firewall rules")
	}
	if r.MACChanged && r.MACRestored {
		parts = append(parts, "restored MAC address "+r.OriginalMAC)
	}
	if r.DNSFlushed {
		parts = append(parts, "flushed the DNS cache")
	}
	if len(parts) == 0 && len(r.Warnings) == 0 {
		fmt.Println("  No network changes needed restoring.")
		return
	}
	if len(parts) > 0 {
		fmt.Println("  Restored: " + strings.Join(parts, "; ") + ".")
	}
	for _, w := range r.Warnings {
		fmt.Printf("  %s %s\n", yellow("WARN"), w)
	}
	if r.JournalRetained {
		fail()
		fmt.Printf("  %s Some changes could not be undone. Run `sudo nowifi reset` to retry.\n", red("ERROR"))
	}
}

// onceCloser stops a tunnel at most once.
type onceCloser struct {
	once sync.Once
	fn   func()
}

func (o *onceCloser) Close() error {
	o.once.Do(o.fn)
	return nil
}

// measureGatewayRTT pings the gateway and returns the round-trip time in ms.
// Returns 0 if the gateway is unreachable or empty.
func measureGatewayRTT(gateway string) int {
	if gateway == "" {
		return 0
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Single ICMP ping with 2s deadline.
	if err := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "2", gateway).Run(); err != nil {
		return 0
	}
	return int(time.Since(start).Milliseconds())
}

// extractHost extracts the hostname or IP from a URL string.
func extractHost(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Hostname()
}

// countOpenPorts counts the number of open ports in probe results.
func countOpenPorts(probes *probe.ProbeResults) int {
	count := 0
	for _, p := range probes.OpenPorts {
		if p.IsOpen {
			count++
		}
	}
	return count
}

// mapProbeResults converts probe.ProbeResults to bypass.ProbeResults.
func mapProbeResults(p *probe.ProbeResults) *bypass.ProbeResults {
	bp := &bypass.ProbeResults{
		DNS:        bypass.ProbeResult{IsOpen: p.DNS.IsOpen, Details: p.DNS.Details},
		ICMP:       bypass.ProbeResult{IsOpen: p.ICMP.IsOpen, Details: p.ICMP.Details},
		IPv6:       bypass.ProbeResult{IsOpen: p.IPv6.IsOpen, Details: p.IPv6.Details},
		Cloudflare: bypass.ProbeResult{IsOpen: p.Cloudflare.IsOpen, Details: p.Cloudflare.Details},
		QUIC:       bypass.ProbeResult{IsOpen: p.QUIC.IsOpen, Details: p.QUIC.Details},
		NTP:        bypass.ProbeResult{IsOpen: p.NTP.IsOpen, Details: p.NTP.Details},
		DoH:        bypass.ProbeResult{IsOpen: p.DoH.IsOpen, Details: p.DoH.Details},
	}
	for _, wl := range p.Whitelists {
		bp.Whitelists = append(bp.Whitelists, bypass.WhitelistResult{
			Domain: wl.Domain, IsOpen: wl.IsOpen, Details: wl.Details,
		})
	}
	for _, pp := range p.OpenPorts {
		bp.OpenPorts = append(bp.OpenPorts, bypass.PortResult{
			Port: pp.Port, Service: pp.Service, IsOpen: pp.IsOpen,
		})
	}
	for _, tp := range p.TunnelServerPorts {
		bp.TunnelServerPorts = append(bp.TunnelServerPorts, bypass.PortResult{
			Port: tp.Port, Service: tp.Service, IsOpen: tp.IsOpen,
		})
	}
	return bp
}

// mapPortalInfo converts detect.PortalInfo to report.PortalInfo.
func mapPortalInfo(p *detect.PortalInfo, wifi *platform.WifiInfo) report.PortalInfo {
	rp := report.PortalInfo{
		IsCaptive:   p.IsCaptive,
		PortalType:  string(p.Type),
		Vendor:      p.Vendor,
		PortalURL:   p.PortalURL,
		AuthMethods: p.AuthMethods,
		Gateway:     p.Gateway,
	}
	rp.SSID = networkName(wifi)
	return rp
}

// mapReportProbes converts probe.ProbeResults to report.ProbeResults.
func mapReportProbes(p *probe.ProbeResults) report.ProbeResults {
	rp := report.ProbeResults{
		DNS:        report.ProbeResult{IsOpen: p.DNS.IsOpen, Details: p.DNS.Details},
		ICMP:       report.ProbeResult{IsOpen: p.ICMP.IsOpen, Details: p.ICMP.Details},
		IPv6:       report.ProbeResult{IsOpen: p.IPv6.IsOpen, Details: p.IPv6.Details},
		Cloudflare: report.ProbeResult{IsOpen: p.Cloudflare.IsOpen, Details: p.Cloudflare.Details},
		QUIC:       report.ProbeResult{IsOpen: p.QUIC.IsOpen, Details: p.QUIC.Details},
		NTP:        report.ProbeResult{IsOpen: p.NTP.IsOpen, Details: p.NTP.Details},
		DoH:        report.ProbeResult{IsOpen: p.DoH.IsOpen, Details: p.DoH.Details},
	}
	for _, wl := range p.Whitelists {
		rp.Whitelists = append(rp.Whitelists, report.WhitelistResult{
			Domain: wl.Domain, IsOpen: wl.IsOpen, Details: wl.Details,
		})
	}
	for _, pp := range p.OpenPorts {
		rp.OpenPorts = append(rp.OpenPorts, report.PortResult{
			Port: pp.Port, Service: pp.Service, IsOpen: pp.IsOpen,
		})
	}
	return rp
}
