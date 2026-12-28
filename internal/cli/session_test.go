// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/capture"
	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/guard"
	"github.com/MikkoParkkola/nowifi/internal/probe"
	"github.com/MikkoParkkola/nowifi/internal/tunnel"
	tea "github.com/charmbracelet/bubbletea"
)

func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "nowifi-cli-test")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("HOME", home)
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

func isolateConfig(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	config.InvalidateCache()
	reset := func() {
		for _, f := range serverFlags {
			*f.value = ""
			rootCmd.Flags().Lookup(f.name).Changed = false
		}
		savedFlags = map[string]bool{}
		flagInterface = ""
		flagStealth = true
		flagAllowOthers = false
		exitCode = 0
		config.InvalidateCache()
	}
	reset()
	t.Cleanup(reset)
}

func withInput(t *testing.T, text string) {
	t.Helper()
	orig, origInteractive := input, interactiveInput
	input = bufio.NewReader(strings.NewReader(text))
	interactiveInput = func() bool { return true }
	t.Cleanup(func() { input, interactiveInput = orig, origInteractive })
}

type recordingView struct {
	events []string
}

func (v *recordingView) add(e string)                      { v.events = append(v.events, e) }
func (v *recordingView) status(s string)                   { v.add("status:" + s) }
func (v *recordingView) probe(n string, d, _ bool)         { v.add("probe:" + n) }
func (v *recordingView) network(string, int, int)          {}
func (v *recordingView) techniqueStart(n string, _, _ int) { v.add("start:" + n) }
func (v *recordingView) techniqueResult(r bypass.Result)   { v.add("result:" + string(r.Method)) }
func (v *recordingView) connected(m string, _ int, _ bool) { v.add("connected:" + m) }
func (v *recordingView) tick(time.Duration, int)           {}
func (v *recordingView) dropped()                          { v.add("dropped") }

func testSession(t *testing.T) (*session, *recordingView) {
	t.Helper()
	isolateConfig(t)
	g, _ := guard.New("nowifi-test0")
	v := &recordingView{}
	s := &session{
		g: g, portal: &detect.PortalInfo{IsCaptive: true, Gateway: "10.0.0.1"},
		start: time.Now(), view: v, cfg: &bypass.Config{}, interval: 10 * time.Millisecond,
		probeFn: func(_ context.Context, p probe.ProgressFunc) *probe.ProbeResults {
			p("DNS", true, true)
			return &probe.ProbeResults{}
		},
		bypassFn: func(_ *bypass.ProbeResults, c *bypass.Config, _ bypass.PlatformOps) []bypass.Result {
			c.OnStart("test", 1, 1)
			r := bypass.Result{Method: bypass.ChiselTunnel, Details: "nope"}
			c.OnResult(r)
			return []bypass.Result{r}
		},
		onlineFn:  func(context.Context, int) bool { return true },
		captureFn: func(context.Context, *probe.ProbeResults) string { return "id" },
	}
	return s, v
}

func runWithTimeout(t *testing.T, s *session, ctx context.Context) {
	t.Helper()
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not stop")
	}
}

func TestSessionInterruptDuringProbe(t *testing.T) {
	s, _ := testSession(t)
	ctx, cancel := context.WithCancel(context.Background())
	block := make(chan struct{})
	defer close(block)
	s.probeFn = func(context.Context, probe.ProgressFunc) *probe.ProbeResults {
		cancel()
		<-block
		return &probe.ProbeResults{}
	}
	s.bypassFn = func(*bypass.ProbeResults, *bypass.Config, bypass.PlatformOps) []bypass.Result {
		t.Error("bypass ran after interruption")
		return nil
	}
	runWithTimeout(t, s, ctx)
	if !s.interrupted {
		t.Error("session was not marked interrupted")
	}
	s.finish()
	if exitCode != 130 {
		t.Errorf("exitCode = %d, want 130", exitCode)
	}
}

func TestSessionInterruptDuringBypass(t *testing.T) {
	s, _ := testSession(t)
	ctx, cancel := context.WithCancel(context.Background())
	s.bypassFn = func(_ *bypass.ProbeResults, c *bypass.Config, _ bypass.PlatformOps) []bypass.Result {
		if c.State == nil || c.Context == nil {
			t.Error("bypass config is missing state tracking or cancellation")
		}
		cancel()
		return nil
	}
	s.captureFn = func(context.Context, *probe.ProbeResults) string {
		t.Error("captured a failure after interruption")
		return ""
	}
	runWithTimeout(t, s, ctx)
	if !s.interrupted {
		t.Error("session was not marked interrupted")
	}
}

func TestSessionReconnectRegistersAndRestoresTunnels(t *testing.T) {
	s, v := testSession(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var handles []*tunnel.Handle
	s.bypassFn = func(*bypass.ProbeResults, *bypass.Config, bypass.PlatformOps) []bypass.Result {
		h := &tunnel.Handle{Active: true, LocalPort: 1080, Method: "chisel"}
		handles = append(handles, h)
		return []bypass.Result{{Method: bypass.ChiselTunnel, Success: true, Tunnel: h}}
	}
	checks := 0
	s.onlineFn = func(context.Context, int) bool {
		checks++
		if checks == 1 {
			return false
		}
		cancel()
		return true
	}
	runWithTimeout(t, s, ctx)
	if len(handles) != 2 {
		t.Fatalf("got %d attempts, want 2", len(handles))
	}
	if handles[0].Active {
		t.Error("dropped tunnel was not stopped before reconnecting")
	}
	if !handles[1].Active {
		t.Error("reconnected tunnel is not active")
	}
	if !strings.Contains(strings.Join(v.events, ","), "dropped") {
		t.Error("drop was not reported")
	}
	s.finish()
	if handles[1].Active {
		t.Error("reconnected tunnel was left running after exit")
	}
	recs, _ := capture.ListAudits()
	if len(recs) != 1 || recs[0].Gateway != "10.0.0.1" || recs[0].Renewals != 1 || len(recs[0].Attempts) != 1 {
		t.Errorf("unexpected history: %+v", recs)
	}
}

func TestSessionFailureReportsProgressAndFails(t *testing.T) {
	s, v := testSession(t)
	runWithTimeout(t, s, context.Background())
	joined := strings.Join(v.events, ",")
	for _, want := range []string{"probe:DNS", "start:test", "result:"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing progress %q in %s", want, joined)
		}
	}
	if s.captured != "id" {
		t.Error("failed run was not captured")
	}
	s.finish()
	if exitCode != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode)
	}
}

func TestFailureAdvice(t *testing.T) {
	reason, next := failureAdvice([]bypass.Result{{Method: bypass.ChiselTunnel}},
		connectionStatus{State: stateLogin, NextStep: "Open the login page: http://x"}, false, false, false)
	if !strings.Contains(reason, "1 techniques") {
		t.Errorf("reason = %q", reason)
	}
	all := strings.Join(next, "\n")
	for _, want := range []string{"login page", "sudo nowifi", "server create", "history show latest"} {
		if !strings.Contains(all, want) {
			t.Errorf("advice missing %q", want)
		}
	}
}

func TestPromptRequiresExplicitConfirmation(t *testing.T) {
	cases := map[string]int{"": choiceQuit, "\n": choiceQuit, "x\n": choiceQuit, "3\n": choiceQuit, "1\n": choiceRun, "2\n": choiceDiagnose}
	for in, want := range cases {
		withInput(t, in)
		if got := promptBypassChoice(); got != want {
			t.Errorf("input %q = %d, want %d", in, got, want)
		}
	}
}

func TestDescribeConnection(t *testing.T) {
	cases := []struct {
		p      detect.PortalInfo
		online bool
		want   string
	}{
		{detect.PortalInfo{IsCaptive: true}, true, stateOnline},
		{detect.PortalInfo{IsCaptive: true, NoResponse: true, Type: detect.PortalFirewall}, false, stateOffline},
		{detect.PortalInfo{IsCaptive: true, NoResponse: true, Type: detect.PortalFirewall, Gateway: "10.0.0.1"}, false, stateBlocked},
		{detect.PortalInfo{IsCaptive: true, Type: detect.PortalHTTPRedirect, PortalURL: "http://login"}, false, stateLogin},
	}
	for _, c := range cases {
		if got := describeConnection(&c.p, c.online); got.State != c.want {
			t.Errorf("state = %s, want %s", got.State, c.want)
		}
	}
}

func TestInvalidServerFlagIsNotSaved(t *testing.T) {
	isolateConfig(t)
	flagInterface = "eth0"
	if err := rootCmd.Flags().Set("tunnel-server", "not a url"); err != nil {
		t.Fatal(err)
	}
	err := validateFlags(rootCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "--tunnel-server") {
		t.Fatalf("err = %v", err)
	}
	config.InvalidateCache()
	cfg, _ := config.Load()
	if cfg.TunnelServer != "" {
		t.Errorf("invalid value was saved: %q", cfg.TunnelServer)
	}
}

func TestBadSavedValueIsNamed(t *testing.T) {
	isolateConfig(t)
	cfg := config.Defaults()
	cfg.ICMPServer = "nonsense"
	cfg.Stealth = false
	if err := config.Save(cfg); err != nil {
		t.Fatal(err)
	}
	flagInterface = "eth0"
	err := validateFlags(rootCmd, nil)
	if err == nil || !strings.Contains(err.Error(), `saved config value "icmp_server"`) || !strings.Contains(err.Error(), "nowifi config unset icmp_server") {
		t.Fatalf("err = %v", err)
	}
	if flagStealth {
		t.Error("saved stealth setting was ignored")
	}
}

func TestResolveInterfaceUsesSavedConfig(t *testing.T) {
	isolateConfig(t)
	origD, origE := detectInterface, interfaceExists
	defer func() { detectInterface, interfaceExists = origD, origE }()
	detectInterface = func() string { return "wlan9" }
	interfaceExists = func(n string) bool { return n == "wlan1" }

	if err := resolveInterface(rootCmd); err != nil || flagInterface != "wlan9" {
		t.Fatalf("detected %q, %v", flagInterface, err)
	}
	cfg := config.Defaults()
	cfg.Interface = "wlan1"
	_ = config.Save(cfg)
	flagInterface = ""
	if err := resolveInterface(rootCmd); err != nil || flagInterface != "wlan1" {
		t.Fatalf("saved %q, %v", flagInterface, err)
	}
	cfg.Interface = "en0"
	_ = config.Save(cfg)
	flagInterface = ""
	if err := resolveInterface(rootCmd); err != nil || flagInterface != "wlan9" {
		t.Fatalf("legacy %q, %v", flagInterface, err)
	}
}

func TestDiscoveryRequiresConsent(t *testing.T) {
	isolateConfig(t)
	orig := discoverServers
	defer func() { discoverServers = orig }()
	discoverServers = func(time.Duration) ([]tunnel.DiscoveredServer, error) {
		return []tunnel.DiscoveredServer{{Mode: "h2", URL: "https://192.0.2.1:443"}}, nil
	}
	rootCmd.SetErr(io.Discard)
	defer rootCmd.SetErr(nil)

	withInput(t, "n\n")
	autoDiscoverServers(rootCmd)
	if flagH2Proxy != "" {
		t.Fatal("discovered server was used without consent")
	}
	withInput(t, "y\n")
	autoDiscoverServers(rootCmd)
	if flagH2Proxy != "https://192.0.2.1:443" {
		t.Errorf("flagH2Proxy = %q", flagH2Proxy)
	}
	saveConfigFromFlags(rootCmd)
	config.InvalidateCache()
	if cfg, _ := config.Load(); cfg.H2Proxy != "" {
		t.Error("discovered server was saved")
	}
}

func TestHelpIsGrouped(t *testing.T) {
	if strings.Contains(rootCmd.Long, "IPv6") {
		t.Error("root help still lists every technique")
	}
	for _, c := range rootCmd.Commands() {
		if c.Name() == "help" || c.Name() == "completion" {
			continue
		}
		if c.GroupID == "" {
			t.Errorf("%s has no help group", c.Name())
		}
	}
	if !rootCmd.Flags().Lookup("grpc-server").Hidden {
		t.Error("advanced server flags should be hidden")
	}
	var buf bytes.Buffer
	techniquesCmd.SetOut(&buf)
	techniquesCmd.Run(techniquesCmd, nil)
	if !strings.Contains(buf.String(), "opt-in") || !strings.Contains(buf.String(), "finding only") {
		t.Error("techniques output lacks labels")
	}
}

func TestDiagnoseFormatValidatedEarly(t *testing.T) {
	defer func() { diagnoseReportFormat, diagnoseOutput, diagnoseJSON = "terminal", "", false }()
	diagnoseReportFormat = "xml"
	if err := runDiagnose(diagnoseCmd, nil); err == nil {
		t.Error("unknown format accepted")
	}
	diagnoseReportFormat, diagnoseJSON = "terminal", true
	if f, err := diagnoseFormat(); err != nil || f != "json" {
		t.Errorf("format = %q, %v", f, err)
	}
}

func TestBuildDiagnosisListsFindings(t *testing.T) {
	p := &probe.ProbeResults{}
	p.DNS.IsOpen = true
	portal := &detect.PortalInfo{IsCaptive: true, Type: detect.PortalHTTPRedirect}
	d := buildDiagnosis(describeConnection(portal, false), p, portal, &bypass.Config{})
	if len(d.Findings) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range d.Findings {
		if f.Severity == "" {
			t.Errorf("%s has no severity", f.Technique)
		}
	}
	if d := buildDiagnosis(describeConnection(portal, true), p, portal, nil); len(d.Findings) != 0 {
		t.Error("online network should have no findings")
	}
}

func TestDoctorOnlyRequiredChecksFail(t *testing.T) {
	if !requiredChecksOK([]doctorCheck{{Name: "tool", OK: false}, {Name: "os", OK: true, Required: true}}) {
		t.Error("optional check failed the report")
	}
	if requiredChecksOK([]doctorCheck{{Name: "os", OK: false, Required: true}}) {
		t.Error("required failure was ignored")
	}
}

func TestSetupSavesAnswers(t *testing.T) {
	isolateConfig(t)
	withInput(t, "\nn\nhttps://tunnel.example.com\nn\n")
	cfg, _ := config.Load()
	a := askSetup("wlan0", cfg, []string{"chisel"})
	if err := saveSetup(cfg, a); err != nil {
		t.Fatal(err)
	}
	config.InvalidateCache()
	got, _ := config.Load()
	if got.Interface != "wlan0" || got.TunnelServer != "https://tunnel.example.com" {
		t.Errorf("saved %+v", got)
	}
	if a.Download || a.Telemetry {
		t.Error("declined options were enabled")
	}
}

func TestCrackRequiresTarget(t *testing.T) {
	isolateConfig(t)
	crackTarget, crackScanOnly = "", false
	runCrack(crackCmd, nil)
	if exitCode != 1 {
		t.Errorf("exitCode = %d, want 1", exitCode)
	}
}

func TestTUIShowsProgressAndQuits(t *testing.T) {
	var m tea.Model = newTuiModel()
	m, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 50})
	m, _ = m.Update(probeStartMsg{name: "DNS"})
	if !strings.Contains(m.View(), "probing DNS") {
		t.Error("probe progress not shown")
	}
	m, _ = m.Update(bypassStartMsg{technique: "[1/35] test"})
	m, _ = m.Update(statusMsg{text: "working"})
	view := m.View()
	if !strings.Contains(view, "[1/35] test") || !strings.Contains(view, "Ctrl+C to stop") {
		t.Error("technique progress or footer missing")
	}
	m, _ = m.Update(sessionUpMsg{method: "chisel", details: []string{"Local SOCKS5 proxy: 127.0.0.1:1080"}})
	if !strings.Contains(m.View(), "127.0.0.1:1080") {
		t.Error("session details missing")
	}
	if _, cmd := m.Update(doneMsg{}); cmd == nil {
		t.Error("done did not quit")
	}
}
