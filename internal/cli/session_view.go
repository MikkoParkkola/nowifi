// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	tea "github.com/charmbracelet/bubbletea"
)

// plainView prints progress line by line.
type plainView struct{}

func (v *plainView) say(format string, args ...any) {
	if !flagQuiet {
		fmt.Printf("  "+format+"\n", args...)
	}
}

func (v *plainView) status(text string) { v.say("%s", text) }

func (v *plainView) probe(name string, done, open bool) {
	if done {
		v.say("  %-10s %s", name, openLabel(open))
	}
}

func (v *plainView) network(string, int, int) {}

func (v *plainView) techniqueStart(name string, index, total int) {
	v.say("[%d/%d] %s", index, total, name)
}

func (v *plainView) techniqueResult(r bypass.Result) {
	switch {
	case r.Success:
		v.say("  %s %s", green("worked:"), r.Details)
	case r.Finding:
		v.say("  %s %s", yellow("finding:"), r.Details)
	case strings.HasPrefix(r.Details, "Skipped:"):
		if flagVerbose {
			v.say("%s: %s", r.Method, r.Details)
		}
	case flagVerbose:
		v.say("  %s %s", dim("no:"), r.Details)
	}
}

func (v *plainView) connected(method string, proxyPort int, stealth bool) {
	fmt.Printf("  %s via %s. Traffic was verified. Press Ctrl+C to disconnect.\n", green("Connected"), method)
	for _, line := range sessionDetails(proxyPort, stealth) {
		fmt.Printf("  %s\n", line)
	}
}

func (v *plainView) tick(uptime time.Duration, _ int) {
	if flagVerbose && uptime > 0 && uptime%time.Minute == 0 {
		v.say("Connected for %s", uptime)
	}
}

func (v *plainView) dropped() { fmt.Printf("  %s\n", red("Connection dropped.")) }

// sessionDetails describes how traffic is routed and what was changed.
func sessionDetails(proxyPort int, stealth bool) []string {
	var lines []string
	if proxyPort > 0 {
		lines = append(lines, fmt.Sprintf("Local SOCKS5 proxy: 127.0.0.1:%d", proxyPort))
		if h := platform.ProxyHint(proxyPort); h != "" {
			lines = append(lines, h)
		} else {
			lines = append(lines, "The system proxy now points there and is restored on exit.")
		}
	}
	if stealth {
		lines = append(lines, "TTL and firewall rules were adjusted and are restored on exit.")
	}
	return lines
}

// tuiView forwards progress to the full-screen view.
type tuiView struct{ p *tea.Program }

func (v *tuiView) status(text string) { v.p.Send(statusMsg{text: text}) }

func (v *tuiView) probe(name string, done, open bool) {
	if !done {
		v.p.Send(probeStartMsg{name: name})
		return
	}
	v.p.Send(probeMsg{name: name, open: open})
}

func (v *tuiView) network(gateway string, clients, rtt int) {
	v.p.Send(networkMsg{gateway: gateway, clients: clients, rttMs: rtt})
}

func (v *tuiView) techniqueStart(name string, index, total int) {
	v.p.Send(bypassStartMsg{technique: fmt.Sprintf("[%d/%d] %s", index, total, name)})
}

func (v *tuiView) techniqueResult(r bypass.Result) {
	if strings.HasPrefix(r.Details, "Skipped:") {
		return
	}
	v.p.Send(bypassResultMsg{technique: string(r.Method), success: r.Success, finding: r.Finding, detail: r.Details})
}

func (v *tuiView) connected(method string, proxyPort int, stealth bool) {
	v.p.Send(sessionUpMsg{method: method, details: sessionDetails(proxyPort, stealth)})
	v.p.Send(statusMsg{text: "Connected. Traffic was verified."})
}

func (v *tuiView) tick(uptime time.Duration, renewals int) {
	v.p.Send(sessionTickMsg{uptime: uptime, renewals: renewals})
}

func (v *tuiView) dropped() { v.p.Send(sessionDownMsg{}) }
