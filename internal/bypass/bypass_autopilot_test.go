// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/techniques"
	"github.com/MikkoParkkola/nowifi/internal/telemetry"
)

func TestAutopilotSelectionRequiresVictimSafetyAndEndpoint(t *testing.T) {
	probes := &ProbeResults{}
	config := &Config{Autopilot: true}
	runners := selectAutopilotRunners(orderedTechniqueRunnersFor(config), config, probes)
	for _, runner := range runners {
		if runner.info.ID == techniques.MACClone || runner.info.ID == techniques.MACCloneIdle {
			t.Fatalf("disruptive technique %s selected without consent", runner.info.ID)
		}
		if runner.info.ID == techniques.SSHDynamicForward || runner.info.ID == techniques.UpstreamProxy {
			t.Fatalf("unconfigured endpoint technique %s selected", runner.info.ID)
		}
	}
}

func TestAutopilotPlacesPortalCompletionBeforeTransports(t *testing.T) {
	probes := &ProbeResults{OpenPorts: []PortResult{{Port: 443, IsOpen: true}}}
	config := &Config{
		Autopilot:    true,
		PortalURL:    "http://portal.invalid/",
		SSHServer:    "ssh://user@example.com",
		TunnelServer: "https://tunnel.example.com",
	}
	runners := selectAutopilotRunners(orderedTechniqueRunnersFor(config), config, probes)
	if len(runners) == 0 || runners[0].info.ID != techniques.AutoPortalLogin {
		t.Fatalf("first selected technique = %#v, want automatic portal completion", runners)
	}
}

func TestAutopilotApprovalHappensBeforeActiveAttempt(t *testing.T) {
	config := &Config{
		Autopilot:        true,
		ApprovalRequired: true,
		PortalURL:        "http://127.0.0.1:1/",
		Approve: func(info techniques.BypassTechniqueInfo) bool {
			return false
		},
	}
	results := RunBypasses(&ProbeResults{}, config, &mockPlatform{})
	if len(results) == 0 {
		t.Fatal("expected an explicit skipped result")
	}
	for _, result := range results {
		if result.Success || !strings.Contains(result.Details, "not approved") {
			t.Fatalf("unapproved technique executed: %#v", result)
		}
	}
}

func TestAutopilotRankingsBiasBounded(t *testing.T) {
	plain := &Config{Autopilot: true}
	ranked := &Config{
		Autopilot: true,
		Rankings: &telemetry.Rankings{
			Version:  1,
			Order:    []string{string(techniques.WARPTunnel)},
			WinRates: map[string]float64{string(techniques.WARPTunnel): 1.0},
		},
	}

	without := autopilotPriority(techniques.WARPTunnel, plain)
	with := autopilotPriority(techniques.WARPTunnel, ranked)
	if with >= without {
		t.Fatalf("high win-rate technique not favored: with=%d without=%d", with, without)
	}
	if delta := without - with; delta > maxRankingsBonus {
		t.Fatalf("bonus %d exceeds bound %d", delta, maxRankingsBonus)
	}

	// A zero win rate must rank exactly like no rankings data.
	low := &Config{
		Autopilot: true,
		Rankings: &telemetry.Rankings{
			Version:  1,
			Order:    []string{string(techniques.WARPTunnel)},
			WinRates: map[string]float64{string(techniques.WARPTunnel): 0.0},
		},
	}
	if autopilotPriority(techniques.WARPTunnel, low) != without {
		t.Error("zero win rate must not change priority vs no rankings")
	}

	// Unknown techniques are untouched.
	if autopilotPriority(techniques.ChiselTunnel, ranked) != autopilotPriority(techniques.ChiselTunnel, plain) {
		t.Error("technique absent from rankings must not be biased")
	}
}
