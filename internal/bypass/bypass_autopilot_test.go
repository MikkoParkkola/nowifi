// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/techniques"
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
