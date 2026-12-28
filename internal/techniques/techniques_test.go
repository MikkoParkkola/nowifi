// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package techniques

import "testing"

func TestBypassTechniqueInfosAreOrderedAndUnique(t *testing.T) {
	infos := BypassTechniqueInfos()
	if len(infos) != 39 {
		t.Fatalf("BypassTechniqueInfos() length = %d, want 39", len(infos))
	}

	seen := make(map[ID]bool, len(infos))
	for i, info := range infos {
		wantNumber := i + 1
		if info.Number != wantNumber {
			t.Fatalf("infos[%d].Number = %d, want %d", i, info.Number, wantNumber)
		}
		if info.ID == "" {
			t.Fatalf("infos[%d].ID is empty", i)
		}
		if seen[info.ID] {
			t.Fatalf("duplicate technique ID %q", info.ID)
		}
		seen[info.ID] = true
		if info.Name == "" || info.HelpName == "" {
			t.Fatalf("infos[%d] missing display names: %+v", i, info)
		}
		if info.VictimImpact == "" || info.DetectionRisk == "" {
			t.Fatalf("infos[%d] missing safety classifications: %+v", i, info)
		}
	}
}

func TestSafeForAutopilot(t *testing.T) {
	tests := []struct {
		name            string
		impact          VictimImpact
		allowDisruption bool
		want            bool
	}{
		{name: "none", impact: VictimImpactNone, want: true},
		{name: "shared session", impact: VictimImpactSharedSessionNoDisconnect, want: true},
		{name: "shared quota", impact: VictimImpactSharedQuota},
		{name: "collision guarded", impact: VictimImpactCollisionRisk},
		{name: "collision allowed", impact: VictimImpactCollisionRisk, allowDisruption: true, want: true},
		{name: "disruptive guarded", impact: VictimImpactDisruptive},
		{name: "disruptive allowed", impact: VictimImpactDisruptive, allowDisruption: true, want: true},
		{name: "unknown guarded", impact: VictimImpactUnknown, allowDisruption: true},
		{name: "unspecified", impact: "", allowDisruption: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := BypassTechniqueInfo{VictimImpact: tt.impact}
			if got := SafeForAutopilot(info, tt.allowDisruption); got != tt.want {
				t.Fatalf("SafeForAutopilot(%q, %t) = %t, want %t", tt.impact, tt.allowDisruption, got, tt.want)
			}
		})
	}

	for _, id := range []ID{MACCloneIdle, MACClone, MACRotate, DHCPRotate} {
		info, ok := BypassTechniqueInfoByID(id)
		if !ok {
			t.Fatalf("missing technique %q", id)
		}
		if SafeForAutopilot(info, false) {
			t.Errorf("technique %q must not be selected without disruption consent", id)
		}
		if !SafeForAutopilot(info, true) {
			t.Errorf("technique %q should be selectable with disruption consent", id)
		}
	}
}

func TestServerRequirementSplitMatchesCurrentTechniqueContract(t *testing.T) {
	serverless := ServerlessBypassTechniqueInfos()
	serverRequired := ServerRequiredBypassTechniqueInfos()

	if len(serverless) != 18 {
		t.Fatalf("len(ServerlessBypassTechniqueInfos()) = %d, want 18", len(serverless))
	}
	if len(serverRequired) != 21 {
		t.Fatalf("len(ServerRequiredBypassTechniqueInfos()) = %d, want 21", len(serverRequired))
	}

	foundWhitelist := false
	for _, info := range serverRequired {
		if info.ID == WhitelistDomain {
			foundWhitelist = true
			break
		}
	}
	if !foundWhitelist {
		t.Fatal("WhitelistDomain should be classified as server-required")
	}
}

func TestCountFeasibleBypassTechniquesMatchesCurrentRules(t *testing.T) {
	allOpen := BypassTechniqueSignals{
		PortalDetected:            true,
		IPv6Open:                  true,
		DNSOpen:                   true,
		ICMPOpen:                  true,
		CloudflareOpen:            true,
		QUICOpen:                  true,
		NTPOpen:                   true,
		DoHOpen:                   true,
		WhitelistReachable:        true,
		HTTP443Open:               true,
		HTTP8080Open:              true,
		MASQUEServerConfigured:    true,
		WTServerConfigured:        true,
		H2ProxyConfigured:         true,
		SSEServerConfigured:       true,
		GRPCServerConfigured:      true,
		ConnectIPServerConfigured: true,
		SSHServerConfigured:       true,
		UpstreamProxyConfigured:   true,
	}
	if got := CountFeasibleBypassTechniques(allOpen); got != 32 {
		t.Fatalf("CountFeasibleBypassTechniques(allOpen) = %d, want 32", got)
	}

	captiveOnly := BypassTechniqueSignals{PortalDetected: true}
	if got := CountFeasibleBypassTechniques(captiveOnly); got != 10 {
		t.Fatalf("CountFeasibleBypassTechniques(captiveOnly) = %d, want 10", got)
	}

	allClosed := BypassTechniqueSignals{}
	if got := CountFeasibleBypassTechniques(allClosed); got != 4 {
		t.Fatalf("CountFeasibleBypassTechniques(allClosed) = %d, want 4", got)
	}
}

func TestBypassTechniqueResultMetadataCoverage(t *testing.T) {
	for _, info := range BypassTechniqueInfos() {
		success, hasSuccess := SuccessResultMetadataByID(info.ID)
		finding, hasFinding := FindingResultMetadataByID(info.ID)
		if !hasSuccess && !hasFinding {
			t.Fatalf("technique %q is missing canonical result metadata", info.ID)
		}
		if hasSuccess {
			if success.Severity == "" {
				t.Fatalf("technique %q success metadata missing severity", info.ID)
			}
			if success.Impact == "" {
				t.Fatalf("technique %q success metadata missing impact", info.ID)
			}
			if success.Remediation == "" {
				t.Fatalf("technique %q success metadata missing remediation", info.ID)
			}
		}
		if hasFinding {
			if finding.Severity == "" {
				t.Fatalf("technique %q finding metadata missing severity", info.ID)
			}
			if finding.Remediation == "" {
				t.Fatalf("technique %q finding metadata missing remediation", info.ID)
			}
		}
	}
}
