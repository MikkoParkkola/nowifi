// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package techniques

// AffectsOthers reports whether a technique uses another device's session or
// the network operator's administration. These are off unless enabled.
func AffectsOthers(id ID) bool {
	switch id {
	case MACCloneIdle, MACClone, SessionReplay, PortalCreds:
		return true
	}
	return false
}

// ObservationOnly reports whether a technique only observes a condition and
// does not carry the user's traffic.
func ObservationOnly(id ID) bool {
	switch id {
	case IPv6Bypass, HTTPConnect, WhitelistDomain, SessionReplay, PortalCreds,
		CFWorkers, DoHTunnel, CAPPORTExtend, DoQTunnel, SecondaryIfaceBypass:
		return true
	}
	return false
}

// Labels describes what a technique does and what it needs.
func Labels(info BypassTechniqueInfo) []string {
	var labels []string
	if ObservationOnly(info.ID) {
		labels = append(labels, "finding only")
	}
	if info.RequiresServer {
		labels = append(labels, "needs server")
	}
	if AffectsOthers(info.ID) {
		labels = append(labels, "opt-in")
	}
	return labels
}
