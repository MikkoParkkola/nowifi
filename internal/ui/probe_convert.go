// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"fmt"

	"github.com/MikkoParkkola/nowifi/internal/bypass"
	"github.com/MikkoParkkola/nowifi/internal/probe"
)

func convertProbeResults(raw *probe.ProbeResults) *bypass.ProbeResults {
	results := &bypass.ProbeResults{
		DNS:        bypass.ProbeResult{IsOpen: raw.DNS.IsOpen, Details: raw.DNS.Details},
		ICMP:       bypass.ProbeResult{IsOpen: raw.ICMP.IsOpen, Details: raw.ICMP.Details},
		IPv6:       bypass.ProbeResult{IsOpen: raw.IPv6.IsOpen, Details: raw.IPv6.Details},
		Cloudflare: bypass.ProbeResult{IsOpen: raw.Cloudflare.IsOpen, Details: raw.Cloudflare.Details},
		QUIC:       bypass.ProbeResult{IsOpen: raw.QUIC.IsOpen, Details: raw.QUIC.Details},
		NTP:        bypass.ProbeResult{IsOpen: raw.NTP.IsOpen, Details: raw.NTP.Details},
		DoH:        bypass.ProbeResult{IsOpen: raw.DoH.IsOpen, Details: raw.DoH.Details},
	}
	for _, item := range raw.Whitelists {
		results.Whitelists = append(results.Whitelists, bypass.WhitelistResult{Domain: item.Domain, IsOpen: item.IsOpen, Details: item.Details})
	}
	convertPorts := func(items []probe.PortProbeResult) []bypass.PortResult {
		ports := make([]bypass.PortResult, 0, len(items))
		for _, item := range items {
			ports = append(ports, bypass.PortResult{Port: item.Port, Service: item.Service, IsOpen: item.IsOpen})
		}
		return ports
	}
	results.OpenPorts = convertPorts(raw.OpenPorts)
	results.TunnelServerPorts = convertPorts(raw.TunnelServerPorts)
	return results
}

func publishProbeResults(raw *probe.ProbeResults) {
	setProbeStatus("dns", probeOpenLabel(raw.DNS.IsOpen), raw.DNS.Details)
	setProbeStatus("icmp", probeOpenLabel(raw.ICMP.IsOpen), raw.ICMP.Details)
	setProbeStatus("ipv6", probeOpenLabel(raw.IPv6.IsOpen), raw.IPv6.Details)
	setProbeStatus("cloudflare", probeOpenLabel(raw.Cloudflare.IsOpen), raw.Cloudflare.Details)
	setProbeStatus("quic", probeOpenLabel(raw.QUIC.IsOpen), raw.QUIC.Details)
	setProbeStatus("ntp", probeOpenLabel(raw.NTP.IsOpen), raw.NTP.Details)
	setProbeStatus("doh", probeOpenLabel(raw.DoH.IsOpen), raw.DoH.Details)
	openWhitelists := 0
	for _, item := range raw.Whitelists {
		if item.IsOpen {
			openWhitelists++
		}
	}
	setProbeStatus("whitelists", probeOpenLabel(openWhitelists > 0), fmt.Sprintf("%d/%d accessible", openWhitelists, len(raw.Whitelists)))
	openPorts := make(map[int]bool)
	for _, item := range raw.OpenPorts {
		if item.IsOpen {
			openPorts[item.Port] = true
		}
	}
	state.mu.Lock()
	state.OpenPorts = openPorts
	state.mu.Unlock()
	setProbeStatus("ports", probeOpenLabel(len(openPorts) > 0), fmt.Sprintf("%d open", len(openPorts)))
	setProbeStatus("tunnel_server", probeOpenLabel(len(raw.TunnelServerPorts) > 0), fmt.Sprintf("%d responses", len(raw.TunnelServerPorts)))
}

func probeOpenLabel(open bool) string {
	if open {
		return "open"
	}
	return "closed"
}
