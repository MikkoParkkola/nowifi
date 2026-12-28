// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package probe

import (
	"context"
	"sync"
	"time"
)

const (
	defaultProbeTimeout  = 2 * time.Minute
	defaultProbeParallel = 4
	maxProbeParallel     = 16
)

// ProbeOptions controls a full pre-authentication probe run.
type ProbeOptions struct {
	Interface      string
	Stealth        bool
	TunnelServerIP string
	Timeout        time.Duration
	Parallel       int
	UseCache       bool
}

type probeGroup struct {
	run func(context.Context)
}

// ProbeAll runs all probes to enumerate what is open pre-authentication.
//
// In stealth mode, probe groups run sequentially with randomized jitter between
// them. In fast mode, independent groups run concurrently with bounded
// parallelism.
func ProbeAll(iface string, stealth bool, tunnelServerIP string) *ProbeResults {
	return ProbeAllWithOptions(context.Background(), ProbeOptions{
		Interface:      iface,
		Stealth:        stealth,
		TunnelServerIP: tunnelServerIP,
	})
}

// ProbeAllWithOptions runs all probes with cancellation, bounded parallelism,
// and an optional short-lived local cache. If ctx is canceled, the returned
// results contain the groups completed so far and are not cached.
func ProbeAllWithOptions(ctx context.Context, options ProbeOptions) *ProbeResults {
	if options.UseCache {
		if cached, ok := loadProbeCache(options); ok {
			return cached
		}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	results := &ProbeResults{
		QUIC: PortProbeResult{Port: 443, Protocol: "udp", Service: "QUIC/HTTP3"},
		NTP:  PortProbeResult{Port: 123, Protocol: "udp", Service: "NTP"},
		DoH:  PortProbeResult{Port: 443, Protocol: "doh", Service: "DNS-over-HTTPS"},
	}
	groups := probeGroups(results, options)
	runProbeGroups(ctx, options, groups)

	if options.UseCache && ctx.Err() == nil {
		storeProbeCache(options, results)
	}
	return results
}

func probeGroups(results *ProbeResults, options ProbeOptions) []probeGroup {
	groups := []probeGroup{
		{run: func(ctx context.Context) { results.DNS = probeDNS(ctx, options.Stealth) }},
		{run: func(ctx context.Context) { results.ICMP = probeICMP(ctx, options.Stealth) }},
		{run: func(ctx context.Context) { results.IPv6 = probeIPv6(ctx, options.Interface) }},
		{run: func(ctx context.Context) {
			results.Cloudflare = probeHTTPS(ctx, "https://1.1.1.1", "Cloudflare")
		}},
		{run: func(ctx context.Context) { results.Whitelists = probeWhitelists(ctx, options.Stealth) }},
		{run: func(ctx context.Context) { results.OpenPorts = probePorts(ctx, "1.1.1.1", options.Stealth) }},
		{run: func(ctx context.Context) { results.QUIC = probeQUIC(ctx, "1.1.1.1", options.Stealth) }},
		{run: func(ctx context.Context) { results.NTP = probeNTP(ctx, options.Stealth) }},
		{run: func(ctx context.Context) { results.DoH = probeDoH(ctx, options.Stealth) }},
	}
	if options.TunnelServerIP != "" {
		groups = append(groups, probeGroup{run: func(ctx context.Context) {
			results.TunnelServerPorts = probeTunnelServer(ctx, options.TunnelServerIP, options.Stealth)
		}})
	}
	return groups
}

func runProbeGroups(ctx context.Context, options ProbeOptions, groups []probeGroup) {
	if options.Stealth {
		for i, group := range groups {
			if ctx.Err() != nil {
				return
			}
			group.run(ctx)
			if i+1 < len(groups) {
				stealthSleepContext(ctx, true, 300, 800)
			}
		}
		return
	}

	parallel := options.Parallel
	if parallel <= 0 {
		parallel = defaultProbeParallel
	}
	if parallel > maxProbeParallel {
		parallel = maxProbeParallel
	}
	if parallel > len(groups) {
		parallel = len(groups)
	}
	if parallel == 0 {
		return
	}

	jobs := make(chan probeGroup)
	var workers sync.WaitGroup
	workers.Add(parallel)
	for range parallel {
		go func() {
			defer workers.Done()
			for group := range jobs {
				if ctx.Err() == nil {
					group.run(ctx)
				}
			}
		}()
	}
	for _, group := range groups {
		jobs <- group
	}
	close(jobs)
	workers.Wait()
}
