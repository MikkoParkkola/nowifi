// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package probe

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunProbeGroupsParallelBound(t *testing.T) {
	const (
		workers    = 2
		groupCount = 8
	)
	started := make(chan struct{}, groupCount)
	release := make(chan struct{})
	done := make(chan struct{})
	var active atomic.Int32
	var maximum atomic.Int32

	groups := make([]probeGroup, groupCount)
	for i := range groups {
		groups[i].run = func(context.Context) {
			current := active.Add(1)
			for {
				observed := maximum.Load()
				if current <= observed || maximum.CompareAndSwap(observed, current) {
					break
				}
			}
			started <- struct{}{}
			<-release
			active.Add(-1)
		}
	}
	go func() {
		runProbeGroups(context.Background(), ProbeOptions{Parallel: workers}, groups)
		close(done)
	}()

	for range workers {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("workers did not start")
		}
	}
	select {
	case <-started:
		t.Fatal("more groups started than the configured worker count")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("probe groups did not finish")
	}
	if got := maximum.Load(); got != workers {
		t.Fatalf("maximum concurrent groups = %d, want %d", got, workers)
	}
}

func TestRunProbeGroupsStealthSequential(t *testing.T) {
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondStarted := make(chan struct{})
	done := make(chan struct{})
	groups := []probeGroup{
		{run: func(context.Context) {
			close(firstStarted)
			<-releaseFirst
		}},
		{run: func(context.Context) { close(secondStarted) }},
	}
	go func() {
		runProbeGroups(context.Background(), ProbeOptions{Stealth: true}, groups)
		close(done)
	}()
	select {
	case <-firstStarted:
	case <-time.After(time.Second):
		t.Fatal("first stealth group did not start")
	}
	select {
	case <-secondStarted:
		t.Fatal("second stealth group started concurrently")
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseFirst)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sequential stealth groups did not finish")
	}
}

func TestRunProbeGroupsCancellation(t *testing.T) {
	const workers = 3
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, workers)
	done := make(chan struct{})
	groups := make([]probeGroup, 8)
	for i := range groups {
		groups[i].run = func(ctx context.Context) {
			started <- struct{}{}
			<-ctx.Done()
		}
	}
	go func() {
		runProbeGroups(ctx, ProbeOptions{Parallel: workers}, groups)
		close(done)
	}()
	for range workers {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("workers did not start")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not stop probe groups")
	}
	if len(started) != 0 {
		t.Fatal("additional groups started after cancellation")
	}
}

func TestStealthSleepContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	stealthSleepContext(ctx, true, 300, 800)
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("canceled stealth sleep took %s", elapsed)
	}
}

func useTestProbeCache(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	original := probeCacheDirectory
	probeCacheDirectory = func() string { return dir }
	t.Cleanup(func() { probeCacheDirectory = original })
	return dir
}

func completedProbeResults() *ProbeResults {
	return &ProbeResults{
		DNS:  DnsProbeResult{IsOpen: true, Details: "cache-test-result"},
		QUIC: PortProbeResult{Port: 443, Protocol: "udp", Service: "QUIC/HTTP3"},
		NTP:  PortProbeResult{Port: 123, Protocol: "udp", Service: "NTP"},
		DoH:  PortProbeResult{Port: 443, Protocol: "doh", Service: "DNS-over-HTTPS"},
	}
}

func TestProbeCacheHitMissAndOptionsSeparation(t *testing.T) {
	dir := useTestProbeCache(t)
	base := ProbeOptions{
		Interface:      "private-interface-name",
		Stealth:        false,
		TunnelServerIP: "192.0.2.44",
		Timeout:        time.Minute,
		Parallel:       3,
		UseCache:       true,
	}
	storeProbeCache(base, completedProbeResults())

	cached, ok := loadProbeCache(base)
	if !ok || cached.DNS.Details != "cache-test-result" {
		t.Fatal("completed cache entry was not reused")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := ProbeAllWithOptions(ctx, base); got.DNS.Details != "cache-test-result" {
		t.Fatal("public probe entry point did not return the cache hit")
	}

	variations := []ProbeOptions{
		func() ProbeOptions { o := base; o.Interface = "different"; return o }(),
		func() ProbeOptions { o := base; o.Stealth = true; return o }(),
		func() ProbeOptions { o := base; o.TunnelServerIP = "192.0.2.45"; return o }(),
		func() ProbeOptions { o := base; o.Timeout++; return o }(),
		func() ProbeOptions { o := base; o.Parallel++; return o }(),
	}
	for i, options := range variations {
		if _, ok := loadProbeCache(options); ok {
			t.Errorf("cache variation %d reused results for different options", i)
		}
		if got := ProbeAllWithOptions(ctx, options); got.DNS.Details == "cache-test-result" {
			t.Errorf("public cache variation %d reused results for different options", i)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("cache files = %d, err = %v", len(entries), err)
	}
	if strings.Contains(entries[0].Name(), base.Interface) || strings.Contains(entries[0].Name(), base.TunnelServerIP) {
		t.Fatal("cache filename contains raw identifying data")
	}
	contents, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), base.Interface) || strings.Contains(string(contents), base.TunnelServerIP) {
		t.Fatal("cache contains raw interface or tunnel endpoint")
	}
	if got := ProbeAllWithOptions(ctx, base); got.DNS.Details != "cache-test-result" {
		t.Fatal("cache hit changed after validation")
	}
}

func TestProbeCacheRejectsStaleCorruptAndPartialEntries(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(*testing.T, string, probeCacheEntry)
	}{
		{
			name: "stale",
			prepare: func(t *testing.T, path string, entry probeCacheEntry) {
				entry.CreatedAt = time.Now().Add(-probeCacheTTL - time.Second)
				entry.Checksum = probeCacheChecksum(entry)
				writeProbeCacheEntryForTest(t, path, entry)
			},
		},
		{
			name: "incomplete",
			prepare: func(t *testing.T, path string, entry probeCacheEntry) {
				entry.Complete = false
				entry.Checksum = probeCacheChecksum(entry)
				writeProbeCacheEntryForTest(t, path, entry)
			},
		},
		{
			name: "tampered",
			prepare: func(t *testing.T, path string, entry probeCacheEntry) {
				entry.Results.DNS.Details = "tampered"
				writeProbeCacheEntryForTest(t, path, entry)
			},
		},
		{
			name: "corrupt JSON",
			prepare: func(t *testing.T, path string, _ probeCacheEntry) {
				if err := os.WriteFile(path, []byte(`{"version":1,"results":`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "partial entry",
			prepare: func(t *testing.T, path string, _ probeCacheEntry) {
				if err := os.WriteFile(path, []byte(`{"version":1,"complete":true}`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := useTestProbeCache(t)
			options := ProbeOptions{Interface: "iface", Timeout: time.Minute, Parallel: 2}
			storeProbeCache(options, completedProbeResults())
			path := filepath.Join(dir, probeCacheKey(options)+".json")
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var entry probeCacheEntry
			if err := json.Unmarshal(contents, &entry); err != nil {
				t.Fatal(err)
			}
			test.prepare(t, path, entry)
			if _, ok := loadProbeCache(options); ok {
				t.Fatal("invalid cache entry was accepted")
			}
		})
	}
}

func writeProbeCacheEntryForTest(t *testing.T, path string, entry probeCacheEntry) {
	t.Helper()
	contents, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCanceledProbeRunIsNotCached(t *testing.T) {
	dir := useTestProbeCache(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ProbeAllWithOptions(ctx, ProbeOptions{Interface: "iface", UseCache: true})
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("canceled run wrote %d cache entries", len(entries))
	}
}

func TestProbeCacheConcurrentAccess(t *testing.T) {
	useTestProbeCache(t)
	options := ProbeOptions{Interface: "iface", Timeout: time.Minute, Parallel: 2}
	storeProbeCache(options, completedProbeResults())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				storeProbeCache(options, completedProbeResults())
				if cached, ok := loadProbeCache(options); !ok || cached.DNS.Details != "cache-test-result" {
					t.Error("concurrent cache access returned an invalid entry")
					return
				}
			}
		}()
	}
	wg.Wait()
}
