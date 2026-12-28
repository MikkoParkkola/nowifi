// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

const sampleRankingsJSON = `{
  "version": 1767000000,
  "order": ["warp_tunnel", "portal_relay"],
  "win_rates": {"warp_tunnel": 0.83, "portal_relay": 0.41},
  "updated": "2026-12-28T03:17:00.000Z"
}`

// enableTelemetryAt opts in and points the endpoint at srv.
func enableTelemetryAt(t *testing.T, srvURL string) {
	t.Helper()
	if err := SaveConfig(Config{Enabled: true, Endpoint: srvURL}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
}

func TestFetchRankings_ParsesSchema(t *testing.T) {
	withTempHome(t)
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		if r.URL.Path != "/rankings" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(sampleRankingsJSON))
	}))
	defer srv.Close()
	enableTelemetryAt(t, srv.URL)

	r, ok := FetchRankings(context.Background())
	if !ok {
		t.Fatal("FetchRankings returned ok=false for a valid payload")
	}
	if r.Version != 1767000000 {
		t.Errorf("Version = %d, want 1767000000", r.Version)
	}
	if len(r.Order) != 2 || r.Order[0] != "warp_tunnel" || r.Order[1] != "portal_relay" {
		t.Errorf("Order = %v, want [warp_tunnel portal_relay]", r.Order)
	}
	if r.WinRates["warp_tunnel"] != 0.83 || r.WinRates["portal_relay"] != 0.41 {
		t.Errorf("WinRates = %v", r.WinRates)
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("server hits = %d, want 1", hits)
	}

	// Fresh cache: no second network hit.
	if _, ok := FetchRankings(context.Background()); !ok {
		t.Error("second fetch should be served from cache")
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Errorf("fresh cache must not hit the network, hits = %d", hits)
	}
}

func TestFetchRankings_CacheFreshness(t *testing.T) {
	withTempHome(t)
	enableTelemetryAt(t, "http://127.0.0.1:1") // unreachable

	// rankingsPath uses ~/.nowifi, so write the cache fixture directly there.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("home: %v", err)
	}
	path := filepath.Join(home, ".nowifi", "telemetry-rankings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(sampleRankingsJSON), 0600); err != nil {
		t.Fatalf("write cache: %v", err)
	}

	// Fresh cache served even when the endpoint is down.
	if r, ok := FetchRankings(context.Background()); !ok || r.Version != 1767000000 {
		t.Errorf("fresh cache not served: ok=%v r=%v", ok, r)
	}

	// Stale cache ignored; fetch fails (endpoint unreachable) => ok=false.
	stale := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(path, stale, stale); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	if _, ok := FetchRankings(context.Background()); ok {
		t.Error("stale cache must not be served after a failed fetch")
	}
}

func TestFetchRankings_DisabledNoNetwork(t *testing.T) {
	withTempHome(t)
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte(sampleRankingsJSON))
	}))
	defer srv.Close()
	// Config exists but is disabled.
	if err := SaveConfig(Config{Enabled: false, Endpoint: srv.URL}); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	if _, ok := FetchRankings(context.Background()); ok {
		t.Error("FetchRankings must return ok=false when telemetry is disabled")
	}
	if atomic.LoadInt64(&hits) != 0 {
		t.Errorf("disabled telemetry must not touch the network, hits = %d", hits)
	}
}
