// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package telemetry

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
)

// Rankings is the community technique ranking served by the telemetry
// worker's /rankings endpoint. Field names match the worker's JSON schema.
type Rankings struct {
	Version  int64              `json:"version"`
	Order    []string           `json:"order"`
	WinRates map[string]float64 `json:"win_rates"`
}

// rankingsFreshness bounds how long a cached rankings snapshot is served
// before a fresh fetch is attempted.
const rankingsFreshness = 24 * time.Hour

// rankingsClient is independent of the fire-and-forget Submit client so a
// slow rankings endpoint can never delay event submission.
var rankingsClient = &http.Client{Timeout: 2 * time.Second}

// rankingsPath returns the path to ~/.nowifi/telemetry-rankings.json.
func rankingsPath() string {
	home, err := config.HomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".nowifi", "telemetry-rankings.json")
}

// FetchRankings returns community rankings when telemetry is opted in.
// A cache younger than 24h is served without touching the network; on a
// stale or missing cache it fetches from the endpoint and re-caches. When
// telemetry is disabled, or the fetch fails with no fresh cache, it returns
// ok=false. Never logs the URL (it may carry user-configured query strings).
func FetchRankings(ctx context.Context) (Rankings, bool) {
	var zero Rankings
	if !IsEnabled() {
		return zero, false
	}
	path := rankingsPath()
	if path != "" {
		if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) < rankingsFreshness {
			if r, ok := readRankingsCache(path); ok {
				return r, true
			}
		}
	}

	r, ok := fetchRankingsRemote(ctx)
	if !ok {
		return zero, false
	}
	if path != "" {
		writeRankingsCache(path, r)
	}
	return r, true
}

func fetchRankingsRemote(ctx context.Context) (Rankings, bool) {
	var zero Rankings
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, Endpoint()+"/rankings", nil)
	if err != nil {
		return zero, false
	}
	req.Header.Set("User-Agent", "nowifi-telemetry/1")

	resp, err := rankingsClient.Do(req)
	if err != nil {
		return zero, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return zero, false
	}

	var r Rankings
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return zero, false
	}
	if r.Version == 0 && len(r.Order) == 0 && len(r.WinRates) == 0 {
		return zero, false // baseline payload: nothing to bias with yet
	}
	return r, true
}

func readRankingsCache(path string) (Rankings, bool) {
	var zero Rankings
	data, err := os.ReadFile(path)
	if err != nil {
		return zero, false
	}
	var r Rankings
	if err := json.Unmarshal(data, &r); err != nil {
		return zero, false
	}
	return r, true
}

// writeRankingsCache persists via temp file + rename, mirroring the
// telemetry.json persistence style (0600, atomic).
func writeRankingsCache(path string, r Rankings) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "rankings-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Close()
	} else {
		_ = tmp.Close()
	}
	if err == nil {
		if err = os.Chmod(name, 0600); err == nil {
			err = os.Rename(name, path)
		}
	}
	if err != nil {
		_ = os.Remove(name) // best effort; swallow
	}
}
