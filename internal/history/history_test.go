// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package history

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func useTempHistory(t *testing.T) {
	t.Helper()
	oldFile, oldNow := historyFile, now
	path := filepath.Join(t.TempDir(), "history.json")
	historyFile = func() string { return path }
	now = func() time.Time { return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() {
		historyFile = oldFile
		now = oldNow
	})
}

func TestNetworkKeyAndRecordRedaction(t *testing.T) {
	useTempHistory(t)
	const ssid = "Cafe Private SSID"
	const bssid = "02:00:00:00:00:01"
	const gateway = "192.0.2.1"
	key := NetworkKey(ssid, bssid, gateway)
	expected := sha256.Sum256([]byte(ssid + "|" + bssid + "|" + gateway))
	if key != hex.EncodeToString(expected[:]) {
		t.Fatalf("NetworkKey() = %q, want SHA-256 digest", key)
	}
	if strings.Contains(key, ssid) {
		t.Fatal("network key exposes raw SSID")
	}
	if err := Record(key, "chisel_tunnel", "connected", true, 1500*time.Millisecond); err != nil {
		t.Fatalf("Record() error = %v", err)
	}

	data, err := os.ReadFile(historyFile())
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, secret := range []string{ssid, bssid, gateway, "password", "cookie"} {
		if strings.Contains(text, secret) {
			t.Fatalf("history contains raw private value %q: %s", secret, text)
		}
	}
	info, err := os.Stat(historyFile())
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("history mode = %04o, want 0600", got)
	}
	if err := Record(ssid, "method", "stage", true, 0); err == nil {
		t.Fatal("Record() accepted an unhashed network identifier")
	}
}

func TestRecordBoundsAndClear(t *testing.T) {
	useTempHistory(t)
	key := NetworkKey("ssid", "bssid", "gateway")
	base := now()
	current := base
	now = func() time.Time { return current }
	for i := range maxEntries + 20 {
		current = base.Add(time.Duration(i) * time.Second)
		stage := fmt.Sprintf("stage-%d", i)
		if err := Record(key, "method", stage, i%2 == 0, time.Millisecond); err != nil {
			t.Fatalf("Record(%d) error = %v", i, err)
		}
	}
	entries := readEntries()
	if len(entries) != maxEntries {
		t.Fatalf("stored entries = %d, want %d", len(entries), maxEntries)
	}
	if entries[0].Stage != "stage-20" {
		t.Fatalf("oldest retained stage = %q, want stage-20", entries[0].Stage)
	}
	if err := Clear(); err != nil {
		t.Fatalf("Clear() error = %v", err)
	}
	if _, err := os.Stat(historyFile()); !os.IsNotExist(err) {
		t.Fatalf("history remains after Clear: %v", err)
	}
	if err := Clear(); err != nil {
		t.Fatalf("second Clear() error = %v", err)
	}
}

func TestScorePrefersRecentSuccessAndPenalizesFailure(t *testing.T) {
	useTempHistory(t)
	key := NetworkKey("ssid", "bssid", "gateway")
	otherNetwork := NetworkKey("other", "bssid", "gateway")
	base := now()

	now = func() time.Time { return base.Add(-72 * time.Hour) }
	if err := Record(key, "old_success", "completed", true, time.Second); err != nil {
		t.Fatal(err)
	}
	now = func() time.Time { return base }
	if err := Record(key, "recent_success", "completed", true, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := Record(key, "failure", "completed", false, time.Second); err != nil {
		t.Fatal(err)
	}

	oldScore := Score(key, "old_success")
	recentScore := Score(key, "recent_success")
	if recentScore <= oldScore || oldScore <= 0 {
		t.Fatalf("recent score %d must exceed positive old score %d", recentScore, oldScore)
	}
	if Score(key, "failure") >= 0 {
		t.Fatalf("failure score = %d, want negative", Score(key, "failure"))
	}
	if Score(otherNetwork, "recent_success") != 0 {
		t.Fatal("score leaked across network keys")
	}
	if err := Record(key, "old_success", "completed", false, time.Second); err != nil {
		t.Fatal(err)
	}
	if Score(key, "old_success") >= 0 {
		t.Fatal("recent failure did not outweigh older success")
	}
}

func TestMalformedHistoryIsNeutralAndRecoverable(t *testing.T) {
	useTempHistory(t)
	key := NetworkKey("ssid", "bssid", "gateway")
	if err := os.WriteFile(historyFile(), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if score := Score(key, "method"); score != 0 {
		t.Fatalf("malformed history score = %d, want 0", score)
	}
	if err := Record(key, "method", "completed", true, time.Second); err != nil {
		t.Fatalf("Record() did not recover malformed history: %v", err)
	}
	if score := Score(key, "method"); score <= 0 {
		t.Fatalf("recovered history score = %d, want positive", score)
	}
}
