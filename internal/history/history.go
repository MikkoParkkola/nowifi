// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package history keeps privacy-preserving, local-only method outcomes.
// Network identities are stored only as SHA-256 digests; raw SSIDs, BSSIDs,
// gateways, passwords, and cookies are never persisted by this package.
package history

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
)

const maxEntries = 256

type entry struct {
	NetworkKey string    `json:"network_key"`
	Method     string    `json:"method"`
	Stage      string    `json:"stage"`
	Success    bool      `json:"success"`
	ElapsedMS  int64     `json:"elapsed_ms"`
	RecordedAt time.Time `json:"recorded_at"`
}

var (
	mu          sync.Mutex
	historyFile = func() string { return filepath.Join(config.Dir(), "method-history.json") }
	now         = time.Now
)

// NetworkKey returns a deterministic SHA-256 pseudonym for a network without
// storing the raw identifying values.
func NetworkKey(ssid, bssid, gateway string) string {
	digest := sha256.Sum256([]byte(ssid + "|" + bssid + "|" + gateway))
	return hex.EncodeToString(digest[:])
}

// Record appends one method outcome and retains only the newest 256 entries.
// The history file is replaced atomically with owner-only permissions.
func Record(networkKey, method, stage string, success bool, elapsed time.Duration) error {
	if !validNetworkKey(networkKey) {
		return errors.New("history: network key must be a lowercase SHA-256 digest")
	}
	if method == "" || stage == "" {
		return errors.New("history: method and stage are required")
	}
	if elapsed < 0 {
		elapsed = 0
	}

	mu.Lock()
	defer mu.Unlock()

	entries := readEntries()
	entries = append(entries, entry{
		NetworkKey: networkKey,
		Method:     method,
		Stage:      stage,
		Success:    success,
		ElapsedMS:  elapsed.Milliseconds(),
		RecordedAt: now().UTC(),
	})
	if len(entries) > maxEntries {
		entries = entries[len(entries)-maxEntries:]
	}
	return writeEntries(entries)
}

// Score ranks a method for one network. Recent successes increase the score,
// failures decrease it, and old outcomes have diminishing influence. Unknown,
// invalid, or malformed history produces a neutral score.
func Score(networkKey, method string) int {
	if !validNetworkKey(networkKey) || method == "" {
		return 0
	}

	mu.Lock()
	entries := readEntries()
	mu.Unlock()

	score := 0.0
	for _, item := range entries {
		if item.NetworkKey != networkKey || item.Method != method {
			continue
		}
		age := now().UTC().Sub(item.RecordedAt)
		if age < 0 {
			age = 0
		}
		weight := 1 / (1 + age.Hours()/24)
		if item.Success {
			score += 100 * weight
		} else {
			score -= 90 * weight
		}
	}
	if score > 100 {
		return 100
	}
	if score < -100 {
		return -100
	}
	return int(score)
}

// Clear deletes all local method history. It is safe to call repeatedly.
func Clear() error {
	mu.Lock()
	defer mu.Unlock()
	if err := os.Remove(historyFile()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("clear method history: %w", err)
	}
	return nil
}

// Entry is one recorded method outcome, for callers that aggregate across
// networks (the daily usage report). NetworkKey stays a one-way digest.
type Entry struct {
	NetworkKey string    `json:"network_key"`
	Method     string    `json:"method"`
	Stage      string    `json:"stage"`
	Success    bool      `json:"success"`
	ElapsedMS  int64     `json:"elapsed_ms"`
	RecordedAt time.Time `json:"recorded_at"`
}

// Entries returns a copy of all retained entries, oldest first. Malformed or
// missing history returns nil.
func Entries() []Entry {
	mu.Lock()
	defer mu.Unlock()
	stored := readEntries()
	out := make([]Entry, len(stored))
	for i, item := range stored {
		out[i] = Entry(item)
	}
	return out
}

// readEntries returns an empty history for missing or malformed JSON. Valid
// JSON with invalid or legacy records is filtered so raw network identifiers
// from older files cannot leak into newly written history.
func readEntries() []entry {
	data, err := os.ReadFile(historyFile())
	if err != nil {
		return nil
	}
	var stored []entry
	if json.Unmarshal(data, &stored) != nil {
		return nil
	}
	entries := make([]entry, 0, min(len(stored), maxEntries))
	for _, item := range stored {
		if !validNetworkKey(item.NetworkKey) || item.Method == "" || item.Stage == "" || item.ElapsedMS < 0 {
			continue
		}
		entries = append(entries, item)
	}
	if len(entries) > maxEntries {
		entries = entries[len(entries)-maxEntries:]
	}
	return entries
}

func writeEntries(entries []entry) error {
	path := historyFile()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create history directory: %w", err)
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("encode method history: %w", err)
	}

	file, err := os.CreateTemp(dir, ".method-history-*.tmp")
	if err != nil {
		return fmt.Errorf("create history temporary file: %w", err)
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return fmt.Errorf("protect history temporary file: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write method history: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync method history: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close method history: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace method history: %w", err)
	}
	return nil
}

func validNetworkKey(key string) bool {
	if len(key) != sha256.Size*2 || strings.ToLower(key) != key {
		return false
	}
	decoded, err := hex.DecodeString(key)
	return err == nil && len(decoded) == sha256.Size
}
