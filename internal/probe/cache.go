// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

const (
	probeCacheVersion = 1
	probeCacheTTL     = 2 * time.Minute
	maxProbeCacheSize = 8 << 20
)

var probeCacheDirectory = func() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "nowifi", "probe")
}

type probeCacheIdentity struct {
	Interface      string        `json:"interface"`
	Stealth        bool          `json:"stealth"`
	TunnelServerIP string        `json:"tunnel_server_ip"`
	Timeout        time.Duration `json:"timeout"`
	Parallel       int           `json:"parallel"`
}

type probeCacheEntry struct {
	Version   int           `json:"version"`
	Key       string        `json:"key"`
	CreatedAt time.Time     `json:"created_at"`
	Complete  bool          `json:"complete"`
	Results   *ProbeResults `json:"results"`
	Checksum  string        `json:"checksum"`
}

type probeCacheDigest struct {
	Key       string        `json:"key"`
	CreatedAt time.Time     `json:"created_at"`
	Complete  bool          `json:"complete"`
	Results   *ProbeResults `json:"results"`
}

func probeCacheKey(options ProbeOptions) string {
	encoded, _ := json.Marshal(probeCacheIdentity{
		Interface:      options.Interface,
		Stealth:        options.Stealth,
		TunnelServerIP: options.TunnelServerIP,
		Timeout:        options.Timeout,
		Parallel:       options.Parallel,
	})
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func probeCacheChecksum(entry probeCacheEntry) string {
	encoded, _ := json.Marshal(probeCacheDigest{
		Key:       entry.Key,
		CreatedAt: entry.CreatedAt,
		Complete:  entry.Complete,
		Results:   entry.Results,
	})
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func loadProbeCache(options ProbeOptions) (*ProbeResults, bool) {
	dir := probeCacheDirectory()
	if dir == "" {
		return nil, false
	}
	key := probeCacheKey(options)
	path := filepath.Join(dir, key+".json")
	file, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || info.Size() > maxProbeCacheSize {
		return nil, false
	}
	var entry probeCacheEntry
	decoder := json.NewDecoder(io.LimitReader(file, maxProbeCacheSize+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&entry); err != nil {
		return nil, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, false
	}
	age := time.Since(entry.CreatedAt)
	if entry.Version != probeCacheVersion || entry.Key != key || !entry.Complete ||
		entry.Results == nil || entry.CreatedAt.IsZero() || age < 0 || age >= probeCacheTTL ||
		entry.Checksum != probeCacheChecksum(entry) {
		return nil, false
	}
	return entry.Results, true
}

func storeProbeCache(options ProbeOptions, results *ProbeResults) {
	dir := probeCacheDirectory()
	if dir == "" || results == nil {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	key := probeCacheKey(options)
	entry := probeCacheEntry{
		Version:   probeCacheVersion,
		Key:       key,
		CreatedAt: time.Now(),
		Complete:  true,
		Results:   results,
	}
	entry.Checksum = probeCacheChecksum(entry)

	file, err := os.CreateTemp(dir, ".probe-*.tmp")
	if err != nil {
		return
	}
	path := file.Name()
	defer os.Remove(path)
	defer file.Close()
	if err := file.Chmod(0o600); err != nil {
		return
	}
	if err := json.NewEncoder(file).Encode(entry); err != nil {
		return
	}
	if err := file.Close(); err != nil {
		return
	}
	_ = os.Rename(path, filepath.Join(dir, key+".json"))
}
