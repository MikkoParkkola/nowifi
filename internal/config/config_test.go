// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaults(t *testing.T) {
	cfg := Defaults()
	if cfg.Interface != "" {
		t.Errorf("default Interface = %q, want empty (auto-detect)", cfg.Interface)
	}
	if !cfg.Stealth {
		t.Error("default Stealth should be true")
	}
	if cfg.TunnelServer != "" {
		t.Errorf("default TunnelServer = %q, want empty", cfg.TunnelServer)
	}
}

func TestDir(t *testing.T) {
	d := Dir()
	if d == "" {
		t.Fatal("Dir() returned empty string")
	}
	if filepath.Base(d) != ".nowifi" {
		t.Errorf("Dir() = %q, want to end with .nowifi", d)
	}
}

func TestPath(t *testing.T) {
	p := Path()
	if filepath.Base(p) != "config.json" {
		t.Errorf("Path() = %q, want to end with config.json", p)
	}
}

func TestLoadMissing(t *testing.T) {
	// Point to a temp directory that does not have config.json.
	InvalidateCache()

	// Save and restore HOME.
	origHome := os.Getenv("HOME")
	tmp := t.TempDir()
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v, want nil (missing file = defaults)", err)
	}
	if cfg.Interface != "" {
		t.Errorf("Interface = %q, want empty (auto-detect) (default)", cfg.Interface)
	}
}

func TestSaveAndLoad(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	cfg := &Config{
		Interface:    "wlan0",
		TunnelServer: "https://tunnel.example.com",
		Stealth:      false,
		AutoLogin:    true,
	}

	if err := Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Verify file was written.
	data, err := os.ReadFile(filepath.Join(tmp, ".nowifi", "config.json"))
	if err != nil {
		t.Fatalf("ReadFile error = %v", err)
	}

	var loaded Config
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("Unmarshal error = %v", err)
	}
	if loaded.Interface != "wlan0" {
		t.Errorf("loaded Interface = %q, want wlan0", loaded.Interface)
	}
	if loaded.TunnelServer != "https://tunnel.example.com" {
		t.Errorf("loaded TunnelServer = %q", loaded.TunnelServer)
	}
	if loaded.Stealth {
		t.Error("loaded Stealth should be false")
	}
	if !loaded.AutoLogin {
		t.Error("loaded AutoLogin should be true")
	}

	// Test Load reads back correctly.
	InvalidateCache()
	cfg2, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg2.Interface != "wlan0" {
		t.Errorf("Load().Interface = %q, want wlan0", cfg2.Interface)
	}
}

func TestSavePreservesUnknownKeys(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	dir := filepath.Join(tmp, ".nowifi")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	initial := []byte(`{"digitalocean_token":"do_secret","cf_workers_url":"https://worker.example.dev?nowifi_token=abc"}`)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), initial, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := Save(&Config{Interface: "wlan0", Stealth: true}); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var loaded map[string]json.RawMessage
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("Unmarshal map: %v", err)
	}
	if string(loaded["digitalocean_token"]) != `"do_secret"` {
		t.Fatalf("digitalocean_token was not preserved: %#v", loaded)
	}
	if _, ok := loaded["cf_workers_url"]; ok {
		t.Fatalf("known cf_workers_url should be unset by the typed config save: %#v", loaded)
	}
}

func TestLoadCFWorkersURLAlias(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	dir := filepath.Join(tmp, ".nowifi")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	url := "https://worker.example.dev?nowifi_token=abc"
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"cf_workers_url":"`+url+`"}`), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.CFWorkers != url || cfg.CFWorkersURL != url {
		t.Fatalf("CFWorkers alias load = %q/%q, want %q", cfg.CFWorkers, cfg.CFWorkersURL, url)
	}
}

func TestSaveCreatesDirectory(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	// .nowifi dir should not exist yet.
	dir := filepath.Join(tmp, ".nowifi")
	if _, err := os.Stat(dir); err == nil {
		t.Fatal(".nowifi dir should not exist before Save")
	}

	if err := Save(Defaults()); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf(".nowifi dir not created: %v", err)
	}
	if !info.IsDir() {
		t.Error(".nowifi should be a directory")
	}
}

func TestLoadCorruptedJSON(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	// Write corrupted config file.
	dir := filepath.Join(tmp, ".nowifi")
	os.MkdirAll(dir, 0700)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte("{not valid json"), 0600)

	cfg, err := Load()
	if err == nil {
		t.Fatal("Load() should return error for corrupted JSON")
	}
	// Should still return defaults.
	if cfg.Interface != "" {
		t.Errorf("Interface = %q, want empty (auto-detect) (default on error)", cfg.Interface)
	}
}

func TestLoadReadError(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	// Create config.json as a directory to cause a non-ENOENT read error.
	dir := filepath.Join(tmp, ".nowifi")
	os.MkdirAll(filepath.Join(dir, "config.json"), 0700)

	cfg, err := Load()
	if err == nil {
		t.Fatal("Load() should return error when config.json is a directory")
	}
	// Should still return defaults.
	if cfg.Interface != "" {
		t.Errorf("Interface = %q, want empty (auto-detect) (default on error)", cfg.Interface)
	}
}

func TestLoadCacheHit(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	// First load sets cache.
	cfg1, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	// Second load should return cached value (same pointer).
	cfg2, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg1 != cfg2 {
		t.Error("second Load() should return cached config (same pointer)")
	}
}

func TestSaveDirCreationFailure(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	// Create a file where .nowifi should be, blocking MkdirAll.
	os.WriteFile(filepath.Join(tmp, ".nowifi"), []byte("blocker"), 0600)

	err := Save(Defaults())
	if err == nil {
		t.Error("Save() should fail when .nowifi dir cannot be created")
	}
}

func TestSaveRenameFailure(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	dir := filepath.Join(tmp, ".nowifi")
	os.MkdirAll(dir, 0700)
	// Create config.json as a directory to make rename fail.
	os.MkdirAll(filepath.Join(dir, "config.json"), 0700)

	err := Save(Defaults())
	if err == nil {
		t.Error("Save() should fail when config.json is a directory (rename fails)")
	}
}

func TestSaveWriteFailure(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	dir := filepath.Join(tmp, ".nowifi")
	os.MkdirAll(dir, 0700)
	// Make dir read-only to prevent writing.
	os.Chmod(dir, 0500)
	defer os.Chmod(dir, 0700)

	err := Save(Defaults())
	if err == nil {
		t.Error("Save() should fail when dir is read-only")
	}
}

func TestCacheInvalidation(t *testing.T) {
	InvalidateCache()

	tmp := t.TempDir()
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", tmp)
	defer os.Setenv("HOME", origHome)
	defer InvalidateCache()

	// First load sets cache.
	cfg1, _ := Load()
	cfg1.Interface = "en0" // default

	// Save a different config.
	Save(&Config{Interface: "wlan1"})

	// Without invalidation, cache returns old value.
	cfg2, _ := Load()
	if cfg2.Interface != "wlan1" {
		// Save() updates the cache too, so this should be wlan1.
		t.Errorf("cached config should be wlan1 after Save, got %q", cfg2.Interface)
	}
}

func TestDirUsesInvokingUserUnderSudo(t *testing.T) {
	orig := lookupInvokingUser
	defer func() { lookupInvokingUser = orig }()
	home := t.TempDir()
	lookupInvokingUser = func() (invokingUser, bool) { return invokingUser{home: home, uid: os.Getuid(), gid: os.Getgid()}, true }
	if got := Dir(); got != filepath.Join(home, ".nowifi") {
		t.Fatalf("Dir() = %q, want invoking user's directory", got)
	}
}
