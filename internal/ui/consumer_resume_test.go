// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/crack"
)

func TestResumeRecoveryUsesPreservedCapture(t *testing.T) {
	resetConsumerTestState(t)
	t.Setenv("HOME", t.TempDir())
	captureDir := filepath.Join(os.Getenv("HOME"), ".nowifi", "captures")
	if err := os.MkdirAll(captureDir, 0o700); err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(captureDir, "hash.22000")
	if err := os.WriteFile(capture, []byte("WPA*01*offline-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := `[{"ssid":"Private","bssid":"00:11:22:33:44:55","capture_file":` + strconv.Quote(capture) + `,"updated_at":"2026-12-28T00:00:00Z"}]`
	if err := os.WriteFile(filepath.Join(captureDir, "resume.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	oldLoad, oldRecover := loadConfigFn, recoverWiFiFn
	t.Cleanup(func() { loadConfigFn, recoverWiFiFn = oldLoad, oldRecover })
	loadConfigFn = func() (*config.Config, error) { return config.Defaults(), nil }
	called := false
	recoverWiFiFn = func(_, _, _ string, _ time.Duration, options crack.Options) ([]crack.Result, error) {
		called = true
		if options.ResumeFile != capture || options.AllowActive || !options.Connect {
			t.Fatalf("unexpected resume options: %+v", options)
		}
		return []crack.Result{{Success: true, Password: "not-serialized", Details: "Password recovered; connected automatically"}}, nil
	}
	runPassiveRecovery(crack.WifiTarget{SSID: "Private", Security: "WPA2"}, true)
	if !called {
		t.Fatal("resume did not invoke offline recovery")
	}
}
