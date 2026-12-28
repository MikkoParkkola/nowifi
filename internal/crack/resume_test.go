// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package crack

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResumeUsesPreservedCaptureWithoutRadioOperations(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	capture := filepath.Join(t.TempDir(), "hash.22000")
	if err := os.WriteFile(capture, []byte("WPA*01*offline-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := WifiTarget{SSID: "OwnedLab", BSSID: "00:11:22:33:44:55"}
	saveResumeJob(target, &Result{Method: Handshake, Success: true, CaptureFile: capture})
	if got := LatestResumeFile(target.SSID); got != capture {
		t.Fatalf("LatestResumeFile() = %q, want %q", got, capture)
	}
	calls := &crackOperationCalls{}
	ops := recordingCrackOperations(target, calls)
	_, _ = runCrackWithOptions("wlan0", target.SSID, "", time.Millisecond, Options{ResumeFile: capture}, ops)
	if calls.pmkid != 0 || calls.handshake != 0 || calls.wpsScan != 0 || calls.wpsPixie != 0 || calls.wpsPin != 0 || calls.online != 0 {
		t.Fatalf("resume repeated active/capture operations: %+v", calls)
	}
}

func TestResumeRejectsDeletedCapture(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	target := WifiTarget{SSID: "OwnedLab"}
	saveResumeJob(target, &Result{Success: true, CaptureFile: filepath.Join(t.TempDir(), "missing")})
	if got := LatestResumeFile(target.SSID); got != "" {
		t.Fatalf("deleted capture returned %q", got)
	}
}
