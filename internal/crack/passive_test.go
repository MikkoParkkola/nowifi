// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package crack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func containsArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func TestPassiveCaptureArgsOmitActiveOperations(t *testing.T) {
	passive := [][]string{
		pmkidCaptureArgs("wlan0", "capture.pcapng", "filterlist.txt"),
		handshakeHcxArgs("wlan0", "capture.pcapng", "filterlist.txt", false),
	}
	for _, args := range passive {
		for _, activeFlag := range []string{"--active_beacon", "--deauthentication"} {
			if containsArg(args, activeFlag) {
				t.Errorf("passive arguments contain %q: %v", activeFlag, args)
			}
		}
	}

	active := handshakeHcxArgs("wlan0", "capture.pcapng", "filterlist.txt", true)
	for _, activeFlag := range []string{"--active_beacon", "--deauthentication"} {
		if !containsArg(active, activeFlag) {
			t.Errorf("active arguments omit %q: %v", activeFlag, active)
		}
	}
}

func TestPassiveAirodumpDoesNotInvokeAireplay(t *testing.T) {
	binDir := t.TempDir()
	stateDir := t.TempDir()
	airodumpArgs := filepath.Join(stateDir, "airodump-args")
	aireplayCalled := filepath.Join(stateDir, "aireplay-called")

	airodump := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$NOWIFI_AIRODUMP_ARGS\"\n"
	aireplay := "#!/bin/sh\n: > \"$NOWIFI_AIREPLAY_CALLED\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "airodump-ng"), []byte(airodump), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "aireplay-ng"), []byte(aireplay), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	t.Setenv("NOWIFI_AIRODUMP_ARGS", airodumpArgs)
	t.Setenv("NOWIFI_AIREPLAY_CALLED", aireplayCalled)

	target := WifiTarget{SSID: "OwnedNet", BSSID: "00:11:22:33:44:55", Channel: 6}
	result, err := captureHandshakeAircrack(target, "wlan0", stateDir, time.Second, time.Now(), false)
	if err != nil {
		t.Fatalf("passive capture returned error: %v", err)
	}
	if result == nil {
		t.Fatal("passive capture returned no result")
	}
	args, err := os.ReadFile(airodumpArgs)
	if err != nil {
		t.Fatalf("airodump-ng was not invoked: %v", err)
	}
	if !strings.Contains(string(args), "--bssid\n00:11:22:33:44:55\n") {
		t.Fatalf("unexpected airodump-ng arguments: %q", args)
	}
	if _, err := os.Stat(aireplayCalled); !os.IsNotExist(err) {
		t.Fatalf("passive capture invoked aireplay-ng; stat error = %v", err)
	}
}

type crackOperationCalls struct {
	pmkid           int
	handshake       int
	handshakeActive []bool
	wpsScan         int
	wpsPixie        int
	wpsPin          int
	online          int
}

func recordingCrackOperations(target WifiTarget, calls *crackOperationCalls) crackOperations {
	failed := func(method Method) *Result {
		return &Result{Method: method, Details: "not captured"}
	}
	return crackOperations{
		scanTargets: func(string, int) ([]WifiTarget, error) {
			return []WifiTarget{target}, nil
		},
		scanWPSTargets: func(string, time.Duration) []WifiTarget {
			calls.wpsScan++
			enriched := target
			enriched.WPSEnabled = true
			return []WifiTarget{enriched}
		},
		capturePMKID: func(WifiTarget, string, time.Duration) (*Result, error) {
			calls.pmkid++
			return failed(PMKID), nil
		},
		captureHandshake: func(_ WifiTarget, _ string, _ time.Duration, allowActive bool) (*Result, error) {
			calls.handshake++
			calls.handshakeActive = append(calls.handshakeActive, allowActive)
			return failed(Handshake), nil
		},
		crackWPSPixie: func(WifiTarget, string, time.Duration) (*Result, error) {
			calls.wpsPixie++
			return failed(WPSPixie), nil
		},
		crackWPSPin: func(WifiTarget, string, time.Duration) (*Result, error) {
			calls.wpsPin++
			return failed(WPSPin), nil
		},
		onlineBruteForce: func(WifiTarget, string, time.Duration) (*Result, error) {
			calls.online++
			return failed(OnlineBrute), nil
		},
		joinWiFi: func(string, string, string) error { return nil },
	}
}

func TestRunCrackWithOptionsActiveGating(t *testing.T) {
	target := WifiTarget{SSID: "OwnedNet", BSSID: "00:11:22:33:44:55", Channel: 6}
	for _, tc := range []struct {
		name         string
		allowActive  bool
		wantWPSCalls int
	}{
		{name: "passive default", allowActive: false, wantWPSCalls: 0},
		{name: "explicit active", allowActive: true, wantWPSCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := &crackOperationCalls{}
			ops := recordingCrackOperations(target, calls)
			_, err := runCrackWithOptions("wlan0", target.SSID, "", time.Second, Options{AllowActive: tc.allowActive}, ops)
			if err != nil {
				t.Fatalf("runCrackWithOptions: %v", err)
			}
			if calls.pmkid != 1 || calls.handshake != 1 {
				t.Fatalf("passive captures were not retained: %+v", calls)
			}
			if len(calls.handshakeActive) != 1 || calls.handshakeActive[0] != tc.allowActive {
				t.Fatalf("handshake active setting = %v, want %v", calls.handshakeActive, tc.allowActive)
			}
			if calls.wpsScan != tc.wantWPSCalls || calls.wpsPixie != tc.wantWPSCalls || calls.wpsPin != tc.wantWPSCalls {
				t.Errorf("WPS calls = scan %d, pixie %d, PIN %d; want %d each", calls.wpsScan, calls.wpsPixie, calls.wpsPin, tc.wantWPSCalls)
			}
			if calls.online != tc.wantWPSCalls {
				t.Errorf("online brute-force calls = %d, want %d", calls.online, tc.wantWPSCalls)
			}
		})
	}
}

func TestRunCrackWithOptionsConnectionAndPasswordRedaction(t *testing.T) {
	target := WifiTarget{SSID: "OwnedNet; $(literal)", BSSID: "00:11:22:33:44:55", WPSEnabled: true}
	password := "p;a$$ $(not-a-command)"
	for _, connect := range []bool{false, true} {
		t.Run(map[bool]string{false: "no connect", true: "connect"}[connect], func(t *testing.T) {
			calls := &crackOperationCalls{}
			ops := recordingCrackOperations(target, calls)
			ops.crackWPSPixie = func(WifiTarget, string, time.Duration) (*Result, error) {
				return &Result{Method: WPSPixie, Success: true, Password: password, Details: "Password cracked: " + password}, nil
			}
			joinCalls := 0
			ops.joinWiFi = func(iface, ssid, recovered string) error {
				joinCalls++
				if iface != "wlan0" || ssid != target.SSID || recovered != password {
					t.Errorf("join arguments = %q, %q, %q", iface, ssid, recovered)
				}
				return nil
			}

			results, err := runCrackWithOptions("wlan0", target.SSID, "", time.Second, Options{AllowActive: true, Connect: connect}, ops)
			if err != nil {
				t.Fatalf("runCrackWithOptions: %v", err)
			}
			wantJoins := 0
			if connect {
				wantJoins = 1
			}
			if joinCalls != wantJoins {
				t.Fatalf("join calls = %d, want %d", joinCalls, wantJoins)
			}
			if len(results) == 0 || results[len(results)-1].Password != password {
				t.Fatal("recovered credential was not retained for the caller")
			}
			if strings.Contains(results[len(results)-1].Details, password) {
				t.Fatalf("password leaked into result details: %q", results[len(results)-1].Details)
			}
		})
	}
}
