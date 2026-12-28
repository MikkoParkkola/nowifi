// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/detect"
	"github.com/MikkoParkkola/nowifi/internal/history"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/portalcred"
)

func stubWatchNetwork(t *testing.T, ssid, bssid, gateway string) {
	t.Helper()
	origInfo, origGateway := watchWifiInfo, watchGateway
	watchWifiInfo = func(string) (*platform.WifiInfo, error) {
		return &platform.WifiInfo{SSID: ssid, BSSID: bssid}, nil
	}
	watchGateway = func(string) (string, error) { return gateway, nil }
	t.Cleanup(func() { watchWifiInfo, watchGateway = origInfo, origGateway })
}

func TestWatchNetworkKey(t *testing.T) {
	stubWatchNetwork(t, "Cafe Guest", "aa:bb:cc:dd:ee:ff", "192.168.1.1")
	key, ok := watchNetworkKey("en0")
	if !ok {
		t.Fatal("known association should produce a key")
	}
	if key != history.NetworkKey("Cafe Guest", "aa:bb:cc:dd:ee:ff", "192.168.1.1") {
		t.Fatalf("unexpected key %q", key)
	}

	origInfo := watchWifiInfo
	watchWifiInfo = func(string) (*platform.WifiInfo, error) { return nil, errors.New("offline") }
	t.Cleanup(func() { watchWifiInfo = origInfo })
	if _, ok := watchNetworkKey("en0"); ok {
		t.Fatal("unknown association should report no key")
	}
}

func TestWatchLoginOptionsStoredCredentials(t *testing.T) {
	isolateConfig(t)
	stubWatchNetwork(t, "Cafe Guest", "aa:bb:cc:dd:ee:ff", "192.168.1.1")
	key, _ := watchNetworkKey("en0")
	if err := portalcred.Save(portalcred.Credentials{
		NetworkKey: key,
		Username:   "me@example.com",
		Password:   "secret",
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	options := watchLoginOptions("en0")
	if options.Username != "me@example.com" || options.Password != "secret" {
		t.Fatalf("stored credentials not attached: %+v", options)
	}
	if !options.AutoAcceptTerms {
		t.Fatal("stored credentials imply terms acceptance on the login form")
	}

	if err := portalcred.Forget(key); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	options = watchLoginOptions("en0")
	if options.Username != "" || options.Password != "" {
		t.Fatalf("no credentials should mean no username/password: %+v", options)
	}
}

func TestRunPortalForgetFallsBackToAll(t *testing.T) {
	isolateConfig(t)
	// No association: the command should offer clearing the whole store.
	if err := portalcred.Save(portalcred.Credentials{
		NetworkKey: history.NetworkKey("Other", "11:22:33:44:55:66", "10.0.0.1"),
		Username:   "someone",
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	origInput := input
	input = bufio.NewReader(strings.NewReader("y\n"))
	t.Cleanup(func() { input = origInput })

	// Silence the command output for the test run.
	runPortalForget(portalForgetCmd, nil)

	entries, err := portalcred.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("forget-all should empty the store, got %d entries", len(entries))
	}
}

func TestRunPortalForgetDeclineKeepsStore(t *testing.T) {
	isolateConfig(t)
	key := history.NetworkKey("Other", "11:22:33:44:55:66", "10.0.0.1")
	if err := portalcred.Save(portalcred.Credentials{NetworkKey: key, Username: "someone"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	origInput := input
	input = bufio.NewReader(strings.NewReader("n\n"))
	t.Cleanup(func() { input = origInput })

	runPortalForget(portalForgetCmd, nil)

	entries, err := portalcred.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("declining forget-all should keep the store, got %d entries", len(entries))
	}
}

func TestRunPortalForgetCurrentNetwork(t *testing.T) {
	isolateConfig(t)
	stubWatchNetwork(t, "Cafe Guest", "aa:bb:cc:dd:ee:ff", "192.168.1.1")
	key, _ := watchNetworkKey("en0")
	if err := portalcred.Save(portalcred.Credentials{NetworkKey: key, Username: "me"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	other := history.NetworkKey("Other", "11:22:33:44:55:66", "10.0.0.1")
	if err := portalcred.Save(portalcred.Credentials{NetworkKey: other, Username: "someone"}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// A current-network forget must not prompt and must not touch others.
	runPortalForget(portalForgetCmd, nil)

	if _, err := portalcred.Get(key); !errors.Is(err, portalcred.ErrNotFound) {
		t.Fatalf("current network should be forgotten, got: %v", err)
	}
	if _, err := portalcred.Get(other); err != nil {
		t.Fatalf("other network should survive: %v", err)
	}
}

func TestStatusCommandReportsState(t *testing.T) {
	isolateConfig(t)
	origDetect, origOnline, origInfo := detectPortal, checkOnline, watchWifiInfo
	detectPortal = func(string) *detect.PortalInfo { return nil }
	checkOnline = func(context.Context) bool { return true }
	watchWifiInfo = func(string) (*platform.WifiInfo, error) { return nil, errors.New("none") }
	t.Cleanup(func() { detectPortal, checkOnline, watchWifiInfo = origDetect, origOnline, origInfo })

	stdout := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("Pipe: %v", err)
	}
	os.Stdout = writer
	done := make(chan string, 1)
	go func() {
		var sb strings.Builder
		_, _ = io.Copy(&sb, reader)
		done <- sb.String()
	}()
	runStatus(statusCmd, nil)
	_ = writer.Close()
	os.Stdout = stdout
	out := <-done
	if !strings.Contains(out, "You are online") {
		t.Fatalf("status should report the online state, got: %q", out)
	}
}
