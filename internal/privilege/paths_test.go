//go:build darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import "testing"

func TestDefaultPathsAreFixedRootLocations(t *testing.T) {
	got := DefaultPaths()
	want := Paths{
		Helper:   "/usr/local/libexec/nowifi-helper",
		Plist:    "/Library/LaunchDaemons/com.nowifi.helper.plist",
		Socket:   "/var/run/nowifi/helper.sock",
		StateDir: "/var/db/nowifi",
	}
	if got != want {
		t.Fatalf("DefaultPaths() = %+v, want %+v", got, want)
	}
	if got.proxyState() != "/var/db/nowifi/proxy-state.json" {
		t.Fatalf("unexpected proxy state path: %s", got.proxyState())
	}
	if Label != "com.nowifi.helper" {
		t.Fatalf("unexpected launchd label: %s", Label)
	}
}

func TestAuthorizationQuotingKeepsExecutableAsOneArgument(t *testing.T) {
	path := "/Applications/it's here/nowifi-helper;touch /tmp/not-an-ipc-command"
	got := shellQuote(path)
	want := "'/Applications/it'\"'\"'s here/nowifi-helper;touch /tmp/not-an-ipc-command'"
	if got != want {
		t.Fatalf("shellQuote() = %q, want %q", got, want)
	}
	if appleScriptQuote(`a"b\c`) != `"a\"b\\c"` {
		t.Fatal("AppleScript metacharacters were not quoted")
	}
}
