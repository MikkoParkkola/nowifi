//go:build darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestDarwinPFRulesUseStdin(t *testing.T) {
	cmd := pfLoadCmd(context.Background(), "en0")
	if got := strings.Join(cmd.Args, " "); got != "pfctl -a nowifi-stealth -f -" {
		t.Fatalf("pfctl args = %q", got)
	}
	rules, _ := io.ReadAll(cmd.Stdin)
	if !strings.Contains(string(rules), "scrub out on en0") {
		t.Fatalf("PF rules = %q", rules)
	}
}

func TestDarwinStealthRoundTrip(t *testing.T) {
	calls := fakeStateCmd(t, func(c string) (string, error) {
		switch {
		case c == "sysctl -n "+ttlKey:
			return "60\n", nil
		case c == "sysctl -n "+hopLimitKey:
			return "50\n", nil
		}
		return "", nil
	})
	orig := loadPFRules
	loadPFRules = func(string) error { return nil }
	t.Cleanup(func() { loadPFRules = orig })

	st, err := EnableStealth("en0")
	if err != nil {
		t.Fatal(err)
	}
	if err := RestoreStealth(st); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(*calls, "\n")
	for _, want := range []string{ttlKey + "=60", hopLimitKey + "=50", "pfctl -a nowifi-stealth -F all", "pfctl -d"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
}

func TestDarwinProxyRestored(t *testing.T) {
	calls := fakeStateCmd(t, func(c string) (string, error) {
		if strings.Contains(c, "-getsocksfirewallproxy") {
			return "Enabled: No\nServer: proxy.corp\nPort: 3128\n", nil
		}
		return "", nil
	})
	st := CaptureSystemProxy("en0")
	if !st.Captured || st.Enabled || st.Host != "proxy.corp" || st.Port != 3128 {
		t.Fatalf("captured %+v", st)
	}
	if err := RestoreSystemProxy("en0", st); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(*calls, "\n")
	if !strings.Contains(all, "proxy.corp 3128") || !strings.HasSuffix(all, " off") {
		t.Errorf("proxy not restored:\n%s", all)
	}
}
