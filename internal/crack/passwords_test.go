// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package crack

import "testing"

func TestCommonWifiPasswords(t *testing.T) {
	seen := make(map[string]struct{}, len(commonWifiPasswords))
	for i, p := range commonWifiPasswords {
		if l := len(p); l < 8 || l > 63 {
			t.Errorf("entry %d length %d outside [8,63]: %q", i, l, p)
		}
		if _, dup := seen[p]; dup {
			t.Errorf("duplicate entry %d: %q", i, p)
		}
		seen[p] = struct{}{}
	}
	if len(commonWifiPasswords) < 8000 {
		t.Errorf("expected >= 8000 entries, got %d", len(commonWifiPasswords))
	}
	for _, want := range []string{"password123", "123456789", "qwerty123"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("expected known entry %q in list", want)
		}
	}
}
