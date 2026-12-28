// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"os"
	"testing"
)

func TestAdministratorAuthorizationPolicy(t *testing.T) {
	tests := []struct {
		name   string
		uid    uint32
		groups []uint32
		want   bool
	}{
		{name: "root", uid: 0, want: true},
		{name: "administrator", uid: 501, groups: []uint32{20, 80}, want: true},
		{name: "staff only", uid: 501, groups: []uint32{20}, want: false},
		{name: "no groups", uid: 501, want: false},
		{name: "other privileged unix group", uid: 501, groups: []uint32{0}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := authorizedCredentials(tt.uid, tt.groups); got != tt.want {
				t.Fatalf("authorizedCredentials() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestSocketSecurityPolicy(t *testing.T) {
	socket := os.ModeSocket | 0o660
	if !validSocketSecurity(socket, 0, administratorGroupID) {
		t.Fatal("root:admin 0660 socket rejected")
	}
	for _, tt := range []struct {
		name string
		mode os.FileMode
		uid  uint32
		gid  uint32
	}{
		{name: "world writable", mode: os.ModeSocket | 0o666, uid: 0, gid: administratorGroupID},
		{name: "user owned", mode: socket, uid: 501, gid: administratorGroupID},
		{name: "wrong group", mode: socket, uid: 0, gid: 20},
		{name: "regular file", mode: 0o660, uid: 0, gid: administratorGroupID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if validSocketSecurity(tt.mode, tt.uid, tt.gid) {
				t.Fatal("insecure socket accepted")
			}
		})
	}
}

func TestRootDirectoryPolicy(t *testing.T) {
	if !validRootDirectory(os.ModeDir|0o755, 0, 0) {
		t.Fatal("root:wheel 0755 directory rejected")
	}
	if validRootDirectory(os.ModeDir|0o777, 0, 0) {
		t.Fatal("world-writable socket directory accepted")
	}
	if validRootDirectory(os.ModeDir|0o755, 501, 0) {
		t.Fatal("user-owned socket directory accepted")
	}
}
