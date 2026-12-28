// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package config

import (
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

type invokingUser struct {
	home     string
	uid, gid int
}

var lookupInvokingUser = func() (invokingUser, bool) {
	if os.Geteuid() != 0 {
		return invokingUser{}, false
	}
	uidStr := os.Getenv("SUDO_UID")
	if uidStr == "" || uidStr == "0" {
		return invokingUser{}, false
	}
	uid, err := strconv.Atoi(uidStr)
	if err != nil || uid <= 0 {
		return invokingUser{}, false
	}
	u, err := user.LookupId(uidStr)
	if err != nil || u.HomeDir == "" {
		return invokingUser{}, false
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return invokingUser{}, false
	}
	return invokingUser{home: u.HomeDir, uid: uid, gid: gid}, true
}

// HomeDir returns the home directory of the user who ran nowifi. Under sudo
// this is the invoking user's home, so settings saved without sudo apply.
func HomeDir() (string, error) {
	if u, ok := lookupInvokingUser(); ok {
		return u.home, nil
	}
	return os.UserHomeDir()
}

// RestoreOwnership hands files that a sudo run created in the invoking
// user's nowifi directory back to that user.
func RestoreOwnership() {
	u, ok := lookupInvokingUser()
	if !ok {
		return
	}
	dir := filepath.Join(u.home, ".nowifi")
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	_ = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := root.Lstat(path)
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == 0 && (info.IsDir() || st.Nlink == 1) {
			_ = root.Lchown(path, u.uid, u.gid)
		}
		return nil
	})
}
