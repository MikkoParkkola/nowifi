//go:build darwin || linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"errors"
	"os"
	"syscall"
)

func requireRootDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !validRootDirectory(info.Mode(), stat.Uid, stat.Gid) {
		return errors.New("helper socket directory must be root:wheel owned and not group/world writable")
	}
	return nil
}

func requireSecureSocket(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return errors.New("privileged helper is not installed or running")
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !validSocketSecurity(info.Mode(), stat.Uid, stat.Gid) {
		return errors.New("privileged helper socket has insecure ownership or permissions")
	}
	return nil
}

func validRootDirectory(mode os.FileMode, uid, gid uint32) bool {
	return mode.IsDir() && uid == 0 && gid == 0 && mode.Perm()&0o022 == 0
}

func validSocketSecurity(mode os.FileMode, uid, gid uint32) bool {
	return mode&os.ModeSocket != 0 && uid == 0 && gid == administratorGroupID &&
		mode.Perm() == 0o660 && mode.Perm()&0o002 == 0
}
