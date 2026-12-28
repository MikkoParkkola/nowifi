//go:build darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

func authorizePeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("helper peer is not a Unix connection")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return errors.New("cannot inspect helper peer credentials")
	}
	var cred *unix.Xucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return errors.New("cannot inspect helper peer credentials")
	}
	if sockErr != nil || cred == nil || cred.Ngroups < 0 {
		return errors.New("cannot verify helper peer credentials")
	}
	count := int(cred.Ngroups)
	if count > len(cred.Groups) {
		count = len(cred.Groups)
	}
	if !authorizedCredentials(cred.Uid, cred.Groups[:count]) {
		return errors.New("helper access requires macOS administrator group membership")
	}
	return nil
}
