//go:build linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"errors"
	"fmt"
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
	var cred *unix.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if fd > uintptr(^uint(0)>>1) {
			sockErr = fmt.Errorf("file descriptor exceeds int range")
			return
		}
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return errors.New("cannot inspect helper peer credentials")
	}
	if sockErr != nil || cred == nil {
		return errors.New("cannot verify helper peer credentials")
	}
	if !authorizedCredentials(cred.Uid, []uint32{cred.Gid}) {
		return errors.New("helper access requires administrator group membership")
	}
	return nil
}
