// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const administratorGroupID = 80 // macOS "admin"

// Serve runs the root helper until ctx is cancelled. It creates only the
// configured socket directory and never executes client-provided commands.
func Serve(ctx context.Context, paths Paths) error {
	if runtime.GOOS != "darwin" {
		return unsupportedPlatformError()
	}
	if os.Geteuid() != 0 {
		return errors.New("privileged helper must run as root")
	}
	listener, err := listenSecure(paths.Socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	ops := newNetworkOperations(paths)
	connections := make(chan struct{}, 4)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept helper connection: %w", err)
		}
		connections <- struct{}{}
		go func() {
			defer func() { <-connections }()
			defer conn.Close()
			handleConnection(ctx, conn, paths, ops)
		}()
	}
}

func listenSecure(socketPath string) (*net.UnixListener, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create helper socket directory: %w", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, err
	}
	if err := requireRootDirectory(dir); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("helper socket path exists and is not a socket")
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	address := &net.UnixAddr{Name: socketPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return nil, fmt.Errorf("listen on helper socket: %w", err)
	}
	cleanup := func(err error) (*net.UnixListener, error) {
		_ = listener.Close()
		_ = os.Remove(socketPath)
		return nil, err
	}
	if err := os.Chown(socketPath, 0, administratorGroupID); err != nil {
		return cleanup(err)
	}
	if err := os.Chmod(socketPath, 0o660); err != nil {
		return cleanup(err)
	}
	if err := requireSecureSocket(socketPath); err != nil {
		return cleanup(err)
	}
	return listener, nil
}

func handleConnection(ctx context.Context, conn net.Conn, paths Paths, ops networkOperations) {
	_ = conn.SetDeadline(time.Now().Add(requestTimeout))
	if err := authorizePeer(conn); err != nil {
		_ = json.NewEncoder(conn).Encode(failureResponse(err))
		return
	}
	data, err := readMessage(conn)
	if err != nil {
		return
	}
	req, err := decodeRequest(data)
	if err != nil {
		_ = json.NewEncoder(conn).Encode(failureResponse(err))
		return
	}
	requestCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	_ = json.NewEncoder(conn).Encode(executeRequest(requestCtx, paths, ops, req))
}

func authorizedCredentials(uid uint32, groups []uint32) bool {
	if uid == 0 {
		return true
	}
	for _, gid := range groups {
		if gid == administratorGroupID {
			return true
		}
	}
	return false
}
