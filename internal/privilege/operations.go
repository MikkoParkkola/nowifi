// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"context"
	"errors"
)

type networkOperations interface {
	Scan(context.Context, string) ([]Network, error)
	Join(context.Context, string, string, string) error
	Recover(context.Context, string, string, string, string) (bool, bool, error)
	SetProxy(context.Context, string, int) error
	RestoreProxy(context.Context, string) error
	RestoreNetwork(context.Context, string) error
}

func executeRequest(ctx context.Context, paths Paths, ops networkOperations, req Request) Response {
	if err := validateRequest(req); err != nil {
		return failureResponse(err)
	}
	if req.Operation == OpStatus {
		return Response{Version: protocolVersion, OK: true, Status: &Status{
			Installed: true,
			Running:   true,
			Socket:    paths.Socket,
		}}
	}

	var (
		networks             []Network
		recovered, connected bool
		err                  error
	)
	switch req.Operation {
	case OpScan:
		networks, err = ops.Scan(ctx, req.Interface)
	case OpJoin:
		err = ops.Join(ctx, req.Interface, req.SSID, req.Password)
	case OpRecover:
		recovered, connected, err = ops.Recover(ctx, req.Interface, req.SSID, req.Wordlist, req.ResumeFile)
	case OpSetProxy:
		err = ops.SetProxy(ctx, req.Interface, req.ProxyPort)
	case OpRestoreProxy:
		err = ops.RestoreProxy(ctx, req.Interface)
	case OpRestoreNetwork:
		err = ops.RestoreNetwork(ctx, req.Interface)
	default:
		err = errors.New("unsupported operation")
	}
	if err != nil {
		return failureResponse(err)
	}
	return Response{Version: protocolVersion, OK: true, Networks: networks, Recovered: recovered, Connected: connected}
}

func failureResponse(err error) Response {
	return Response{Version: protocolVersion, OK: false, Error: err.Error()}
}
