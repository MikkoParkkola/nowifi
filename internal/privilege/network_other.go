//go:build !darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"context"
	"fmt"
	"runtime"
)

func unsupportedPlatformError() error {
	return fmt.Errorf("macOS privileged helper is unsupported on %s", runtime.GOOS)
}

type unsupportedNetworkOperations struct{}

func newNetworkOperations(Paths) networkOperations { return unsupportedNetworkOperations{} }

func (unsupportedNetworkOperations) Scan(context.Context, string) ([]Network, error) {
	return nil, unsupportedPlatformError()
}
func (unsupportedNetworkOperations) Join(context.Context, string, string, string) error {
	return unsupportedPlatformError()
}
func (unsupportedNetworkOperations) Recover(context.Context, string, string, string, string) (bool, bool, error) {
	return false, false, unsupportedPlatformError()
}

func (unsupportedNetworkOperations) SetProxy(context.Context, string, int) error {
	return unsupportedPlatformError()
}
func (unsupportedNetworkOperations) RestoreProxy(context.Context, string) error {
	return unsupportedPlatformError()
}
func (unsupportedNetworkOperations) RestoreNetwork(context.Context, string) error {
	return unsupportedPlatformError()
}
