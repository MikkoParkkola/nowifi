// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/MikkoParkkola/nowifi/internal/privilege"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: nowifi-helper --serve|--install|--uninstall")
	}
	switch args[0] {
	case "--serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return privilege.Serve(ctx, privilege.DefaultPaths())
	case "--install":
		return privilege.InstallRoot(context.Background())
	case "--uninstall":
		return privilege.UninstallRoot(context.Background())
	default:
		return errors.New("usage: nowifi-helper --serve|--install|--uninstall")
	}
}
