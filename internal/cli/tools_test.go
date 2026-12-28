// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/MikkoParkkola/nowifi/internal/toolchain"
	"github.com/spf13/cobra"
)

func TestToolsInstallDryRunDoesNotExecute(t *testing.T) {
	calls := 0
	executor := &toolchain.InstallExecutor{
		Run: func(context.Context, string, ...string) error {
			calls++
			return nil
		},
		Download: func(string) (string, error) {
			calls++
			return "", nil
		},
		Find: func(string) string {
			calls++
			return ""
		},
	}
	cmd := &cobra.Command{}
	var output bytes.Buffer
	cmd.SetOut(&output)
	plan := toolchain.InstallPlan{
		Platform:       "linux",
		PackageManager: "apt-get",
		Packages:       []toolchain.PackageInstall{{Name: "hashcat", Tools: []string{"hashcat"}}},
		Downloads:      []string{"chisel"},
	}
	err := executeToolsInstallPlan(cmd, toolsInstallOptions{all: true, yes: true, dryRun: true}, plan, executor)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if calls != 0 {
		t.Fatalf("dry run performed %d installation operations", calls)
	}
	if !strings.Contains(output.String(), "hashcat") || !strings.Contains(output.String(), "no packages, downloads, files, or permissions were changed") {
		t.Fatalf("dry-run output omitted plan or no-change statement: %s", output.String())
	}
}
