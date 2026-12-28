//go:build darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// InstallWithAdministrator asks macOS for administrator authorization, then
// runs the fixed helper executable's root installer. No IPC client can invoke
// this path or supply its executable name.
func InstallWithAdministrator(ctx context.Context) error {
	source, err := authorizationHelper(false)
	if err != nil {
		return err
	}
	return runAdministratorCommand(ctx, source, "--install")
}

func UninstallWithAdministrator(ctx context.Context) error {
	source, err := authorizationHelper(true)
	if err != nil {
		return err
	}
	return runAdministratorCommand(ctx, source, "--uninstall")
}

func authorizationHelper(uninstall bool) (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate nowifi executable: %w", err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return "", err
	}
	source := filepath.Join(filepath.Dir(executable), HelperName)
	if uninstall {
		if _, err := os.Stat(source); os.IsNotExist(err) {
			source = DefaultPaths().Helper
		}
	}
	info, err := os.Stat(source)
	if err != nil {
		return "", fmt.Errorf("locate %s: %w", HelperName, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", errors.New("privileged helper executable is invalid")
	}
	return source, nil
}

func runAdministratorCommand(ctx context.Context, executable, action string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	command := shellQuote(executable) + " " + action
	script := "do shell script " + appleScriptQuote(command) + " with administrator privileges"
	if err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script).Run(); err != nil {
		return errors.New("macOS administrator authorization failed or was cancelled")
	}
	return nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func appleScriptQuote(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
}

// InstallRoot is called only by nowifi-helper --install after macOS has
// authorized the process. It installs fixed files and starts one launchd job.
func InstallRoot(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("helper installation requires root")
	}
	source, err := os.Executable()
	if err != nil {
		return err
	}
	paths := DefaultPaths()
	if err := copyRootExecutable(source, paths.Helper); err != nil {
		return fmt.Errorf("install privileged helper: %w", err)
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array><string>%s</string><string>--serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
`, Label, paths.Helper)
	if err := writeRootFile(paths.Plist, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("install launchd plist: %w", err)
	}
	// Replace an older loaded instance without treating an absent job as an
	// error. The arguments are fixed; no shell interprets launchd input.
	_ = exec.CommandContext(ctx, "/bin/launchctl", "bootout", "system/"+Label).Run()
	if err := exec.CommandContext(ctx, "/bin/launchctl", "bootstrap", "system", paths.Plist).Run(); err != nil {
		return errors.New("launchd could not start the privileged helper")
	}
	return nil
}

func UninstallRoot(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("helper removal requires root")
	}
	paths := DefaultPaths()
	ops := darwinNetworkOperations{paths: paths, run: fixedCommandRunner{}}
	if err := ops.restoreSavedProxy(ctx); err != nil {
		return fmt.Errorf("restore proxy before uninstall: %w", err)
	}
	_ = exec.CommandContext(ctx, "/bin/launchctl", "bootout", "system/"+Label).Run()
	for _, path := range []string{paths.Plist, paths.Helper} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	for _, path := range []string{filepath.Dir(paths.Socket), paths.StateDir} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return nil
}

func copyRootExecutable(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("helper source is not a regular file")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(destination), ".nowifi-helper-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if _, err := io.Copy(temp, input); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Chmod(0o755); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Chown(0, 0); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, destination)
}

func writeRootFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".nowifi-install-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Chown(0, 0); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}
