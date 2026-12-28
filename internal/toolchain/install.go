// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package toolchain

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const DriverLimitation = "Wireless adapter drivers and monitor-mode/injection support are hardware- and OS-specific; no universal driver installation is attempted."

// PackageInstall describes one system package and the commands it provides.
type PackageInstall struct {
	Name  string
	Tools []string
}

// InstallPlan is the complete, explicitly online third-party installation plan.
type InstallPlan struct {
	Platform       string
	PackageManager string
	Packages       []PackageInstall
	Downloads      []string
	PasswordFile   string
	OfflineBundle  string
	Unavailable    []string
}

// Summary renders the plan without executing it.
func (p InstallPlan) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Online installation plan for %s (package manager: %s):\n", p.Platform, p.PackageManager)
	for _, pkg := range p.Packages {
		fmt.Fprintf(&b, "  system package %-18s -> %s\n", pkg.Name, strings.Join(pkg.Tools, ", "))
	}
	for _, name := range p.Downloads {
		fmt.Fprintf(&b, "  verified download %-13s -> %s\n", name, filepath.Join(ToolDir, name))
	}
	if p.PasswordFile != "" {
		fmt.Fprintf(&b, "  local password data       -> %s (mode 0600)\n", filepath.Join(homeDir(), ".nowifi", "wordlists", "local.txt"))
	} else {
		b.WriteString("  password data             -> built-in candidates only; no corpus download\n")
	}
	for _, item := range p.Unavailable {
		fmt.Fprintf(&b, "  unavailable on %s: %s\n", p.PackageManager, item)
	}
	if p.OfflineBundle != "" {
		fmt.Fprintf(&b, "  offline bundle            -> %s (downloaded tools and local password data only)\n", p.OfflineBundle)
	}
	b.WriteString("  " + DriverLimitation + "\n")
	return b.String()
}

// PlanInstall resolves the host package manager and builds a deterministic plan.
// The lookPath argument exists so callers can test unsupported hosts without
// changing PATH. Nil uses exec.LookPath.
func PlanInstall(platform, passwordFile, offlineBundle string, lookPath func(string) (string, error)) (InstallPlan, error) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	plan := InstallPlan{
		Platform:      platform,
		Downloads:     []string{"chisel", "hysteria", "cloudflared"},
		PasswordFile:  passwordFile,
		OfflineBundle: offlineBundle,
	}

	var managers []string
	switch platform {
	case "darwin":
		managers = []string{"brew"}
	case "linux":
		managers = []string{"apt-get", "dnf", "pacman"}
	default:
		return plan, fmt.Errorf("unsupported platform %q; missing all third-party tools: %s", platform, strings.Join(allInstallToolNames(), ", "))
	}

	for _, manager := range managers {
		if _, err := lookPath(manager); err == nil {
			plan.PackageManager = manager
			break
		}
	}
	if plan.PackageManager == "" {
		return plan, fmt.Errorf("no supported package manager found for %s (tried %s); missing system tools: %s", platform, strings.Join(managers, ", "), strings.Join(systemInstallToolNames(), ", "))
	}
	plan.Packages = packageCatalog(plan.PackageManager)
	plan.Unavailable = append(plan.Unavailable, "ntpescape (no published release binaries; install while online: git clone https://github.com/evallen/ntpescape.git && cd ntpescape && make build)")
	if plan.PackageManager == "brew" {
		plan.Unavailable = append(plan.Unavailable, "bully (no supported Homebrew package; use a local package if available)")
	}
	if passwordFile != "" {
		info, err := os.Stat(passwordFile)
		if err != nil {
			return plan, fmt.Errorf("local password file %s: %w", passwordFile, err)
		}
		if !info.Mode().IsRegular() {
			return plan, fmt.Errorf("local password file %s is not a regular file", passwordFile)
		}
	}
	return plan, nil
}

func packageCatalog(manager string) []PackageInstall {
	packages := []PackageInstall{
		{Name: "aircrack-ng", Tools: []string{"aircrack-ng"}},
		{Name: "hashcat", Tools: []string{"hashcat"}},
		{Name: "hcxtools", Tools: []string{"hcxpcapngtool"}},
		{Name: "hcxdumptool", Tools: []string{"hcxdumptool"}},
		{Name: "reaver", Tools: []string{"reaver"}},
		{Name: "iodine", Tools: []string{"iodine"}},
		{Name: "hans", Tools: []string{"hans"}},
		{Name: "dnscrypt-proxy", Tools: []string{"dnscrypt-proxy"}},
	}
	if manager != "brew" {
		packages = append(packages, PackageInstall{Name: "bully", Tools: []string{"bully"}})
	}
	return packages
}

func systemInstallToolNames() []string {
	names := []string{"aircrack-ng", "hashcat", "hcxpcapngtool", "hcxdumptool", "reaver", "bully", "iodine", "hans", "dnscrypt-proxy", "ntpescape"}
	return names
}

func allInstallToolNames() []string {
	return append(systemInstallToolNames(), "chisel", "hysteria", "cloudflared")
}

// InstallExecutor performs an InstallPlan. Function fields make side effects
// deterministic in tests; NewInstallExecutor supplies production operations.
type InstallExecutor struct {
	Run         func(context.Context, string, ...string) error
	Download    func(string) (string, error)
	Find        func(string) string
	ToolDir     string
	ResourceDir string
}

// NewInstallExecutor returns an executor using the verified downloader and the
// same offline-searchable tool directory as the rest of nowifi.
func NewInstallExecutor() *InstallExecutor {
	return &InstallExecutor{
		Run: func(ctx context.Context, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			return cmd.Run()
		},
		Download:    DownloadTool,
		Find:        FindTool,
		ToolDir:     ToolDir,
		ResourceDir: filepath.Join(homeDir(), ".nowifi"),
	}
}

// Execute installs every planned item and returns an itemized error if any
// package, download, local resource, or final discovery check fails.
func (e *InstallExecutor) Execute(ctx context.Context, plan InstallPlan) error {
	var failures []error
	for _, pkg := range plan.Packages {
		name, args := packageCommand(plan.PackageManager, pkg.Name)
		if err := e.Run(ctx, name, args...); err != nil {
			failures = append(failures, fmt.Errorf("%s (provides %s): %w", pkg.Name, strings.Join(pkg.Tools, ", "), err))
		}
	}

	for _, name := range plan.Downloads {
		if isExecutable(filepath.Join(e.ToolDir, name)) {
			continue
		}
		if plan.OfflineBundle == "" && e.Find(name) != "" {
			continue
		}
		if _, err := e.Download(name); err != nil {
			failures = append(failures, fmt.Errorf("%s verified download: %w", name, err))
		} else if e.Find(name) == "" {
			failures = append(failures, fmt.Errorf("%s: still missing after verified download", name))
		}
	}

	if plan.PasswordFile != "" {
		if err := copyLocalPasswordFile(plan.PasswordFile, filepath.Join(e.ResourceDir, "wordlists", "local.txt")); err != nil {
			failures = append(failures, fmt.Errorf("local password data: %w", err))
		}
	}

	for _, pkg := range plan.Packages {
		for _, name := range pkg.Tools {
			path := e.installedPath(name)
			if path == "" {
				failures = append(failures, fmt.Errorf("%s: still missing after installing package %s", name, pkg.Name))
				continue
			}
			if err := e.makeDiscoverable(name, path); err != nil {
				failures = append(failures, fmt.Errorf("%s offline discovery: %w", name, err))
			}
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("installation incomplete:\n%w", errors.Join(failures...))
	}
	if plan.OfflineBundle != "" {
		if err := e.writeOfflineBundle(plan); err != nil {
			return fmt.Errorf("offline bundle: %w", err)
		}
	}
	return nil
}

func packageCommand(manager, pkg string) (string, []string) {
	var args []string
	switch manager {
	case "brew":
		return "brew", []string{"install", pkg}
	case "apt-get":
		args = []string{"install", "-y", pkg}
	case "dnf":
		args = []string{"install", "-y", pkg}
	case "pacman":
		args = []string{"-S", "--needed", "--noconfirm", pkg}
	default:
		return "", nil
	}
	if os.Geteuid() != 0 {
		return "sudo", append([]string{manager}, args...)
	}
	return manager, args
}

func (e *InstallExecutor) installedPath(name string) string {
	if path := e.Find(name); path != "" {
		return path
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"} {
		path := filepath.Join(dir, name)
		if isExecutable(path) {
			return path
		}
	}
	return ""
}

func (e *InstallExecutor) makeDiscoverable(name, path string) error {
	if filepath.Dir(path) == e.ToolDir {
		return nil
	}
	if err := os.MkdirAll(e.ToolDir, 0o755); err != nil {
		return err
	}
	link := filepath.Join(e.ToolDir, name)
	if isExecutable(link) {
		return nil
	}
	if info, err := os.Lstat(link); err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("%s exists and is not an executable tool", link)
		}
		if err := os.Remove(link); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(path, link)
}

func copyLocalPasswordFile(source, destination string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(destination), ".local-passwords-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, destination)
}

func (e *InstallExecutor) writeOfflineBundle(plan InstallPlan) error {
	if err := os.MkdirAll(filepath.Dir(plan.OfflineBundle), 0o755); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(plan.OfflineBundle), ".nowifi-bundle-*")
	if err != nil {
		return err
	}
	tmpPath := file.Name()
	defer func() {
		_ = file.Close()
		_ = os.Remove(tmpPath)
	}()
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	manifest := map[string]any{
		"platform": plan.Platform,
		"contents": "verified downloadable tools and optional local password data; system packages and drivers are not portable",
		"tools":    plan.Downloads,
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := writeTarBytes(tw, "manifest.json", encoded, 0o644); err != nil {
		return err
	}
	for _, name := range plan.Downloads {
		if err := writeTarFile(tw, filepath.Join(e.ToolDir, name), "bin/"+name, 0o755); err != nil {
			return err
		}
	}
	if plan.PasswordFile != "" {
		if err := writeTarFile(tw, filepath.Join(e.ResourceDir, "wordlists", "local.txt"), "wordlists/local.txt", 0o600); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, plan.OfflineBundle)
}

func writeTarFile(tw *tar.Writer, source, name string, mode int64) error {
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", source)
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: info.Size(), ModTime: info.ModTime()}); err != nil {
		return err
	}
	_, err = io.Copy(tw, file)
	return err
}

func writeTarBytes(tw *tar.Writer, name string, data []byte, mode int64) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data))}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// ToolCheck is one stable JSON status entry.
type ToolCheck struct {
	Name         string `json:"name"`
	Installed    bool   `json:"installed"`
	Path         string `json:"path,omitempty"`
	Downloadable bool   `json:"downloadable"`
	InstallHint  string `json:"install_hint,omitempty"`
}

// CheckTools returns sorted status, including installer-only tools such as bully.
func CheckTools() []ToolCheck {
	statuses := ListTools()
	names := allInstallToolNames()
	for name := range statuses {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := make(map[string]bool, len(names))
	checks := make([]ToolCheck, 0, len(names))
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		status := statuses[name]
		hint := status.InstallHint
		if hint == "" {
			hint = "nowifi tools install --all --yes (run while online)"
		}
		checks = append(checks, ToolCheck{
			Name:         name,
			Installed:    status.Installed,
			Path:         status.Path,
			Downloadable: status.Downloadable,
			InstallHint:  hint,
		})
	}
	return checks
}
