// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package toolchain

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestPlanInstallMissingPackageManagerReportsItems(t *testing.T) {
	_, err := PlanInstall("linux", "", "", func(string) (string, error) {
		return "", errExecNotFound
	})
	if err == nil {
		t.Fatal("PlanInstall succeeded without a package manager")
	}
	for _, item := range []string{"apt-get", "dnf", "pacman", "aircrack-ng", "hashcat", "hcxpcapngtool", "reaver", "bully"} {
		if !strings.Contains(err.Error(), item) {
			t.Errorf("missing-item error does not name %q: %v", item, err)
		}
	}
}

var errExecNotFound = errors.New("executable file not found")

func TestInstallExecutorPropagatesNamedFailures(t *testing.T) {
	packageErr := errors.New("package install failed")
	downloadErr := errors.New("verified download failed")
	executor := &InstallExecutor{
		Run: func(context.Context, string, ...string) error { return packageErr },
		Download: func(string) (string, error) {
			return "", downloadErr
		},
		Find:        func(string) string { return "" },
		ToolDir:     t.TempDir(),
		ResourceDir: t.TempDir(),
	}
	plan := InstallPlan{
		PackageManager: "apt-get",
		Packages:       []PackageInstall{{Name: "hashcat", Tools: []string{"hashcat"}}},
		Downloads:      []string{"chisel"},
	}
	err := executor.Execute(context.Background(), plan)
	if !errors.Is(err, packageErr) || !errors.Is(err, downloadErr) {
		t.Fatalf("Execute did not preserve causes: %v", err)
	}
	for _, item := range []string{"hashcat", "chisel", "installation incomplete"} {
		if !strings.Contains(err.Error(), item) {
			t.Errorf("failure does not identify %q: %v", item, err)
		}
	}
}

func TestEnsureToolDoesNotUseNetwork(t *testing.T) {
	oldTransport := http.DefaultTransport
	defer func() { http.DefaultTransport = oldTransport }()
	calls := 0
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("runtime attempted network access")
	})
	_, err := EnsureTool("nowifi-definitely-not-installed-runtime-tool")
	if err == nil {
		t.Fatal("EnsureTool unexpectedly found a nonexistent tool")
	}
	if calls != 0 {
		t.Fatalf("EnsureTool made %d network requests; want zero", calls)
	}
}

func TestInstallExecutorCreatesDiscoverableLinkWithoutChmod(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "system-tool")
	if err := os.WriteFile(source, []byte("system binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	toolDir := filepath.Join(root, "offline-bin")
	executor := &InstallExecutor{
		Run:         func(context.Context, string, ...string) error { return nil },
		Download:    func(string) (string, error) { return "", nil },
		Find:        func(string) string { return source },
		ToolDir:     toolDir,
		ResourceDir: filepath.Join(root, "resources"),
	}
	plan := InstallPlan{
		PackageManager: "brew",
		Packages:       []PackageInstall{{Name: "hashcat", Tools: []string{"hashcat"}}},
	}
	if err := executor.Execute(context.Background(), plan); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	link, err := os.Readlink(filepath.Join(toolDir, "hashcat"))
	if err != nil || link != source {
		t.Fatalf("offline link = %q, %v; want %q", link, err, source)
	}
	info, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("source permissions changed to %o", info.Mode().Perm())
	}
}

func TestLocalPasswordDataIsPrivateAndNonExecutable(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "passwords.txt")
	if err := os.WriteFile(source, []byte("local-password\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	executor := &InstallExecutor{
		Run:         func(context.Context, string, ...string) error { return nil },
		Download:    func(string) (string, error) { t.Fatal("unexpected corpus download"); return "", nil },
		Find:        func(string) string { return "" },
		ToolDir:     filepath.Join(root, "bin"),
		ResourceDir: filepath.Join(root, "resources"),
	}
	if err := executor.Execute(context.Background(), InstallPlan{PasswordFile: source}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	info, err := os.Stat(source)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("source permissions changed to %o", info.Mode().Perm())
	}
	destination := filepath.Join(root, "resources", "wordlists", "local.txt")
	info, err = os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("destination mode = %o; want 0600", info.Mode().Perm())
	}
}

func TestOfflineBundleContainsOnlyPreparedLocalFiles(t *testing.T) {
	root := t.TempDir()
	toolDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(toolDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(root, "offline.tar.gz")
	executor := &InstallExecutor{
		Run: func(context.Context, string, ...string) error { return nil },
		Download: func(name string) (string, error) {
			path := filepath.Join(toolDir, name)
			return path, os.WriteFile(path, []byte("verified binary"), 0o755)
		},
		Find: func(name string) string {
			path := filepath.Join(toolDir, name)
			if info, err := os.Stat(path); err == nil && info.Mode()&0o111 != 0 {
				return path
			}
			return ""
		},
		ToolDir:     toolDir,
		ResourceDir: filepath.Join(root, "resources"),
	}
	plan := InstallPlan{Platform: "linux", Downloads: []string{"chisel"}, OfflineBundle: bundle}
	if err := executor.Execute(context.Background(), plan); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	file, err := os.Open(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	entries := map[string]int64{}
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		entries[header.Name] = header.Mode
	}
	if entries["bin/chisel"] != 0o755 || entries["manifest.json"] != 0o644 {
		t.Fatalf("unexpected bundle entries or modes: %#v", entries)
	}
}
