// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// updateTestServer serves a fake GitHub release feed plus its assets. The
// tarball it serves contains nowifi-<platform> (and the darwin helper), and
// the checksums file may be corrupted by corruptTarball.
type updateTestServer struct {
	t         *testing.T
	server    *httptest.Server
	downloads int
	corrupt   bool
	latestTag string
}

func newUpdateTestServer(t *testing.T, latestTag string) *updateTestServer {
	t.Helper()
	s := &updateTestServer{t: t, latestTag: latestTag}
	s.server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.server.Close)
	return s
}

// platform returns the release platform name for the test binary itself.
func updateTestPlatform() string {
	return runtime.GOOS + "-" + runtime.GOARCH
}

// buildUpdateTarball writes a release tarball with the platform binaries and
// returns its bytes.
func buildUpdateTarball(t *testing.T) []byte {
	t.Helper()
	platform := updateTestPlatform()
	entries := []struct{ name, body string }{
		{"nowifi-" + platform, "new-main-binary"},
		{"nowifi-helper-" + platform, "new-helper-binary"},
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (s *updateTestServer) tarball() []byte {
	data := buildUpdateTarball(s.t)
	if s.corrupt {
		data = append(data, 0x00)
	}
	return data
}

// checksums returns the checksums file content, always describing the
// uncorrupted tarball so a corrupt download fails verification.
func (s *updateTestServer) checksums() string {
	sum := sha256.Sum256(buildUpdateTarball(s.t))
	return hex.EncodeToString(sum[:]) + "  nowifi-" + updateTestPlatform() + ".tar.gz\n"
}

func (s *updateTestServer) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/latest" || strings.HasPrefix(r.URL.Path, "/tags/"):
		release := map[string]any{
			"tag_name": s.latestTag,
			"assets": []map[string]string{
				map[string]string{"name": "nowifi-" + updateTestPlatform() + ".tar.gz", "browser_download_url": s.server.URL + "/download/nowifi-" + updateTestPlatform() + ".tar.gz"},
				map[string]string{"name": checksumsAssetName, "browser_download_url": s.server.URL + "/download/" + checksumsAssetName},
				map[string]string{"name": bundleAssetName, "browser_download_url": s.server.URL + "/download/" + bundleAssetName},
			},
		}
		body, _ := json.Marshal(release)
		_, _ = w.Write(body)
	case strings.HasPrefix(r.URL.Path, "/download/nowifi-"):
		s.downloads++
		_, _ = w.Write(s.tarball())
	case strings.HasSuffix(r.URL.Path, checksumsAssetName):
		s.downloads++
		_, _ = w.Write([]byte(s.checksums()))
	case strings.HasSuffix(r.URL.Path, bundleAssetName):
		s.downloads++
		_, _ = w.Write([]byte(`{"signed":"bundle"}`))
	default:
		http.NotFound(w, r)
	}
}

// runUpdateForTest resets the update command's injectable state, runs
// runUpdate with the given flags, and returns the captured output.
type updateTestOptions struct {
	apiBase      string
	targetTag    string // running version reported by SetVersion
	versionFlag  string // value of the --version flag
	yes          bool
	exePath      string
	homeDir      string
	cosignScript string // path to a fake cosign; "" keeps discovery failing
}

func runUpdateForTest(t *testing.T, opts updateTestOptions) (string, error) {
	t.Helper()
	savedVersion, savedAPIBase, savedTarget, savedYes := version, updateAPIBase, updateTarget, updateYes
	savedCosign, savedExe, savedHome := cosignLookPath, updateExecutablePath, updateUserHomeDir
	t.Cleanup(func() {
		SetVersion(savedVersion)
		updateAPIBase, updateTarget, updateYes = savedAPIBase, savedTarget, savedYes
		cosignLookPath, updateExecutablePath, updateUserHomeDir = savedCosign, savedExe, savedHome
	})

	SetVersion(opts.targetTag)
	updateAPIBase = opts.apiBase
	updateTarget = opts.versionFlag
	updateYes = opts.yes
	if opts.cosignScript == "" {
		cosignLookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	} else {
		cosignLookPath = func(string) (string, error) { return opts.cosignScript, nil }
	}
	updateExecutablePath = func() (string, error) { return opts.exePath, nil }
	updateUserHomeDir = func() (string, error) { return opts.homeDir, nil }

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	err := runUpdate(cmd, nil)
	return out.String(), err
}

// writeUpdateFakeCosign creates a shell script that records its arguments and
// exits with the given status.
func writeUpdateFakeCosign(t *testing.T, dir, status string) string {
	t.Helper()
	script := filepath.Join(dir, "cosign")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + filepath.Join(dir, "cosign-args.txt") + "\nexit " + status + "\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

// setupUpdateInstallDir creates a fake install directory holding a running
// nowifi binary and returns its path.
func setupUpdateInstallDir(t *testing.T, dir string) string {
	t.Helper()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "nowifi")
	if err := os.WriteFile(binPath, []byte("old-main-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return binPath
}

func TestUpdateDevVersionRefuses(t *testing.T) {
	srv := newUpdateTestServer(t, "v1.2.3")
	binPath := setupUpdateInstallDir(t, t.TempDir())
	out, err := runUpdateForTest(t, updateTestOptions{apiBase: srv.server.URL, targetTag: "dev", exePath: binPath, homeDir: t.TempDir()})
	if err != nil {
		t.Fatalf("dev version should exit cleanly: %v", err)
	}
	if srv.downloads != 0 {
		t.Fatalf("dev refusal should not download anything (%d downloads)", srv.downloads)
	}
	if !strings.Contains(out, "--version") || !strings.Contains(out, "install.sh") {
		t.Fatalf("dev refusal should point at --version or reinstall: %s", out)
	}
}

func TestUpdateUpToDateDetection(t *testing.T) {
	srv := newUpdateTestServer(t, "v1.2.3")
	binPath := setupUpdateInstallDir(t, t.TempDir())
	out, err := runUpdateForTest(t, updateTestOptions{apiBase: srv.server.URL, targetTag: "v1.2.3", exePath: binPath, homeDir: t.TempDir()})
	if err != nil {
		t.Fatalf("up-to-date check failed: %v", err)
	}
	if !strings.Contains(out, "nowifi v1.2.3 is the latest release") {
		t.Fatalf("up-to-date message missing: %s", out)
	}
	if srv.downloads != 0 {
		t.Fatalf("up-to-date run should not download assets (%d downloads)", srv.downloads)
	}
}

func TestUpdateVersionFlagForcesReinstall(t *testing.T) {
	srv := newUpdateTestServer(t, "v1.2.3")
	dir := t.TempDir()
	binPath := setupUpdateInstallDir(t, dir)
	out, err := runUpdateForTest(t, updateTestOptions{apiBase: srv.server.URL, targetTag: "1.2.3", versionFlag: "v1.2.3", yes: true, exePath: binPath, homeDir: dir})
	if err != nil {
		t.Fatalf("--version should reinstall an equal version: %v", err)
	}
	if srv.downloads == 0 {
		t.Fatal("--version reinstall should download the release assets")
	}
	data, readErr := os.ReadFile(binPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != "new-main-binary" {
		t.Fatalf("forced reinstall did not replace the binary: %q", data)
	}
	if !strings.Contains(out, "updated "+binPath+" to v1.2.3") {
		t.Fatalf("reinstall output missing update line: %s", out)
	}
}

func TestUpdateChecksumMismatchAborts(t *testing.T) {
	srv := newUpdateTestServer(t, "v1.2.3")
	srv.corrupt = true
	dir := t.TempDir()
	binPath := setupUpdateInstallDir(t, dir)
	_, err := runUpdateForTest(t, updateTestOptions{apiBase: srv.server.URL, targetTag: "old", yes: true, exePath: binPath, homeDir: dir})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("checksum mismatch should abort the update, got: %v", err)
	}
	data, readErr := os.ReadFile(binPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != "old-main-binary" {
		t.Fatalf("aborted update modified the installed binary: %q", data)
	}
	if _, statErr := os.Stat(binPath + ".new"); !os.IsNotExist(statErr) {
		t.Fatalf("aborted update left a staged binary: %v", statErr)
	}
}

func TestUpdateCosignMissingWarns(t *testing.T) {
	srv := newUpdateTestServer(t, "v1.2.3")
	dir := t.TempDir()
	binPath := setupUpdateInstallDir(t, dir)
	out, err := runUpdateForTest(t, updateTestOptions{apiBase: srv.server.URL, targetTag: "old", yes: true, exePath: binPath, homeDir: dir})
	if err != nil {
		t.Fatalf("missing cosign should not abort: %v", err)
	}
	if !strings.Contains(out, "signature check skipped") || !strings.Contains(out, "checksums still enforced") {
		t.Fatalf("missing cosign should print the skip warning: %s", out)
	}
	data, readErr := os.ReadFile(binPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != "new-main-binary" {
		t.Fatalf("install did not replace the binary: %q", data)
	}
}

func TestUpdateCosignFailureAborts(t *testing.T) {
	srv := newUpdateTestServer(t, "v1.2.3")
	dir := t.TempDir()
	binPath := setupUpdateInstallDir(t, dir)
	script := writeUpdateFakeCosign(t, dir, "1")
	_, err := runUpdateForTest(t, updateTestOptions{apiBase: srv.server.URL, targetTag: "old", yes: true, exePath: binPath, homeDir: dir, cosignScript: script})
	if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("failing cosign should abort the update, got: %v", err)
	}
	data, readErr := os.ReadFile(binPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != "old-main-binary" {
		t.Fatalf("failed signature verification must not install: %q", data)
	}
}

func TestUpdateInstallsSuccessfully(t *testing.T) {
	srv := newUpdateTestServer(t, "v1.2.3")
	dir := t.TempDir()
	binPath := setupUpdateInstallDir(t, dir)
	script := writeUpdateFakeCosign(t, dir, "0")
	out, err := runUpdateForTest(t, updateTestOptions{apiBase: srv.server.URL, targetTag: "old", yes: true, exePath: binPath, homeDir: dir, cosignScript: script})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}

	data, readErr := os.ReadFile(binPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(data) != "new-main-binary" {
		t.Fatalf("installed binary has unexpected content: %q", data)
	}
	info, statErr := os.Stat(binPath)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary permissions: %v", info.Mode().Perm())
	}
	previous, readErr := os.ReadFile(binPath + ".previous")
	if readErr != nil {
		t.Fatalf("previous binary not kept: %v", readErr)
	}
	if string(previous) != "old-main-binary" {
		t.Fatalf("previous binary has unexpected content: %q", previous)
	}
	if _, statErr := os.Stat(binPath + ".new"); !os.IsNotExist(statErr) {
		t.Fatalf("staged binary was not renamed into place: %v", statErr)
	}

	rawArgs, readErr := os.ReadFile(filepath.Join(dir, "cosign-args.txt"))
	if readErr != nil {
		t.Fatalf("fake cosign did not run: %v", readErr)
	}
	args := strings.Fields(string(rawArgs))
	want := []string{
		"verify-blob",
		"--bundle",
		"", // bundle path is a temp file
		"--certificate-identity-regexp",
		cosignIdentityRE,
		"--certificate-oidc-issuer",
		cosignOIDCIssuer,
		"", // checksums path is a temp file
	}
	if len(args) != len(want) {
		t.Fatalf("cosign arguments: got %d, want %d: %q", len(args), len(want), args)
	}
	for i, expected := range want {
		if expected == "" {
			if !filepath.IsAbs(args[i]) || !strings.Contains(args[i], "nowifi-update") {
				t.Fatalf("cosign argument %d should be a temp file path, got %q", i, args[i])
			}
			continue
		}
		if args[i] != expected {
			t.Fatalf("cosign argument %d = %q, want %q", i, args[i], expected)
		}
	}
	if !strings.Contains(out, "updated "+binPath+" to v1.2.3") {
		t.Fatalf("install output should name the updated path and version: %s", out)
	}
	if !strings.Contains(out, "Restart any running nowifi processes.") {
		t.Fatalf("install output should tell the user to restart: %s", out)
	}
}

func TestUpdateTargetsSpecificReleaseTag(t *testing.T) {
	var requested string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = r.URL.Path
		base := "http://" + r.Host
		release := map[string]any{"tag_name": "v0.17.0", "assets": []map[string]string{
			map[string]string{"name": "nowifi-" + updateTestPlatform() + ".tar.gz", "browser_download_url": base + "/download/nowifi-" + updateTestPlatform() + ".tar.gz"},
		}}
		body, _ := json.Marshal(release)
		_, _ = w.Write(body)
	}))
	defer server.Close()
	dir := t.TempDir()
	binPath := setupUpdateInstallDir(t, dir)
	_, err := runUpdateForTest(t, updateTestOptions{apiBase: server.URL, targetTag: "v0.17.0", versionFlag: "v0.17.0", yes: true, exePath: binPath, homeDir: dir})
	if err == nil || !strings.Contains(err.Error(), "does not list the required asset") {
		t.Fatalf("release without the required assets should fail with an asset error, got: %v", err)
	}
	if !strings.HasSuffix(requested, "/tags/v0.17.0") {
		t.Fatalf("--version should query the tagged release endpoint, got: %s", requested)
	}
}

func TestUpdateVersionComparison(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"1.10.0", "1.9.9", 1},
		{"2.0.0", "1.99.99", 1},
		{"1.2", "1.2.3", -1}, // non-semver falls back to string comparison
		{"dev", "1.2.3", 1},
		{"1.2.3", "dev", -1},
	}
	for _, c := range cases {
		if got := compareUpdateVersions(c.a, c.b); got != c.want {
			t.Errorf("compareUpdateVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if !updateVersionEqual("0.17.0", "v0.17.0") {
		t.Error("updateVersionEqual should ignore the leading v")
	}
}
