// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package cli

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// The update command fetches a signed release from GitHub, verifies the
// tarball checksum (and its signature when cosign is available), and replaces
// the installed binary atomically. Network and filesystem seams are package
// variables so tests can inject a fake release server and fake install paths.

var (
	// updateAPIBase is the GitHub releases API root; tests point it at an
	// httptest server.
	updateAPIBase = "https://api.github.com/repos/MikkoParkkola/nowifi/releases"
	// cosignLookPath locates the cosign binary; tests inject a fake.
	cosignLookPath = exec.LookPath
	// updateExecutablePath resolves the running binary; tests inject a path.
	updateExecutablePath = func() (string, error) {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("locate the running binary: %w", err)
		}
		resolved, err := filepath.EvalSymlinks(exe)
		if err != nil {
			return "", fmt.Errorf("resolve the running binary path: %w", err)
		}
		return resolved, nil
	}
	// updateUserHomeDir returns the user's home directory; tests inject one.
	updateUserHomeDir = os.UserHomeDir
)

var (
	updateYes    bool
	updateTarget string
)

// updateTagRE restricts --version to release tag shapes so the value is safe
// to embed in an API URL.
var updateTagRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

// cosignIdentityRE accepts only workflow identities from this repository's
// release workflow tags.
const (
	cosignIdentityRE   = `^https://github\.com/MikkoParkkola/nowifi/\.github/workflows/release\.yml@refs/tags/`
	cosignOIDCIssuer   = "https://token.actions.githubusercontent.com"
	updateMaxFileSize  = 100 << 20 // 100 MiB per downloaded asset
	updateMaxEntrySize = 256 << 20 // 256 MiB per tarball entry, bounds extraction
	updateHTTPTimeout  = 30 * time.Second
	checksumsAssetName = "checksums.sha256"
	bundleAssetName    = "checksums.sha256.sigstore.json"
)

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update nowifi to the latest release",
	Long: `Update nowifi to the latest release.

Downloads the release tarball, verifies its SHA-256 checksum against the
release's checksums file, and verifies the checksum file signature with
cosign when it is installed. The previous binary is kept next to the new
one for rollback.

  nowifi update --version v0.17.0  Install a specific release
  nowifi update --yes              Skip the confirmation prompt`,
	Args: cobra.NoArgs,
	RunE: runUpdate,
}

func init() {
	updateCmd.Flags().BoolVar(&updateYes, "yes", false, "Update without an interactive confirmation")
	updateCmd.Flags().StringVar(&updateTarget, "version", "", "Install this release tag (for example v0.17.0) instead of the latest")
}

// updateRelease mirrors the GitHub release API response fields nowifi needs.
type updateRelease struct {
	TagName string               `json:"tag_name"`
	Assets  []updateReleaseAsset `json:"assets"`
}

// updateReleaseAsset is one downloadable file attached to a release.
type updateReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// updateInstall describes one binary replacement: which file was extracted
// from the tarball and where it belongs on this machine.
type updateInstall struct {
	source string
	path   string
}

func runUpdate(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	current := strings.TrimPrefix(strings.TrimSpace(version), "v")

	if current == "dev" && updateTarget == "" {
		fmt.Fprintln(out, "This nowifi build reports no release version (dev).")
		fmt.Fprintln(out, "Install a specific release with `nowifi update --version v0.17.0`,")
		fmt.Fprintln(out, "or reinstall the latest release with install.sh.")
		return nil
	}

	if updateTarget != "" && !updateTagRE.MatchString(updateTarget) {
		return fmt.Errorf("--version must be a release tag like v0.17.0, got %q", updateTarget)
	}

	release, err := fetchUpdateRelease(ctx, updateTarget)
	if err != nil {
		return err
	}
	target := strings.TrimPrefix(release.TagName, "v")

	if updateTarget == "" && updateVersionEqual(current, target) {
		fmt.Fprintf(out, "nowifi v%s is the latest release\n", target)
		return nil
	}

	platformName, err := updatePlatformName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	tarballName := "nowifi-" + platformName + ".tar.gz"
	assets := map[string]string{}
	for _, asset := range release.Assets {
		assets[asset.Name] = asset.BrowserDownloadURL
	}
	tarballURL, checksumsURL, bundleURL, err := requireUpdateAssets(assets, tarballName)
	if err != nil {
		return err
	}

	targets, err := planUpdateInstalls(platformName)
	if err != nil {
		return err
	}

	if !updateYes {
		fmt.Fprintf(out, "  Updating nowifi: v%s -> v%s\n", current, target)
		for _, t := range targets {
			fmt.Fprintf(out, "  install: %s\n", t.path)
		}
		fmt.Fprint(out, "  Proceed with the update? [y/N] ")
		answer, readErr := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if readErr != nil {
			return fmt.Errorf("read confirmation: %w (rerun with --yes for a non-interactive update)", readErr)
		}
		if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
			return errors.New("update cancelled; nothing was changed")
		}
	}

	workDir, err := os.MkdirTemp("", "nowifi-update-")
	if err != nil {
		return fmt.Errorf("create a temporary directory: %w", err)
	}
	defer os.RemoveAll(workDir)

	client := &http.Client{Timeout: updateHTTPTimeout}
	tarballPath, err := downloadUpdateFile(ctx, client, tarballURL, workDir)
	if err != nil {
		return err
	}
	checksumsPath, err := downloadUpdateFile(ctx, client, checksumsURL, workDir)
	if err != nil {
		return err
	}
	bundlePath, err := downloadUpdateFile(ctx, client, bundleURL, workDir)
	if err != nil {
		return err
	}

	if err := verifyUpdateChecksum(tarballPath, checksumsPath, tarballName); err != nil {
		return err
	}
	if err := verifyUpdateSignature(ctx, bundlePath, checksumsPath, out); err != nil {
		return err
	}

	extractDir := filepath.Join(workDir, "extracted")
	if err := extractUpdateTarball(tarballPath, extractDir, platformName); err != nil {
		return err
	}

	for _, t := range targets {
		if err := installUpdatedBinary(filepath.Join(extractDir, t.source), t.path); err != nil {
			return err
		}
		fmt.Fprintf(out, "  updated %s to v%s\n", t.path, target)
	}
	fmt.Fprintln(out, "Restart any running nowifi processes.")
	return nil
}

// fetchUpdateRelease queries the GitHub releases API for the latest release,
// or the release tagged with --version when one was given.
func fetchUpdateRelease(ctx context.Context, tag string) (*updateRelease, error) {
	endpoint := updateAPIBase + "/latest"
	if tag != "" {
		endpoint = updateAPIBase + "/tags/" + tag
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build the release lookup request: %w", err)
	}
	resp, err := (&http.Client{Timeout: updateHTTPTimeout}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("query the nowifi release feed at %s: %w", updateAPIBase, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		what := "latest release"
		if tag != "" {
			what = "release " + tag
		}
		return nil, fmt.Errorf("GitHub reported HTTP %d looking up the %s; check your connection or the release tag", resp.StatusCode, what)
	}
	var release updateRelease
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return nil, fmt.Errorf("parse the release feed response: %w", err)
	}
	if release.TagName == "" || len(release.Assets) == 0 {
		return nil, errors.New("the release feed returned no usable release; check https://github.com/MikkoParkkola/nowifi/releases")
	}
	return &release, nil
}

// updatePlatformName maps GOOS/GOARCH to the release platform suffix used by
// the Makefile, goreleaser, and install.sh.
func updatePlatformName(goos, goarch string) (string, error) {
	name := goos + "-" + goarch
	switch name {
	case "darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64":
		return name, nil
	default:
		return "", fmt.Errorf("no prebuilt nowifi release for %s; build from source with `make build`", name)
	}
}

// requireUpdateAssets resolves the three required asset download URLs and
// validates their schemes.
func requireUpdateAssets(assets map[string]string, tarballName string) (tarball, checksums, bundle string, err error) {
	for _, name := range []string{tarballName, checksumsAssetName, bundleAssetName} {
		if assets[name] == "" {
			return "", "", "", fmt.Errorf("the latest release does not list the required asset %s", name)
		}
	}
	tarball = assets[tarballName]
	checksums = assets[checksumsAssetName]
	bundle = assets[bundleAssetName]
	for name, raw := range map[string]string{tarballName: tarball, checksumsAssetName: checksums, bundleAssetName: bundle} {
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
			return "", "", "", fmt.Errorf("the release lists an unusable download URL for %s", name)
		}
	}
	return tarball, checksums, bundle, nil
}

// planUpdateInstalls determines which installed files the update replaces:
// the CLI binary in its install directory, plus the macOS app bundle core and
// helper when that bundle is present.
func planUpdateInstalls(platformName string) ([]updateInstall, error) {
	exePath, err := updateExecutablePath()
	if err != nil {
		return nil, err
	}
	installDir := filepath.Dir(exePath)
	mainPath := filepath.Join(installDir, "nowifi")
	if _, err := os.Stat(mainPath); err != nil {
		return nil, fmt.Errorf("no nowifi binary found at %s; reinstall with install.sh, then run `nowifi update`", mainPath)
	}
	targets := []updateInstall{{source: "nowifi-" + platformName, path: mainPath}}

	if runtime.GOOS == "darwin" {
		home, err := updateUserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("locate the home directory: %w", err)
		}
		macOSDir := filepath.Join(home, "Applications", "Nowifi.app", "Contents", "MacOS")
		corePath := filepath.Join(macOSDir, "nowifi-core")
		if _, err := os.Stat(corePath); err == nil {
			targets = append(targets,
				updateInstall{source: "nowifi-" + platformName, path: corePath},
				updateInstall{source: "nowifi-helper-" + platformName, path: filepath.Join(macOSDir, "nowifi-helper")},
			)
		}
	}
	return targets, nil
}

// downloadUpdateFile streams one release asset to a temp file, refusing
// files larger than updateMaxFileSize.
func downloadUpdateFile(ctx context.Context, client *http.Client, rawURL, dir string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("build the download request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", assetDisplayName(rawURL), err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", assetDisplayName(rawURL), resp.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, "asset-")
	if err != nil {
		return "", fmt.Errorf("create a temporary download file: %w", err)
	}
	name := tmp.Name()
	written, err := io.Copy(tmp, io.LimitReader(resp.Body, updateMaxFileSize+1))
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(name)
		return "", fmt.Errorf("download %s: %w", assetDisplayName(rawURL), err)
	}
	if written > updateMaxFileSize {
		_ = os.Remove(name)
		return "", fmt.Errorf("download %s: asset exceeds the %d MiB download limit", assetDisplayName(rawURL), updateMaxFileSize>>20)
	}
	return name, nil
}

// assetDisplayName turns a download URL into the bare asset name for user
// -facing messages (URLs are never echoed verbatim).
func assetDisplayName(rawURL string) string {
	if parsed, err := url.Parse(rawURL); err == nil {
		return filepath.Base(parsed.Path)
	}
	return "release asset"
}

// checksumFor extracts the expected digest for name from a sha256sum-style
// checksums file ("<hash>  <name>" per line).
func checksumFor(checksums []byte, name string) (string, bool) {
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if strings.TrimPrefix(fields[1], "*") == name {
			return strings.ToLower(fields[0]), true
		}
	}
	return "", false
}

// verifyUpdateChecksum hashes the downloaded tarball and compares it with the
// entry the release's checksums file lists for it.
func verifyUpdateChecksum(tarballPath, checksumsPath, tarballName string) error {
	checksums, err := os.ReadFile(checksumsPath)
	if err != nil {
		return fmt.Errorf("read the downloaded checksums file: %w", err)
	}
	expected, ok := checksumFor(checksums, tarballName)
	if !ok {
		return fmt.Errorf("the release checksums file has no entry for %s", tarballName)
	}
	file, err := os.Open(tarballPath)
	if err != nil {
		return fmt.Errorf("open the downloaded tarball: %w", err)
	}
	defer func() { _ = file.Close() }()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return fmt.Errorf("hash the downloaded tarball: %w", err)
	}
	actual := hex.EncodeToString(digest.Sum(nil))
	if actual != expected {
		return fmt.Errorf("release checksum mismatch for %s: got %s, want %s; the download may be corrupted or tampered with", tarballName, actual, expected)
	}
	return nil
}

// verifyUpdateSignature runs cosign verify-blob against the downloaded
// checksums file and its sigstore bundle. A missing cosign only warns; a
// failing verification is a hard error.
func verifyUpdateSignature(ctx context.Context, bundlePath, checksumsPath string, out io.Writer) error {
	cosignBin, err := cosignLookPath("cosign")
	if err != nil {
		cosignBin = ""
	}
	if cosignBin == "" {
		fmt.Fprintln(out, "  note: cosign not found; signature check skipped (checksums still enforced)")
		return nil
	}
	cosign := exec.CommandContext(ctx, cosignBin, "verify-blob",
		"--bundle", bundlePath,
		"--certificate-identity-regexp", cosignIdentityRE,
		"--certificate-oidc-issuer", cosignOIDCIssuer,
		checksumsPath)
	if output, execErr := cosign.CombinedOutput(); execErr != nil {
		return fmt.Errorf("signature verification failed with cosign: %s", firstUpdateLine(string(output), execErr.Error()))
	}
	return nil
}

// firstUpdateLine keeps signature-verification error messages to one line.
func firstUpdateLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = s[:idx]
	}
	return s
}

// extractUpdateTarball unpacks the release tarball into dir, rejecting
// unsafe paths, and requires the platform binaries to be present.
func extractUpdateTarball(tarballPath, dir, platformName string) error {
	file, err := os.Open(tarballPath)
	if err != nil {
		return fmt.Errorf("open the downloaded tarball: %w", err)
	}
	defer func() { _ = file.Close() }()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("decompress the release tarball: %w", err)
	}
	defer func() { _ = gz.Close() }()

	seen := map[string]bool{}
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read the release tarball: %w", err)
		}
		name := filepath.Clean(header.Name)
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("release tarball contains an unsafe path %q", header.Name)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		dest := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil { //nolint:gosec // G301: world-readable directories are fine here
			return fmt.Errorf("prepare the extraction directory: %w", err)
		}
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, os.FileMode(header.Mode&0o777))
		if err != nil {
			return fmt.Errorf("extract %s from the release tarball: %w", name, err)
		}
		// The cap bounds gzip-bomb amplification: no entry may exceed
		// updateMaxEntrySize uncompressed.
		n, err := io.Copy(out, io.LimitReader(reader, updateMaxEntrySize))
		if err == nil && n == updateMaxEntrySize {
			err = fmt.Errorf("entry %s exceeds %d bytes", name, updateMaxEntrySize)
		}
		closeErr := out.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return fmt.Errorf("extract %s from the release tarball: %w", name, err)
		}
		seen[name] = true
	}

	required := []string{"nowifi-" + platformName}
	if runtime.GOOS == "darwin" {
		required = append(required, "nowifi-helper-"+platformName)
	}
	for _, name := range required {
		if !seen[name] {
			return fmt.Errorf("release tarball did not contain %s", name)
		}
	}
	return nil
}

// installUpdatedBinary atomically replaces dst with src: the previous binary
// is kept as dst.previous, the new one is staged as dst.new and renamed over
// dst.
func installUpdatedBinary(src, dst string) error {
	previous := dst + ".previous"
	if err := copyUpdateFile(dst, previous, 0o755); err != nil { //nolint:gosec // executables must stay executable
		return fmt.Errorf("back up %s: %w", dst, err)
	}
	staged := dst + ".new"
	if err := copyUpdateFile(src, staged, 0o755); err != nil { //nolint:gosec // executables must stay executable
		_ = os.Remove(staged)
		return fmt.Errorf("stage the new binary for %s: %w", dst, err)
	}
	if err := os.Rename(staged, dst); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("replace %s: %w", dst, err)
	}
	return nil
}

// copyUpdateFile copies src to dst with the given permissions.
func copyUpdateFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err == nil {
		err = closeErr
	}
	return err
}

// parseUpdateSemver parses "vMAJOR.MINOR.PATCH" into its numeric parts.
func parseUpdateSemver(tag string) (major, minor, patch int, ok bool) {
	tag = strings.TrimPrefix(strings.TrimSpace(tag), "v")
	parts := strings.Split(tag, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	nums := make([]int, 3)
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], true
}

// compareUpdateVersions returns -1 when a is older than b, 0 when they are
// equal, and 1 when a is newer. Tags that are not plain semver compare as
// unequal strings.
func compareUpdateVersions(a, b string) int {
	aMajor, aMinor, aPatch, aOK := parseUpdateSemver(a)
	bMajor, bMinor, bPatch, bOK := parseUpdateSemver(b)
	if aOK && bOK {
		if aMajor != bMajor {
			return sign(aMajor - bMajor)
		}
		if aMinor != bMinor {
			return sign(aMinor - bMinor)
		}
		return sign(aPatch - bPatch)
	}
	return sign(strings.Compare(strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	default:
		return 0
	}
}

// updateVersionEqual reports whether the running version matches the target
// release. Non-semver versions must match exactly.
func updateVersionEqual(current, target string) bool {
	return compareUpdateVersions(current, target) == 0
}
