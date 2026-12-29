// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package heartbeat sends the daily anonymous install heartbeat shared by
// this machine's other tools (trvl, nab, mcp-gateway).
//
// A released build emits at most one heartbeat per install per day to
// https://telemetry.revaluator.ai/v1/heartbeat. A non-empty
// NOWIFI_TELEMETRY_ENDPOINT replaces that URL. The JSON body never contains
// an IP, hostname, username, SSID, or network identity. install_date is the
// UTC day the install id was created. machine_id is a random id shared by the
// products on this machine (stored in ~/.revaluator/machine-id), not a name
// or an account, so one machine running two of them is counted once.
//
// It is failure-open: any collector timeout, 4xx, or 5xx is swallowed and
// never reaches the product path — a machine behind a captive portal simply
// skips the send and tries again on the next run. It is opt-out via
// DO_NOT_TRACK, NO_TELEMETRY, and NOWIFI_NO_TELEMETRY, and auto-suppressed
// for CI, dev builds, and tests. Importing this package performs no network
// I/O and has no init() effects; nothing is sent until Heartbeat runs.
//
// This is separate from the opt-in technique telemetry (internal/telemetry):
// that channel reports bypass outcomes and only after `nowifi telemetry
// enable`; the heartbeat counts running installs and is default-on with the
// same env-var opt-outs as the sibling tools.
package heartbeat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	projectID      = "nowifi"
	heartbeatEvent = "heartbeat"

	// stampFile holds the daily-cap timestamp, installIDFile the random
	// per-install id, installDateFile the day that id was created. All live
	// under ~/.nowifi/heartbeat/ (0600, like the rest of the state there).
	stampFile       = "heartbeat"
	installIDFile   = "install-id"
	installDateFile = "install-date"

	sendInterval   = 24 * time.Hour
	maxPayloadSize = 2048
	maxStateFile   = 256

	// defaultEndpoint is the heartbeat receiver shared with trvl, nab, and
	// mcp-gateway; the shared machine id is what keeps a multi-tool machine
	// from counting once per tool.
	defaultEndpoint = "https://telemetry.revaluator.ai/v1/heartbeat"
)

// optOutEnvs are honored independently; any set (non-empty, not "0"/"false")
// suppresses the heartbeat. DO_NOT_TRACK is the cross-tool standard,
// NO_TELEMETRY the common convention, NOWIFI_NO_TELEMETRY the project-native
// switch.
var optOutEnvs = []string{"DO_NOT_TRACK", "NO_TELEMETRY", "NOWIFI_NO_TELEMETRY"}

// Test seams, nil in production.
var (
	// heartbeatNow replaces the clock.
	heartbeatNow = time.Now
	// heartbeatEndpointEnv overrides the endpoint environment lookup.
	heartbeatEndpointEnv = os.Getenv
	// heartbeatClient replaces the HTTP client (tests inject a short timeout).
	heartbeatClient *http.Client
	// sendAsync dispatches the detached send; tests run it synchronously so
	// assertions can follow fire() without racing the goroutine.
	sendAsync = func(fn func()) { go fn() }
)

type heartbeatPayload struct {
	Project     string `json:"project"`
	Event       string `json:"event"`
	Version     string `json:"version"`
	Runtime     string `json:"runtime"`
	InstallID   string `json:"install_id,omitempty"`
	InstallDate string `json:"install_date,omitempty"`
	MachineID   string `json:"machine_id,omitempty"`
}

// Heartbeat fires the daily anonymous heartbeat and returns immediately; the
// send runs in a detached goroutine. It does nothing when suppressed: no
// dial, and no install id or daily-slot file. When it does send, it claims
// the day only once the receiver accepted the heartbeat, so a run without a
// connection leaves the next run to try again.
// Pass a non-cancellable context (context.Background()) so a fast-exiting
// command does not abort the send mid-flight; the bounded client timeout is
// the only deadline that matters.
func Heartbeat(ctx context.Context, version string) {
	if suppressed(version) {
		return
	}
	fire(ctx, version, endpoint())
}

// fire dispatches the heartbeat plus usage report when a day has passed since
// the last one that arrived.
// Split from Heartbeat so tests can drive the flow directly: under `go test`
// suppression is always on.
func fire(ctx context.Context, version, url string) {
	if url == "" {
		return
	}
	dir, err := stateDir()
	if err != nil {
		return
	}
	if !dueForSend(dir, heartbeatNow()) {
		return
	}
	id, installed, created := installIdentity(dir, heartbeatNow())
	if created {
		// History recorded under a previous id never counts for the new one.
		writeWatermark(dir, heartbeatNow())
	}
	machine := ""
	if home, err := os.UserHomeDir(); err == nil {
		machine = machineID(home)
	}
	sendAsync(func() {
		// Only an arrived heartbeat claims the day: a quick command can exit
		// before this runs, and nowifi often runs with no connection yet.
		if send(ctx, url, buildPayload(version, id, installed, machine)) != nil {
			return
		}
		_ = markSent(dir, heartbeatNow())
		sendUsage(ctx, url, dir, id)
	})
}

// suppressed reports whether the heartbeat must not fire. Under `go test` it
// is always true so a test run never beacons; the env/CI/dev paths are tested
// via suppressedExceptTest.
func suppressed(version string) bool {
	if testing.Testing() {
		return true
	}
	return suppressedExceptTest(version)
}

func suppressedExceptTest(version string) bool {
	if version == "" || version == "dev" {
		return true
	}
	if os.Getenv("CI") != "" {
		return true
	}
	for _, k := range optOutEnvs {
		if v := os.Getenv(k); v != "" && v != "0" && v != "false" {
			return true
		}
	}
	return false
}

// endpoint returns NOWIFI_TELEMETRY_ENDPOINT when that value is non-empty.
// os.Getenv cannot tell an unset variable from an empty one, so empty uses
// defaultEndpoint.
func endpoint() string {
	if heartbeatEndpointEnv != nil && heartbeatEndpointEnv("NOWIFI_TELEMETRY_ENDPOINT") != "" {
		return heartbeatEndpointEnv("NOWIFI_TELEMETRY_ENDPOINT")
	}
	return defaultEndpoint
}

func buildPayload(version, id, installed, machine string) heartbeatPayload {
	return heartbeatPayload{
		Project:     projectID,
		Event:       heartbeatEvent,
		Version:     version,
		Runtime:     runtime.GOOS + "/" + runtime.GOARCH + "/" + runtime.Version(),
		InstallID:   id,
		InstallDate: installed,
		MachineID:   machine,
	}
}

// send POSTs the payload with a bounded 3s client timeout. Returns an error
// only for the caller's own bookkeeping; callers swallow it (failure-open).
func send(ctx context.Context, url string, p heartbeatPayload) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(body) > maxPayloadSize {
		return errors.New("telemetry: payload exceeds size cap")
	}
	return postJSON(ctx, url, body)
}

// postJSON POSTs a pre-encoded body with a bounded 3s client timeout (the
// receiver caps requests at 2048 bytes, so no length check here).
func postJSON(ctx context.Context, url string, body []byte) error {
	client := heartbeatClient
	if client == nil {
		client = &http.Client{
			Timeout: 3 * time.Second,
			// A redirect is not the receiver: report it as a failed send.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// A non-2xx response must count as a failed send, or callers would
	// advance their bookkeeping (the daily stamp, the usage watermark) on
	// a request the receiver rejected.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telemetry: POST %s returned %d", url, resp.StatusCode)
	}
	return nil
}

// stateDir returns ~/.nowifi/heartbeat/, created if needed. Tests override
// stateDirOverride instead of the user's home.
var stateDirOverride string

func stateDir() (string, error) {
	if stateDirOverride != "" {
		return stateDirOverride, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".nowifi", "heartbeat"), nil
}

// dueForSend reports whether 24h have elapsed since the last recorded send
// (or there is no record yet). Read errors are treated as "due" — best-effort.
func dueForSend(dir string, now time.Time) bool {
	stamp, ok := readState(filepath.Join(dir, stampFile))
	if !ok {
		return true
	}
	last, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return true
	}
	return now.Sub(last) >= sendInterval
}

// markSent records now as the last-send timestamp (0600, temp file + rename).
func markSent(dir string, now time.Time) error {
	return writeState(filepath.Join(dir, stampFile), []byte(now.UTC().Format(time.RFC3339)))
}

// installIdentity returns the install id, the day it was created, and whether
// this call minted that id. A new id (first run, or an id file deleted to
// reset the install) starts a new install, so a day stored for the id it
// replaced is dropped first.
func installIdentity(dir string, now time.Time) (id, day string, created bool) {
	id, created = installID(dir)
	if created {
		_ = os.Remove(filepath.Join(dir, installDateFile))
	}
	return id, installDate(dir, now), created
}

// readState returns the trimmed contents of a small regular state file. A
// missing file, a directory or device, or anything larger than maxStateFile
// reads as absent.
func readState(path string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxStateFile {
		return "", false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > maxStateFile {
		return "", false
	}
	return strings.TrimSpace(string(data)), true
}

// writeState persists value with 0600 permissions via temp file + rename, the
// house pattern for user state.
func writeState(path string, value []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(value); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// installID returns a stable random per-install id, generating and persisting
// one on first use. Best-effort: any failure returns "" (the field is
// omitted). created reports that this call generated the id and saved it; an
// id that could not be saved is still returned, with created false.
//
// The rename-based write means two processes starting together on a fresh
// install can each mint an id and the last rename wins; the loser's id is
// never sent (the loser's payload was built after reading), and unlike trvl
// no usage counts are tied to the id, so the simple atomic write is enough.
func installID(dir string) (id string, created bool) {
	path := filepath.Join(dir, installIDFile)
	if existing, ok := readState(path); ok && hexIDOK(existing) {
		return existing, false
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", false
	}
	id = hex.EncodeToString(buf[:])
	if err := writeState(path, []byte(id)); err != nil {
		// An unreadable state directory must not block the product; report
		// the unsaved id once rather than sending nothing at all.
		return id, false
	}
	return id, true
}

func installDate(dir string, now time.Time) string {
	path := filepath.Join(dir, installDateFile)
	if day, ok := readState(path); ok && validDay(day) {
		return day
	}
	// The id file's modification time is the install day: for an id this
	// process just wrote it is the write instant, so a first send that reads
	// the clock after UTC midnight still dates the install to the day before.
	day := now.UTC().Format(dayLayout)
	if info, err := os.Stat(filepath.Join(dir, installIDFile)); err == nil {
		if mt := info.ModTime(); !mt.IsZero() && !mt.After(now) {
			day = mt.UTC().Format(dayLayout)
		}
	}
	_ = writeState(path, []byte(day))
	return day
}

const dayLayout = "2006-01-02"

// validDay accepts a real calendar day in the 2006-01-02 layout, nothing
// else; the same rule the sibling tools and the Worker receiver use.
func validDay(day string) bool {
	parsed, err := time.Parse(dayLayout, day)
	return err == nil && parsed.Format(dayLayout) == day
}

// machineID returns the random machine id shared with trvl, nab, and
// mcp-gateway (~/.revaluator/machine-id), minting one if absent.
func machineID(home string) string {
	dir := filepath.Join(home, ".revaluator")
	path := filepath.Join(dir, "machine-id")
	if id, ok := readState(path); ok && hexIDOK(id) {
		return id
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	id := hex.EncodeToString(buf[:])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	// Products can start together on a fresh machine. Write the id to a
	// private temp file, then hard-link it into place: the link succeeds for
	// exactly one writer, and every other one reads that winner's complete id
	// back.
	tmp, err := os.CreateTemp(dir, "machine-id-*")
	if err != nil {
		return ""
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.WriteString(id); err != nil {
		_ = tmp.Close()
		return ""
	}
	if err := tmp.Close(); err != nil {
		return ""
	}
	if err := os.Link(tmp.Name(), path); err == nil {
		return id
	}
	if winner, ok := readState(path); ok && hexIDOK(winner) {
		return winner
	}
	// The existing file is corrupt, or this filesystem has no hard links:
	// replace it. Two repairs at the same moment both rename; report what is
	// on disk afterwards rather than this process's own candidate.
	if err := os.Rename(tmp.Name(), path); err == nil {
		if onDisk, ok := readState(path); ok && hexIDOK(onDisk) {
			return onDisk
		}
		return id
	}
	return ""
}

// hexIDOK accepts exactly the 32-character lowercase hex ids the receiver's
// usage rules require of install_id.
func hexIDOK(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
