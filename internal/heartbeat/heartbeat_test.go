// Copyright (C) 2026 MikkoParkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package heartbeat

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
	"github.com/MikkoParkkola/nowifi/internal/history"
)

func setStateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	setHome(t, dir) // the shared machine id lives in the home directory
	stateDirOverride = dir
	t.Cleanup(func() { stateDirOverride = "" })
	sendAsync = func(fn func()) { fn() }
	t.Cleanup(func() { sendAsync = func(fn func()) { go fn() } })
	return dir
}

func setClock(t *testing.T, at time.Time) {
	t.Helper()
	heartbeatNow = func() time.Time { return at }
	t.Cleanup(func() { heartbeatNow = time.Now })
}

// captureServer records every request body and returns 204.
func captureServer(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(data))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies
}

func TestSuppressedExceptTestCoversEveryOut(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("DO_NOT_TRACK", "")
	t.Setenv("NO_TELEMETRY", "")
	t.Setenv("NOWIFI_NO_TELEMETRY", "")
	t.Setenv("NOWIFI_TELEMETRY_ENDPOINT", "")

	if !suppressedExceptTest("") || !suppressedExceptTest("dev") {
		t.Fatal("dev builds must not beacon")
	}
	t.Setenv("CI", "1")
	if !suppressedExceptTest("v0.18.0") {
		t.Fatal("CI must suppress")
	}
	os.Unsetenv("CI")
	for _, k := range optOutEnvs {
		t.Setenv(k, "1")
		if !suppressedExceptTest("v0.18.0") {
			t.Fatalf("%s=1 must suppress", k)
		}
		t.Setenv(k, "false")
		if suppressedExceptTest("v0.18.0") {
			t.Fatalf("%s=false must not suppress", k)
		}
		os.Unsetenv(k)
	}
	if suppressedExceptTest("v0.18.0") {
		t.Fatal("a released build with no opt-out must beacon")
	}
}

func TestFireSendsHeartbeatOncePerDay(t *testing.T) {
	setStateDir(t)
	setClock(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	srv, bodies := captureServer(t)

	fire(context.Background(), "v0.18.0", srv.URL)
	if got := len(*bodies); got != 1 {
		t.Fatalf("first run: got %d requests, want 1", got)
	}
	var hb map[string]string
	if err := json.Unmarshal([]byte((*bodies)[0]), &hb); err != nil {
		t.Fatalf("decode heartbeat: %v", err)
	}
	if hb["project"] != "nowifi" || hb["event"] != "heartbeat" || hb["version"] != "v0.18.0" {
		t.Fatalf("heartbeat body: %v", hb)
	}
	if id := hb["install_id"]; len(id) != 32 || id != strings.ToLower(id) {
		t.Fatalf("install_id must be 32 lowercase hex: %q", id)
	}

	// A second run the same day sends nothing more.
	fire(context.Background(), "v0.18.0", srv.URL)
	if got := len(*bodies); got != 1 {
		t.Fatalf("same-day rerun sent %d extra requests", got-1)
	}

	// After 24h it sends again, reusing the install id.
	setClock(t, time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC))
	fire(context.Background(), "v0.18.0", srv.URL)
	if got := len(*bodies); got != 2 {
		t.Fatalf("next-day run: got %d requests, want 2", got)
	}
	var hb2 map[string]string
	if err := json.Unmarshal([]byte((*bodies)[1]), &hb2); err != nil {
		t.Fatalf("decode second heartbeat: %v", err)
	}
	if hb2["install_id"] != hb["install_id"] {
		t.Fatalf("install id changed across days: %q vs %q", hb2["install_id"], hb["install_id"])
	}
}

func TestFireReportsCompletedDaysOfTechniqueOutcomes(t *testing.T) {
	dir := setStateDir(t)
	setHome(t, dir)
	setClock(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	srv, bodies := captureServer(t)

	// A pre-existing install id, so this run does not mint one: a fresh id
	// skips the usage send by design (see sendUsage).
	if err := writeState(filepath.Join(dir, installIDFile), []byte(strings.Repeat("7", 32))); err != nil {
		t.Fatalf("seed install id: %v", err)
	}

	// Outcomes from two completed days plus today (today must be excluded),
	// plus a day outside the receiver's 15-day retention.
	writeHistory(t, dir, []history.Entry{
		{NetworkKey: strings.Repeat("a", 64), Method: "ipv6_bypass", Stage: "execution", Success: true, RecordedAt: time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)},
		{NetworkKey: strings.Repeat("a", 64), Method: "ipv6_bypass", Stage: "execution", Success: false, RecordedAt: time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)},
		{NetworkKey: strings.Repeat("a", 64), Method: "cna_useragent_spoof", Stage: "execution", Success: true, RecordedAt: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)},
		{NetworkKey: strings.Repeat("a", 64), Method: "ipv6_bypass", Stage: "execution", Success: true, RecordedAt: time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)},
		{NetworkKey: strings.Repeat("a", 64), Method: "stale_bypass", Stage: "execution", Success: true, RecordedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)},
	})

	// One fire drains every pending completed day: heartbeat + 12-26 + 12-27
	// (12-28 is still open at 10:00, 12-01 is past the 15-day retention).
	fire(context.Background(), "v0.18.0", srv.URL)
	if got := len(*bodies); got != 3 {
		t.Fatalf("got %d requests (heartbeat + two usage days), want 3", got)
	}
	var usage map[string]string
	if err := json.Unmarshal([]byte((*bodies)[1]), &usage); err != nil {
		t.Fatalf("decode usage: %v", err)
	}
	if usage["event"] != "usage" || usage["project"] != "nowifi" {
		t.Fatalf("usage body headers: %v", usage)
	}
	if usage["usage_day"] != "2026-12-26" || usage["usage"] != "ipv6_bypass:2:0:1" {
		t.Fatalf("first pending day: day=%q usage=%q", usage["usage_day"], usage["usage"])
	}
	if len(usage["usage_nonce"]) != 16 || usage["usage_nonce"] != strings.ToLower(usage["usage_nonce"]) {
		t.Fatalf("usage_nonce must be 16 lowercase hex: %q", usage["usage_nonce"])
	}
	var usage2 map[string]string
	if err := json.Unmarshal([]byte((*bodies)[2]), &usage2); err != nil {
		t.Fatalf("decode second usage: %v", err)
	}
	if usage2["usage_day"] != "2026-12-27" || usage2["usage"] != "cna_useragent_spoof:1:0:0" {
		t.Fatalf("second pending day: day=%q usage=%q", usage2["usage_day"], usage2["usage"])
	}

	// A same-day rerun sends nothing.
	fire(context.Background(), "v0.18.0", srv.URL)
	if got := len(*bodies); got != 3 {
		t.Fatalf("same-day rerun sent %d extra requests", got-3)
	}

	// Drained days stay drained: the next-day run sends the heartbeat and the
	// 28th, whose run was made before that day's report.
	setClock(t, time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC))
	fire(context.Background(), "v0.18.0", srv.URL)
	if got := len(*bodies); got != 5 {
		t.Fatalf("next-day run: got %d requests, want 5 (heartbeat + 28th)", got)
	}
	var hb map[string]string
	if err := json.Unmarshal([]byte((*bodies)[3]), &hb); err != nil {
		t.Fatalf("decode heartbeat: %v", err)
	}
	if hb["event"] != "heartbeat" {
		t.Fatalf("the next-day run must start with a heartbeat: %v", hb)
	}
	if last := (*bodies)[4]; !strings.Contains(last, `"usage_day":"2026-12-28"`) {
		t.Fatalf("the next-day run must report the 28th: %s", last)
	}
}

func TestFireSkipsUsageForFreshInstall(t *testing.T) {
	setStateDir(t)
	setClock(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	srv, bodies := captureServer(t)

	// An empty state dir mints the install id on this run; history recorded
	// before this id existed must not be attributed to it.
	fire(context.Background(), "v0.18.0", srv.URL)
	if got := len(*bodies); got != 1 {
		t.Fatalf("a fresh install must send only the heartbeat, got %d requests", got)
	}
}

func TestAggregateUsageCapsAndSorts(t *testing.T) {
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	entries := []history.Entry{
		{NetworkKey: strings.Repeat("a", 64), Method: "zeta", Stage: "execution", Success: true, RecordedAt: now.Add(-48 * time.Hour)},
		{NetworkKey: strings.Repeat("a", 64), Method: "alpha", Stage: "execution", Success: false, RecordedAt: now.Add(-48 * time.Hour)},
		{NetworkKey: strings.Repeat("a", 64), Method: "alpha", Stage: "execution", Success: true, RecordedAt: now.Add(-48 * time.Hour)},
		// Incomplete day excluded.
		{NetworkKey: strings.Repeat("a", 64), Method: "today", Stage: "execution", Success: true, RecordedAt: now},
		// Future-day clock skew excluded.
		{NetworkKey: strings.Repeat("a", 64), Method: "future", Stage: "execution", Success: true, RecordedAt: now.Add(48 * time.Hour)},
	}
	days := aggregateUsage(entries, time.Time{}, now)
	if len(days) != 1 {
		t.Fatalf("got %d days, want 1", len(days))
	}
	if days[0].name != "2026-12-26" {
		t.Fatalf("day %q", days[0].name)
	}
	if days[0].usage != "alpha:2:0:1,zeta:1:0:0" {
		t.Fatalf("usage %q", days[0].usage)
	}
}

func TestDayIsClaimedOnlyByAnArrivedHeartbeat(t *testing.T) {
	dir := setStateDir(t)
	at := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	setClock(t, at)
	srv, bodies := captureServer(t)

	// The program exits before the background send runs.
	sendAsync = func(func()) {}
	fire(context.Background(), "v0.18.0", srv.URL)
	if !dueForSend(dir, at) {
		t.Fatal("a send cut off by program exit must not use up the day")
	}

	// No connection: the receiver cannot be reached.
	sendAsync = func(fn func()) { fn() }
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	fire(context.Background(), "v0.18.0", down.URL)
	if !dueForSend(dir, at) {
		t.Fatal("a failed send must not use up the day")
	}

	fire(context.Background(), "v0.18.0", srv.URL)
	if len(*bodies) != 1 || dueForSend(dir, at) {
		t.Fatalf("an arrived heartbeat must claim the day; requests %d", len(*bodies))
	}
}

func TestARedirectedHeartbeatIsNotAnArrivedOne(t *testing.T) {
	dir := setStateDir(t)
	at := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	setClock(t, at)
	other, _ := captureServer(t)
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	t.Cleanup(srv.Close)

	fire(context.Background(), "v0.18.0", srv.URL)
	if !dueForSend(dir, at) {
		t.Fatal("a redirected heartbeat must not use up the day")
	}
}

func TestANewInstallIDNeverReportsOlderHistory(t *testing.T) {
	dir := setStateDir(t)
	setHome(t, dir)
	srv, bodies := captureServer(t)
	writeHistory(t, dir, []history.Entry{
		{NetworkKey: strings.Repeat("a", 64), Method: "ipv6_bypass", Stage: "execution", Success: true, RecordedAt: time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)},
	})
	setClock(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	sendAsync = func(func()) {} // the run that mints the id has no time to send
	fire(context.Background(), "v0.18.0", srv.URL)
	sendAsync = func(fn func()) { fn() }
	fire(context.Background(), "v0.18.0", srv.URL)
	if len(*bodies) != 1 {
		t.Fatalf("got %d requests, want the heartbeat only: %v", len(*bodies), *bodies)
	}
}

func TestARepeatedUsageDayKeepsItsNonce(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if n := nonce(a, "2026-12-26"); len(n) != 16 || n != nonce(a, "2026-12-26") {
		t.Fatalf("nonce %q must be 16 characters and stable", n)
	}
	if nonce(a, "2026-12-26") == nonce(a, "2026-12-27") || nonce(a, "2026-12-26") == nonce(b, "2026-12-26") {
		t.Fatal("days and installs must have their own nonce")
	}
}

func TestUsageReportsEveryRunExactlyOnce(t *testing.T) {
	dir := setStateDir(t)
	setHome(t, dir)
	var usage []string
	failOn := "2026-12-27"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got usageRequest
		_ = json.NewDecoder(r.Body).Decode(&got)
		if got.Event == "usage" {
			if got.UsageDay == failOn {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			usage = append(usage, got.UsageDay+" "+got.Usage)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	if err := writeState(filepath.Join(dir, installIDFile), []byte(strings.Repeat("9", 32))); err != nil {
		t.Fatalf("seed install id: %v", err)
	}
	run := func(day, hour int) history.Entry {
		return history.Entry{NetworkKey: strings.Repeat("a", 64), Method: "ipv6_bypass", Stage: "execution", Success: true,
			RecordedAt: time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC)}
	}
	// 28 December holds a run before that day's send and one after it.
	writeHistory(t, dir, []history.Entry{run(26, 8), run(27, 8), run(28, 8), run(28, 12)})

	setClock(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	fire(context.Background(), "v0.18.0", srv.URL) // 26 arrives, 27 fails
	failOn = ""
	setClock(t, time.Date(2026, 12, 29, 10, 30, 0, 0, time.UTC))
	fire(context.Background(), "v0.18.0", srv.URL)
	setClock(t, time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC))
	fire(context.Background(), "v0.18.0", srv.URL)

	want := "2026-12-26 ipv6_bypass:1:0:0|2026-12-27 ipv6_bypass:1:0:0|2026-12-28 ipv6_bypass:2:0:0"
	if got := strings.Join(usage, "|"); got != want {
		t.Fatalf("usage reports\n got %s\nwant %s", got, want)
	}
}

func TestWatermarkOnlyAdvancesWhenAllDaysSent(t *testing.T) {
	dir := setStateDir(t)
	setHome(t, dir)
	// A server that accepts heartbeats, fails the first usage request (500),
	// and accepts every later one (the collector "recovers").
	var usageFails int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		if strings.Contains(string(data), `"event":"usage"`) && atomic.AddInt32(&usageFails, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	setClock(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	if err := writeState(filepath.Join(dir, installIDFile), []byte(strings.Repeat("9", 32))); err != nil {
		t.Fatalf("seed install id: %v", err)
	}
	writeHistory(t, dir, []history.Entry{
		{NetworkKey: strings.Repeat("a", 64), Method: "ipv6_bypass", Stage: "execution", Success: true, RecordedAt: time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)},
	})

	fire(context.Background(), "v0.18.0", srv.URL)
	if _, ok := readState(filepath.Join(dir, usageLastSendFile)); ok {
		t.Fatal("a failed usage send must not advance the watermark")
	}
	// After the collector recovers, the pending day is reported again.
	setClock(t, time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC))
	fire(context.Background(), "v0.18.0", srv.URL)
	if _, ok := readState(filepath.Join(dir, usageLastSendFile)); !ok {
		t.Fatal("a fully successful usage send must advance the watermark")
	}
}

// setHome points config (and so internal/history's file path) at dir:
// config.HomeDir resolves through os.UserHomeDir, which reads $HOME.
func setHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	config.InvalidateCache()
}

// writeHistory writes the file internal/history reads, bypassing history's
// clock seam, so RecordedAt days are exact.
func writeHistory(t *testing.T, dir string, entries []history.Entry) {
	t.Helper()
	path := filepath.Join(dir, ".nowifi", "method-history.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("marshal history: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write history: %v", err)
	}
}
