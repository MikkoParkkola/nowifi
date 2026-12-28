// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package portalcred

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// key returns a valid SHA-256-hex-shaped key with the given prefix.
func key(prefix string) string {
	return prefix + strings.Repeat("a", 64-len(prefix))
}

func withTestStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "portal-credentials.json")
	orig := credFile
	credFile = func() string { return path }
	t.Cleanup(func() { credFile = orig })
	return path
}

func TestGetMissingStoreIsNotFound(t *testing.T) {
	withTestStore(t)
	if _, err := Get(key("ab")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on missing store should be ErrNotFound, got: %v", err)
	}
	entries, err := List()
	if err != nil || len(entries) != 0 {
		t.Fatalf("List on missing store should be empty with no error, got %v entries, err %v", entries, err)
	}
}

func TestSaveGetRoundTrip(t *testing.T) {
	path := withTestStore(t)
	cred := Credentials{NetworkKey: key("aa"), Username: "user@example.com", Password: "hunter2"}
	if err := Save(cred); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Get(key("aa"))
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Username != "user@example.com" || got.Password != "hunter2" {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	if got.Updated.IsZero() {
		t.Fatal("Save should stamp Updated")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("store file permissions = %o, want 600", perm)
	}
}

func TestSaveUpsertsSameKey(t *testing.T) {
	withTestStore(t)
	if err := Save(Credentials{NetworkKey: key("aa"), Username: "first"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := Save(Credentials{NetworkKey: key("aa"), Username: "second", Password: "p"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	entries, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("upsert should keep one entry, got %d", len(entries))
	}
	if entries[0].Username != "second" {
		t.Fatalf("upsert should replace the entry, got %+v", entries[0])
	}
}

func TestSaveValidates(t *testing.T) {
	withTestStore(t)
	cases := []Credentials{
		{NetworkKey: "short", Username: "u"},
		{NetworkKey: strings.ToUpper(key("ab")), Username: "u"},
		{NetworkKey: key("ab"), Username: ""},
	}
	for _, cred := range cases {
		if err := Save(cred); err == nil {
			t.Fatalf("Save(%+v) should fail", cred)
		}
	}
}

func TestSavePrunesOldestPastCap(t *testing.T) {
	withTestStore(t)
	latest := ""
	for i := range maxEntries + 1 {
		latest = key(strings.Repeat("0", 3-len(itoa(i))) + itoa(i))
		if err := Save(Credentials{NetworkKey: latest, Username: "u"}); err != nil {
			t.Fatalf("Save %d: %v", i, err)
		}
	}
	entries, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != maxEntries {
		t.Fatalf("store should hold %d entries, got %d", maxEntries, len(entries))
	}
	if _, err := Get(key("000")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("oldest entry should be pruned, got: %v", err)
	}
	if _, err := Get(latest); err != nil {
		t.Fatalf("newest entry should survive: %v", err)
	}
}

// itoa is a tiny helper so the prune test can build distinct valid keys.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits []byte
	for ; i > 0; i /= 10 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
	}
	return string(digits)
}

func TestForget(t *testing.T) {
	withTestStore(t)
	if err := Save(Credentials{NetworkKey: key("aa"), Username: "u"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := Save(Credentials{NetworkKey: key("bb"), Username: "u"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := Forget(key("aa")); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	if _, err := Get(key("aa")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("forgotten entry should be gone, got: %v", err)
	}
	if _, err := Get(key("bb")); err != nil {
		t.Fatalf("other entry should survive: %v", err)
	}
	if err := Forget(key("aa")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Forget on missing entry should be ErrNotFound, got: %v", err)
	}
}

func TestListSortsNewestFirst(t *testing.T) {
	withTestStore(t)
	for _, prefix := range []string{"aa", "bb", "cc"} {
		if err := Save(Credentials{NetworkKey: key(prefix), Username: "u"}); err != nil {
			t.Fatalf("Save %s: %v", prefix, err)
		}
	}
	// Upsert the oldest entry so it becomes the newest.
	if err := Save(Credentials{NetworkKey: key("aa"), Username: "u2"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	entries, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 3 || entries[0].NetworkKey != key("aa") || entries[0].Username != "u2" {
		t.Fatalf("List should put the freshest update first, got %+v", entries)
	}
}

func TestCorruptStoreRefused(t *testing.T) {
	path := withTestStore(t)
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Get(key("aa")); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("corrupt store should be a decode error, got: %v", err)
	}
}

func TestStoreNotRegularFileRefused(t *testing.T) {
	path := withTestStore(t)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if _, err := Get(key("aa")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("non-regular store should be refused, got: %v", err)
	}
}
