// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package portalcred stores captive-portal credentials per network. Entries
// are keyed by the same SHA-256 network pseudonym the method history uses, so
// raw SSIDs, BSSIDs, and gateways are never persisted. The store is a small
// JSON file under ~/.nowifi with owner-only permissions, written atomically.
package portalcred

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/config"
)

// maxEntries caps the store so a long-lived installation cannot grow it
// without bound. Dropping is oldest-first, matching the method history.
const maxEntries = 64

// ErrNotFound is returned when no credentials are stored for a network.
var ErrNotFound = errors.New("no stored portal credentials for this network")

// Credentials are the saved login for one network. NetworkKey is a lowercase
// SHA-256 hex digest produced by history.NetworkKey.
type Credentials struct {
	NetworkKey string    `json:"network_key"`
	Username   string    `json:"username"`
	Password   string    `json:"password"`
	Updated    time.Time `json:"updated"`
}

type store struct {
	Version int           `json:"version"`
	Entries []Credentials `json:"entries"`
}

var credFile = func() string {
	return filepath.Join(config.Dir(), "portal-credentials.json")
}

// Get returns the stored credentials for networkKey, or ErrNotFound. A
// missing store file is reported as ErrNotFound, not as a file error.
func Get(networkKey string) (Credentials, error) {
	creds, err := readStore()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Credentials{}, ErrNotFound
		}
		return Credentials{}, err
	}
	for _, entry := range creds.Entries {
		if entry.NetworkKey == networkKey {
			return entry, nil
		}
	}
	return Credentials{}, ErrNotFound
}

// Save upserts the credentials for one network and prunes the oldest entry
// past the cap. The file is replaced atomically with owner-only permissions.
func Save(cred Credentials) error {
	if err := valid(cred); err != nil {
		return err
	}

	creds, err := readStore()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err != nil { // os.ErrNotExist: start a fresh store.
		creds = store{Version: 1}
	}

	cred.Updated = time.Now().UTC()
	replaced := false
	for i := range creds.Entries {
		if creds.Entries[i].NetworkKey == cred.NetworkKey {
			creds.Entries[i] = cred
			replaced = true
			break
		}
	}
	if !replaced {
		creds.Entries = append(creds.Entries, cred)
	}
	if len(creds.Entries) > maxEntries {
		creds.Entries = creds.Entries[len(creds.Entries)-maxEntries:]
	}
	return writeStore(creds)
}

// Forget removes the credentials for networkKey. It returns ErrNotFound when
// nothing is stored for that network.
func Forget(networkKey string) error {
	creds, err := readStore()
	if err != nil {
		return err
	}
	kept := creds.Entries[:0]
	found := false
	for _, entry := range creds.Entries {
		if entry.NetworkKey == networkKey {
			found = true
			continue
		}
		kept = append(kept, entry)
	}
	if !found {
		return ErrNotFound
	}
	creds.Entries = kept
	return writeStore(creds)
}

// List returns every stored entry, newest update first. A missing store file
// means no credentials, not an error.
func List() ([]Credentials, error) {
	creds, err := readStore()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries := creds.Entries
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && entries[j].Updated.After(entries[j-1].Updated); j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
	return entries, nil
}

func valid(cred Credentials) error {
	if len(cred.NetworkKey) != 64 {
		return errors.New("portalcred: network key must be a SHA-256 hex digest")
	}
	for _, r := range cred.NetworkKey {
		lower := r >= '0' && r <= '9' || r >= 'a' && r <= 'f'
		if !lower {
			return errors.New("portalcred: network key must be lowercase hex")
		}
	}
	if cred.Username == "" {
		return errors.New("portalcred: username is required")
	}
	return nil
}

// readStore loads and validates the store file. A foreign-owned file is
// refused for non-root callers so one user cannot serve another user's
// credentials from a stale file; root may read any owner's store.
func readStore() (store, error) {
	path := credFile()
	info, err := os.Lstat(path)
	if err != nil {
		return store{}, err
	}
	if !info.Mode().IsRegular() {
		return store{}, fmt.Errorf("portal credential store %s is not a regular file", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() && os.Geteuid() != 0 {
		return store{}, fmt.Errorf("portal credential store %s is owned by another user", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return store{}, err
	}
	var creds store
	if err := json.Unmarshal(data, &creds); err != nil {
		return store{}, fmt.Errorf("decode portal credential store: %w", err)
	}
	return creds, nil
}

func writeStore(creds store) error {
	path := credFile()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create nowifi directory: %w", err)
	}
	data, err := json.Marshal(creds)
	if err != nil {
		return fmt.Errorf("encode portal credential store: %w", err)
	}

	file, err := os.CreateTemp(dir, ".portal-credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("create store temporary file: %w", err)
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return fmt.Errorf("protect portal credential store: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write portal credential store: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync portal credential store: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close portal credential store: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace portal credential store: %w", err)
	}
	return nil
}
