// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/platform"
)

// journal is the on-disk record of network changes made by a session.
type journal struct {
	Version     int                    `json:"version"`
	PID         int                    `json:"pid"`
	Updated     time.Time              `json:"updated"`
	Interface   string                 `json:"interface"`
	OriginalMAC string                 `json:"original_mac,omitempty"`
	Stealth     *platform.StealthState `json:"stealth,omitempty"`
	Proxy       *platform.ProxyState   `json:"proxy,omitempty"`
	Routes      []string               `json:"routes,omitempty"`
	WireGuard   bool                   `json:"wireguard,omitempty"`
}

// DefaultJournalPath returns where the restore journal is kept. Root keeps
// it in a root-owned runtime directory so an unprivileged user cannot feed
// commands to a later `sudo nowifi reset`.
func DefaultJournalPath(userDir string) string {
	if os.Geteuid() == 0 {
		return "/var/run/nowifi/restore.json"
	}
	return filepath.Join(userDir, "restore.json")
}

func ensureJournalDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("journal directory %s is not a directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("journal directory %s is owned by another user", dir)
	}
	return nil
}

// ErrPendingJournal means a previous session left unrestored changes.
var ErrPendingJournal = errors.New("a previous nowifi session left network changes behind; run `sudo nowifi reset` first")

// EnableJournal starts recording changes at path. It refuses to overwrite
// a journal left by an earlier session.
func (g *Guard) EnableJournal(path string) error {
	if err := ensureJournalDir(filepath.Dir(path)); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return ErrPendingJournal
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.journalPath = path
	if err := g.writeJournalLocked(); err != nil {
		g.journalPath = ""
		return err
	}
	return nil
}

func (g *Guard) persistLocked() {
	if g.journalPath == "" || g.restored {
		return
	}
	if err := g.writeJournalLocked(); err != nil {
		fmt.Fprintf(os.Stderr, "nowifi: warning: could not update restore journal: %v\n", err)
	}
}

func (g *Guard) writeJournalLocked() error {
	j := journal{
		Version:     1,
		PID:         os.Getpid(),
		Updated:     time.Now().UTC(),
		Interface:   g.iface,
		OriginalMAC: g.originalMAC,
		Stealth:     g.stealthState,
		Proxy:       g.proxy,
		Routes:      g.routes,
		WireGuard:   g.wireGuard,
	}
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(g.journalPath), ".restore-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, g.journalPath)
}

// FromJournal loads a Guard that will undo the changes recorded at path.
// It returns os.ErrNotExist when there is no journal.
func FromJournal(path string) (*Guard, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("restore journal %s is not a regular file", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("restore journal %s is owned by another user", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var j journal
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("read restore journal: %w", err)
	}
	if _, err := platform.ValidateInterface(j.Interface); err != nil {
		return nil, fmt.Errorf("restore journal: %w", err)
	}
	if j.OriginalMAC != "" {
		if _, err := platform.ValidateMAC(j.OriginalMAC); err != nil {
			return nil, fmt.Errorf("restore journal: %w", err)
		}
	}
	for _, r := range j.Routes {
		if _, _, err := net.ParseCIDR(r); err != nil {
			return nil, fmt.Errorf("restore journal: invalid route %q", r)
		}
	}
	if j.Stealth != nil {
		j.Stealth.Interface = j.Interface
	}
	return &Guard{
		iface:        j.Interface,
		originalMAC:  j.OriginalMAC,
		stealthState: j.Stealth,
		proxy:        j.Proxy,
		routes:       j.Routes,
		wireGuard:    j.WireGuard,
		journalPath:  path,
	}, nil
}
