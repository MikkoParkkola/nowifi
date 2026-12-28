// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package failreport

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/MikkoParkkola/nowifi/internal/forensics"
)

// Preview returns the privacy-sanitized package that export or submission
// would disclose. The raw queued package remains local.
func Preview(id string) (*forensics.Package, *Entry, error) {
	pkg, entry, err := Load(id)
	if err != nil {
		return nil, nil, err
	}
	return Sanitize(pkg), entry, nil
}

// Export writes a new sanitized JSON report without overwriting an existing
// file. destination may be a directory or an explicit .json path.
func Export(id, destination string) (string, error) {
	if filepath.Base(id) != id || id == "." || id == ".." || id == "" {
		return "", fmt.Errorf("invalid report id")
	}
	pkg, _, err := Preview(id)
	if err != nil {
		return "", err
	}
	if info, statErr := os.Stat(destination); statErr == nil && info.IsDir() {
		destination = filepath.Join(destination, "nowifi-"+id+"-sanitized.json")
	}
	if filepath.Ext(destination) != ".json" {
		return "", fmt.Errorf("forensic export destination must end in .json")
	}
	data, err := json.MarshalIndent(pkg, "", "  ")
	if err != nil {
		return "", err
	}
	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = os.Remove(destination)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return "", err
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	ok = true
	return destination, nil
}

// Delete removes one queued report without following caller-controlled paths.
func Delete(id string) error {
	if filepath.Base(id) != id || id == "." || id == ".." || id == "" || strings.ContainsAny(id, `/\\`) {
		return fmt.Errorf("invalid report id")
	}
	return os.RemoveAll(filepath.Join(queueDir(), id))
}

// Summary gives the user a useful local outcome without exposing raw logs.
func Summary(id string) (string, error) {
	pkg, _, err := Load(id)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d candidate channels recorded. No method in this package reached verified internet access. The report remains stored only on this device until you export or submit it.", len(pkg.Holes)), nil
}
