// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package failreport

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateExportAndDelete(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	id, err := Enqueue(samplePackage(), "OwnedLab")
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "report.json")
	path, err := Export(id, destination)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if fullMACRE.Match(data) {
		t.Fatalf("sanitized export leaked a full MAC: %s", data)
	}
	if _, err := Export(id, destination); err == nil {
		t.Fatal("export silently overwrote an existing file")
	}
	if err := Delete("../escape"); err == nil {
		t.Fatal("path traversal report id accepted")
	}
	if err := Delete(id); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if PendingCount() != 0 {
		t.Fatal("deleted report remains queued")
	}
}

func TestPreviewDoesNotMutateRawPackage(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	id, err := Enqueue(samplePackage(), "OwnedLab")
	if err != nil {
		t.Fatal(err)
	}
	preview, _, err := Preview(id)
	if err != nil {
		t.Fatal(err)
	}
	if fullMACRE.MatchString(preview.Raw.SelfMAC) {
		t.Fatal("preview exposed raw self MAC")
	}
	raw, _, err := Load(id)
	if err != nil {
		t.Fatal(err)
	}
	if raw.Raw.SelfMAC != samplePackage().Raw.SelfMAC {
		t.Fatal("preview modified the stored raw package")
	}
}
