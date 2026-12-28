// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package monitor

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// USBAdapter is a USB Wi-Fi adapter detected on this machine whose chipset is
// known to support monitor mode. Vendor is the raw USB vendor ID as reported
// by the OS (for example "0bda" or "0x0bda"), Product is the OS-reported
// product string, and Chipset is nowifi's canonical chipset name
// (for example "RTL8812AU").
type USBAdapter struct {
	Vendor  string
	Product string
	Chipset string
}

// usbChipsets maps normalized "vendor:product" USB IDs to the canonical
// chipset names known to support monitor mode.
var usbChipsets = map[string]string{
	"0bda:8812": "RTL8812AU",
	"0bda:b812": "RTL8812BU",
	"0bda:b82c": "RTL8812BU",
	"0bda:0811": "RTL8811AU",
	"0bda:8811": "RTL8811AU",
	"0cf3:9271": "AR9271",
	"0cf3:7010": "AR7010",
	"0e8d:7662": "MT7612U",
	"0e8d:7612": "MT7612U",
	"148f:5372": "RT5372",
	"148f:5370": "RT5370",
	"148f:5572": "RT5572",
}

// usbNameChipsets matches chipset keywords in OS-reported product strings,
// most specific keyword first, so "RTL8812BU" wins over the generic
// "RTL8812" fallback.
var usbNameChipsets = []struct {
	keyword string
	chipset string
}{
	{"rtl8812bu", "RTL8812BU"},
	{"rtl8812au", "RTL8812AU"},
	{"rtl8812", "RTL8812AU"},
	{"rtl8811", "RTL8811AU"},
	{"ar9271", "AR9271"},
	{"ar7010", "AR7010"},
	{"mt7612", "MT7612U"},
	{"rt5372", "RT5372"},
	{"rt5370", "RT5370"},
	{"rt5572", "RT5572"},
}

var (
	// usbGoos is the target OS for USB detection, overridable in tests.
	usbGoos = runtime.GOOS

	// usbListOutput runs the platform-specific USB listing command. It is a
	// package variable so tests can inject fixture output.
	usbListOutput = usbListOutputOS
)

// USBAdapters lists USB Wi-Fi adapters attached to this machine whose chipset
// is known to support monitor mode. It shells out to a local system command
// (system_profiler on macOS, lsusb on Linux) and performs no network access.
// Detection is only useful on darwin and linux; other platforms return nil.
// A missing listing tool or a failed probe is treated as no data, not an
// error, so callers only need to handle an empty result.
func USBAdapters() []USBAdapter {
	out, err := usbListOutput()
	if err != nil {
		return nil
	}
	switch usbGoos {
	case "darwin":
		return parseUSBAdaptersDarwin(out)
	case "linux":
		return parseUSBAdaptersLinux(string(out))
	default:
		return nil
	}
}

// usbListOutputOS returns raw USB device data for the current platform.
// On Linux a missing lsusb yields (nil, nil): no data, no error.
func usbListOutputOS() ([]byte, error) {
	switch runtime.GOOS {
	case "darwin":
		out, err := monitorOutput(10*time.Second, "system_profiler", "SPUSBDataType", "-json")
		if err != nil {
			return nil, fmt.Errorf("system_profiler: %w", err)
		}
		return out, nil
	case "linux":
		if _, err := exec.LookPath("lsusb"); err != nil {
			return nil, nil
		}
		out, err := monitorOutput(5*time.Second, "lsusb")
		if err != nil {
			return nil, fmt.Errorf("lsusb: %w", err)
		}
		return out, nil
	default:
		return nil, nil
	}
}

// usbNode is one entry in a system_profiler SPUSBDataType report. Entries
// nest arbitrarily via _items (buses contain hubs contain devices).
type usbNode struct {
	Name      string    `json:"_name"`
	VendorID  string    `json:"vendor_id"`
	ProductID string    `json:"product_id"`
	Items     []usbNode `json:"_items"`
}

// parseUSBAdaptersDarwin extracts monitor-capable USB Wi-Fi adapters from
// system_profiler SPUSBDataType -json output, walking the nested device tree.
func parseUSBAdaptersDarwin(data []byte) []USBAdapter {
	var report struct {
		USB []usbNode `json:"SPUSBDataType"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil
	}

	var adapters []USBAdapter
	var walk func(nodes []usbNode)
	walk = func(nodes []usbNode) {
		for _, node := range nodes {
			if chipset, ok := matchChipset(node.VendorID, node.ProductID, node.Name); ok {
				adapters = append(adapters, USBAdapter{
					Vendor:  node.VendorID,
					Product: node.Name,
					Chipset: chipset,
				})
			}
			walk(node.Items)
		}
	}
	walk(report.USB)
	return adapters
}

// lsusbLineRE matches the "ID vendor:product [description]" part of an lsusb
// output line.
var lsusbLineRE = regexp.MustCompile(`ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s*(.*)`)

// parseUSBAdaptersLinux extracts monitor-capable USB Wi-Fi adapters from
// lsusb output lines of the form
// "Bus 001 Device 004: ID 0cf3:9271 Atheros AR9271".
func parseUSBAdaptersLinux(output string) []USBAdapter {
	var adapters []USBAdapter
	for _, line := range strings.Split(output, "\n") {
		m := lsusbLineRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if chipset, ok := matchChipset(m[1], m[2], m[3]); ok {
			adapters = append(adapters, USBAdapter{
				Vendor:  m[1],
				Product: strings.TrimSpace(m[3]),
				Chipset: chipset,
			})
		}
	}
	return adapters
}

// matchChipset resolves a detected USB device to a monitor-capable chipset by
// vendor:product ID first, then by case-insensitive chipset keywords in the
// product name. It returns the canonical chipset name and whether it matched.
func matchChipset(vendorID, productID, name string) (string, bool) {
	if chipset, ok := usbChipsets[normalizeUSBID(vendorID)+":"+normalizeUSBID(productID)]; ok {
		return chipset, true
	}
	lower := strings.ToLower(name)
	for _, entry := range usbNameChipsets {
		if strings.Contains(lower, entry.keyword) {
			return entry.chipset, true
		}
	}
	return "", false
}

// normalizeUSBID lowercases a USB ID and strips the optional 0x prefix, so
// "0x0bda" and "0bda" compare equal.
func normalizeUSBID(id string) string {
	fields := strings.Fields(id)
	if len(fields) == 0 {
		return ""
	}
	id = strings.ToLower(fields[0])
	return strings.TrimPrefix(id, "0x")
}
