// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package monitor

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// CheckSupport
// ---------------------------------------------------------------------------

func TestCheckSupport_DarwinEn0(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only test")
	}
	// macOS built-in WiFi (en0) never supports monitor mode.
	if CheckSupport("en0") {
		t.Error("CheckSupport(en0) = true on macOS, want false (built-in card)")
	}
}

func TestCheckSupport_NonexistentInterface(t *testing.T) {
	// A fake interface name should return false on any OS.
	if CheckSupport("zzz_nonexistent_99") {
		t.Error("CheckSupport on nonexistent interface = true, want false")
	}
}

func TestCheckSupport_TableDriven(t *testing.T) {
	tests := []struct {
		name  string
		iface string
		want  bool
		skip  string // skip reason if not applicable
	}{
		{
			name:  "darwin en0 returns false",
			iface: "en0",
			want:  false,
			skip:  "linux", // only run on darwin
		},
		{
			name:  "nonexistent interface",
			iface: "fake_iface_xyz",
			want:  false,
		},
		{
			name:  "empty string",
			iface: "",
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skip != "" && runtime.GOOS == tt.skip {
				t.Skipf("skipping on %s", runtime.GOOS)
			}
			got := CheckSupport(tt.iface)
			if got != tt.want {
				t.Errorf("CheckSupport(%q) = %v, want %v", tt.iface, got, tt.want)
			}
		})
	}
}

func TestCheckSupport_UnsupportedOS(t *testing.T) {
	// On non-Linux, non-Darwin, CheckSupport always returns false.
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		if CheckSupport("wlan0") {
			t.Error("CheckSupport should return false on unsupported OS")
		}
	}
}

// ---------------------------------------------------------------------------
// checkSupportDarwin — specific darwin tests
// ---------------------------------------------------------------------------

func TestCheckSupportDarwin_En0AlwaysFalse(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only")
	}
	if checkSupportDarwin("en0") {
		t.Error("checkSupportDarwin(en0) should always be false")
	}
}

func TestCheckSupportDarwin_NonexistentFalse(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only")
	}
	if checkSupportDarwin("zzzfake99") {
		t.Error("checkSupportDarwin(nonexistent) should be false")
	}
}

// ---------------------------------------------------------------------------
// Interface type
// ---------------------------------------------------------------------------

func TestInterfaceStruct(t *testing.T) {
	iface := Interface{
		Name:         "wlan0mon",
		OriginalName: "wlan0",
		WasManaged:   true,
	}

	if iface.Name != "wlan0mon" {
		t.Errorf("Name = %q, want wlan0mon", iface.Name)
	}
	if iface.OriginalName != "wlan0" {
		t.Errorf("OriginalName = %q, want wlan0", iface.OriginalName)
	}
	if !iface.WasManaged {
		t.Error("WasManaged = false, want true")
	}
}

func TestInterfaceStruct_ZeroValue(t *testing.T) {
	var iface Interface
	if iface.Name != "" || iface.OriginalName != "" || iface.WasManaged {
		t.Error("zero-value Interface should have empty fields and false WasManaged")
	}
}

func TestInterfaceStruct_MonitorSuffix(t *testing.T) {
	// Common pattern: monitor mode adds "mon" suffix.
	iface := Interface{Name: "wlan0mon", OriginalName: "wlan0", WasManaged: true}
	if !strings.HasSuffix(iface.Name, "mon") {
		t.Errorf("monitor interface %q doesn't end in 'mon'", iface.Name)
	}
	if !strings.HasPrefix(iface.Name, iface.OriginalName) {
		t.Errorf("monitor name %q should start with original %q", iface.Name, iface.OriginalName)
	}
}

// ---------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------

func TestNewGuard(t *testing.T) {
	g := NewGuard("wlan0")
	if g == nil {
		t.Fatal("NewGuard returned nil")
	}
	if g.iface != "wlan0" {
		t.Errorf("Guard.iface = %q, want wlan0", g.iface)
	}
	if g.monitor != nil {
		t.Error("Guard.monitor should be nil before Enable")
	}
}

func TestNewGuard_DifferentInterfaces(t *testing.T) {
	ifaces := []string{"wlan0", "wlan1", "ath0", "en1"}
	for _, name := range ifaces {
		g := NewGuard(name)
		if g.iface != name {
			t.Errorf("NewGuard(%q).iface = %q", name, g.iface)
		}
	}
}

func TestGuardEnable_UsesInjectedEnable(t *testing.T) {
	expected := &Interface{Name: "test0mon", OriginalName: "test0", WasManaged: true}
	called := false
	g := &Guard{
		iface: "test0",
		enable: func(iface string) (*Interface, error) {
			called = true
			if iface != "test0" {
				t.Fatalf("enable called with %q, want test0", iface)
			}
			return expected, nil
		},
	}

	got, err := g.Enable()
	if err != nil {
		t.Fatalf("Enable() error = %v, want nil", err)
	}
	if !called {
		t.Fatal("Enable() did not use injected enable function")
	}
	if got != expected {
		t.Fatalf("Enable() returned unexpected interface: got %+v want %+v", got, expected)
	}
	if g.monitor != expected {
		t.Fatal("Guard.monitor should store the enabled interface")
	}
}

func TestGuardClose_Idempotent(t *testing.T) {
	g := NewGuard("wlan0")
	// Close without Enable should be safe and return nil.
	if err := g.Close(); err != nil {
		t.Errorf("first Close() error = %v, want nil", err)
	}
	if err := g.Close(); err != nil {
		t.Errorf("second Close() error = %v, want nil", err)
	}
	if err := g.Close(); err != nil {
		t.Errorf("third Close() error = %v, want nil", err)
	}
}

func TestGuardClose_NilMonitor(t *testing.T) {
	g := &Guard{iface: "test0", monitor: nil}
	if err := g.Close(); err != nil {
		t.Errorf("Close with nil monitor: %v", err)
	}
}

func TestGuardClose_NotManaged(t *testing.T) {
	// If WasManaged is false, Close should not attempt to disable.
	g := &Guard{
		iface:   "test0",
		monitor: &Interface{Name: "test0", OriginalName: "test0", WasManaged: false},
	}
	if err := g.Close(); err != nil {
		t.Errorf("Close with WasManaged=false: %v", err)
	}
}

func TestGuardClose_ClearsMonitor(t *testing.T) {
	// After Close with WasManaged=true, g.monitor should be nil.
	disableCalled := false
	g := &Guard{
		iface:   "test0",
		monitor: &Interface{Name: "test0", OriginalName: "test0", WasManaged: true},
		disable: func(mon *Interface) error {
			disableCalled = true
			if mon == nil || mon.Name != "test0" {
				t.Fatalf("disable called with unexpected monitor: %+v", mon)
			}
			return nil
		},
	}
	if err := g.Close(); err != nil {
		t.Fatalf("Close() error = %v, want nil", err)
	}
	if !disableCalled {
		t.Fatal("Close() did not call injected disable function")
	}
	if g.monitor != nil {
		t.Error("Guard.monitor should be nil after Close")
	}
}

// ---------------------------------------------------------------------------
// Enable — platform gate tests
// ---------------------------------------------------------------------------

func TestEnable_DarwinEn0Fails(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only")
	}
	_, err := Enable("en0")
	if err == nil {
		t.Error("Enable(en0) on darwin should return error")
	}
	if !strings.Contains(err.Error(), "built-in macOS Wi-Fi") {
		t.Errorf("error = %q, want to mention built-in macOS Wi-Fi", err.Error())
	}
}

func TestEnable_UnsupportedOS(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		t.Skip("only for unsupported OS")
	}
	_, err := Enable("wlan0")
	if err == nil {
		t.Error("Enable should fail on unsupported OS")
	}
}

// ---------------------------------------------------------------------------
// enableDarwin — en0 rejection
// ---------------------------------------------------------------------------

func TestEnableDarwin_En0Error(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only")
	}
	_, err := enableDarwin("en0")
	if err == nil {
		t.Error("enableDarwin(en0) should return error")
	}
}

// ---------------------------------------------------------------------------
// Disable nil safety
// ---------------------------------------------------------------------------

func TestDisable_NilInterface(t *testing.T) {
	if err := Disable(nil); err != nil {
		t.Errorf("Disable(nil) = %v, want nil", err)
	}
}

func TestDisable_NotManaged(t *testing.T) {
	mon := &Interface{Name: "wlan0", OriginalName: "wlan0", WasManaged: false}
	if err := Disable(mon); err != nil {
		t.Errorf("Disable(WasManaged=false) = %v, want nil", err)
	}
}

// ---------------------------------------------------------------------------
// FindInterfaces
// ---------------------------------------------------------------------------

func TestFindInterfaces_DoesNotPanic(t *testing.T) {
	// Should not panic on any platform, even if no wireless interfaces exist.
	ifaces := FindInterfaces()
	// Result may be nil or empty on CI -- that's fine.
	_ = ifaces
}

func TestFindInterfaces_ResultTypeSlice(t *testing.T) {
	ifaces := FindInterfaces()
	// Even if nil, it should be a valid []string.
	for _, name := range ifaces {
		if name == "" {
			t.Error("FindInterfaces returned empty string in results")
		}
	}
}

// ---------------------------------------------------------------------------
// Regex patterns used internally — test as pure functions
// ---------------------------------------------------------------------------

func TestAirmonOutputRegex(t *testing.T) {
	// enableLinux uses this regex to parse airmon-ng output.
	re := regexp.MustCompile(`\(monitor mode.*enabled on (\S+)\)`)

	tests := []struct {
		input string
		want  string
	}{
		{"(monitor mode enabled on wlan0mon)", "wlan0mon"},
		{"(monitor mode vif enabled on wlan1mon)", "wlan1mon"},
		{"no match here", ""},
	}
	for _, tt := range tests {
		m := re.FindStringSubmatch(tt.input)
		got := ""
		if len(m) > 1 {
			got = m[1]
		}
		if got != tt.want {
			t.Errorf("airmon regex on %q: got %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestIwDevInterfaceRegex(t *testing.T) {
	// findInterfacesLinux uses this regex to parse "iw dev" output.
	re := regexp.MustCompile(`Interface\s+(\S+)`)

	tests := []struct {
		input string
		want  []string
	}{
		{"Interface wlan0\n\ttype managed", []string{"wlan0"}},
		{"Interface wlan0\nInterface wlan1", []string{"wlan0", "wlan1"}},
		{"no interfaces here", nil},
		{"", nil},
	}
	for _, tt := range tests {
		matches := re.FindAllStringSubmatch(tt.input, -1)
		var got []string
		for _, m := range matches {
			got = append(got, m[1])
		}
		if len(got) != len(tt.want) {
			t.Errorf("iw dev regex on %q: got %v, want %v", tt.input, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("iw dev regex[%d]: got %q, want %q", i, got[i], tt.want[i])
			}
		}
	}
}

func TestWiphyRegex(t *testing.T) {
	// getPhyForInterface uses this regex to parse "iw dev <iface> info".
	re := regexp.MustCompile(`wiphy\s+(\d+)`)

	tests := []struct {
		input string
		want  string
	}{
		{"wiphy 0", "0"},
		{"wiphy 3", "3"},
		{"wiphy 42", "42"},
		{"no phy", ""},
	}
	for _, tt := range tests {
		m := re.FindStringSubmatch(tt.input)
		got := ""
		if len(m) > 1 {
			got = m[1]
		}
		if got != tt.want {
			t.Errorf("wiphy regex on %q: got %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestProcWirelessRegex(t *testing.T) {
	// findInterfacesLinux fallback parses /proc/net/wireless.
	re := regexp.MustCompile(`^\s*(\S+):`)

	tests := []struct {
		input string
		want  string
	}{
		{"  wlan0: 0000  ...", "wlan0"},
		{"wlan1: 0000  ...", "wlan1"},
		{"Inter-| sta-|   Quality", ""},
		{" face | tus", ""},
	}
	for _, tt := range tests {
		m := re.FindStringSubmatch(tt.input)
		got := ""
		if len(m) > 1 {
			got = m[1]
		}
		if got != tt.want {
			t.Errorf("proc wireless regex on %q: got %q, want %q", tt.input, got, tt.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Mode detection logic (iw phy output parsing)
// ---------------------------------------------------------------------------

func TestMonitorModeInIwPhyOutput(t *testing.T) {
	// Simulate the iw phy parsing logic from checkSupportLinux.
	output := `Wiphy phy0
	Supported interface modes:
		 * IBSS
		 * managed
		 * AP
		 * monitor
		 * P2P-client`

	inModes := false
	foundMonitor := false
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Supported interface modes:") {
			inModes = true
			continue
		}
		if inModes {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(trimmed, "* monitor") {
				foundMonitor = true
				break
			}
			if trimmed != "" && !strings.HasPrefix(trimmed, "*") {
				inModes = false
			}
		}
	}
	if !foundMonitor {
		t.Error("should detect monitor mode in iw phy output")
	}
}

func TestMonitorModeNotInIwPhyOutput(t *testing.T) {
	output := `Wiphy phy0
	Supported interface modes:
		 * IBSS
		 * managed
		 * AP
	Band 1:`

	inModes := false
	foundMonitor := false
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Supported interface modes:") {
			inModes = true
			continue
		}
		if inModes {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(trimmed, "* monitor") {
				foundMonitor = true
				break
			}
			if trimmed != "" && !strings.HasPrefix(trimmed, "*") {
				inModes = false
			}
		}
	}
	if foundMonitor {
		t.Error("should NOT detect monitor mode when absent")
	}
}

// ---------------------------------------------------------------------------
// Interface filtering logic (findInterfacesDarwin skip prefixes)
// ---------------------------------------------------------------------------

func TestDarwinSkipPrefixes(t *testing.T) {
	skipPrefixes := []string{"lo", "gif", "stf", "bridge", "utun", "awdl", "llw", "ap"}

	tests := []struct {
		iface string
		skip  bool
	}{
		{"lo0", true},
		{"gif0", true},
		{"stf0", true},
		{"bridge0", true},
		{"utun0", true},
		{"awdl0", true},
		{"llw0", true},
		{"ap1", true},
		{"en0", false}, // en0 is special-cased separately
		{"en1", false},
		{"wlan0", false},
	}

	for _, tt := range tests {
		shouldSkip := false
		for _, prefix := range skipPrefixes {
			if strings.HasPrefix(tt.iface, prefix) {
				shouldSkip = true
				break
			}
		}
		if shouldSkip != tt.skip {
			t.Errorf("interface %q: skip=%v, want %v", tt.iface, shouldSkip, tt.skip)
		}
	}
}

// ---------------------------------------------------------------------------
// getPhyForInterface — non-existent interface
// ---------------------------------------------------------------------------

func TestGetPhyForInterface_NonExistent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only")
	}
	phy := getPhyForInterface("zzz_nonexistent_99")
	if phy != "" {
		t.Errorf("getPhyForInterface(nonexistent) = %q, want empty", phy)
	}
}

// ---------------------------------------------------------------------------
// USB adapter detection
// ---------------------------------------------------------------------------

const usbProfilerFixture = `{
  "SPUSBDataType" : [
    {
      "_name" : "USB31Bus",
      "_items" : [
        {
          "_name" : "4-Port USB 3.0 Hub",
          "_items" : [
            {
              "_name" : "Keyboard",
              "vendor_id" : "0x05ac",
              "product_id" : "0x0220"
            },
            {
              "_name" : "RTL8812BU WiFi Adapter",
              "vendor_id" : "0x0bda",
              "product_id" : "0xb812"
            }
          ]
        }
      ]
    }
  ]
}`

const usbProfilerNamesFixture = `{
  "SPUSBDataType" : [
    {
      "_name" : "USB Bus",
      "_items" : [
        {
          "_name" : "Keyboard",
          "vendor_id" : "0x05ac",
          "product_id" : "0x0220"
        },
        {
          "_name" : "mediaTek MT7612U wireless adapter",
          "vendor_id" : "0x1234",
          "product_id" : "0x5678"
        },
        {
          "_name" : "Alfa AWUS036ACH rtl8812au",
          "vendor_id" : "0x9999",
          "product_id" : "0x0001"
        },
        {
          "_name" : "Generic WLAN Dongle",
          "vendor_id" : "0x9999",
          "product_id" : "0x0002"
        }
      ]
    }
  ]
}`

func TestParseUSBAdaptersDarwin(t *testing.T) {
	adapters := parseUSBAdaptersDarwin([]byte(usbProfilerFixture))
	if len(adapters) != 1 {
		t.Fatalf("parseUSBAdaptersDarwin found %d adapters, want 1: %+v", len(adapters), adapters)
	}
	got := adapters[0]
	if got.Vendor != "0x0bda" {
		t.Errorf("Vendor = %q, want %q", got.Vendor, "0x0bda")
	}
	if got.Product != "RTL8812BU WiFi Adapter" {
		t.Errorf("Product = %q, want %q", got.Product, "RTL8812BU WiFi Adapter")
	}
	if got.Chipset != "RTL8812BU" {
		t.Errorf("Chipset = %q, want RTL8812BU", got.Chipset)
	}
}

func TestParseUSBAdaptersDarwin_MalformedJSON(t *testing.T) {
	if adapters := parseUSBAdaptersDarwin([]byte("not json")); adapters != nil {
		t.Errorf("malformed JSON yielded %v, want nil", adapters)
	}
}

func TestParseUSBAdaptersDarwin_NameMatching(t *testing.T) {
	adapters := parseUSBAdaptersDarwin([]byte(usbProfilerNamesFixture))
	if len(adapters) != 2 {
		t.Fatalf("found %d adapters, want 2: %+v", len(adapters), adapters)
	}
	chipsets := make(map[string]bool, len(adapters))
	for _, adapter := range adapters {
		chipsets[adapter.Chipset] = true
	}
	if !chipsets["MT7612U"] || !chipsets["RTL8812AU"] {
		t.Errorf("name matching missed chipsets, got %v", chipsets)
	}
	if chipsets["RTL8812BU"] {
		t.Errorf("keyboard and generic dongle must not match a chipset, got %v", chipsets)
	}
}

func TestParseUSBAdaptersLinux(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   []USBAdapter
	}{
		{
			name: "atheros ar9271 among other devices",
			output: "Bus 001 Device 004: ID 0cf3:9271 Atheros Communications, Inc. AR9271 802.11n\n" +
				"Bus 001 Device 001: ID 1d6b:0002 Linux Foundation 2.0 root hub\n",
			want: []USBAdapter{
				{Vendor: "0cf3", Product: "Atheros Communications, Inc. AR9271 802.11n", Chipset: "AR9271"},
			},
		},
		{
			name:   "ralink rt5370 without description",
			output: "Bus 002 Device 003: ID 148f:5370\n",
			want:   []USBAdapter{{Vendor: "148f", Product: "", Chipset: "RT5370"}},
		},
		{
			name:   "realtek rtlsdu id no match",
			output: "Bus 001 Device 005: ID 0bda:2838 Realtek RTL2838UHIDIR\n",
			want:   nil,
		},
		{
			name:   "no known chipset",
			output: "Bus 001 Device 002: ID 8087:0026 Intel Corp.\n",
			want:   nil,
		},
		{
			name:   "malformed lines ignored",
			output: "garbage line\nID zzzz:dddd nope\n",
			want:   nil,
		},
		{
			name:   "empty output",
			output: "",
			want:   nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseUSBAdaptersLinux(tt.output)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d adapters %+v, want %d", len(got), got, len(tt.want))
			}
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Errorf("adapter[%d] = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestMatchChipset(t *testing.T) {
	tests := []struct {
		name      string
		vendorID  string
		productID string
		prodName  string
		want      string
		wantOK    bool
	}{
		{name: "id with 0x prefix", vendorID: "0x0bda", productID: "0x8812", prodName: "Unknown dongle", want: "RTL8812AU", wantOK: true},
		{name: "id without prefix", vendorID: "0cf3", productID: "9271", prodName: "", want: "AR9271", wantOK: true},
		{name: "uppercase ids", vendorID: "0BDA", productID: "B812", prodName: "", want: "RTL8812BU", wantOK: true},
		{name: "mediatek alt id", vendorID: "0e8d", productID: "7612", prodName: "", want: "MT7612U", wantOK: true},
		{name: "unknown id matching name", vendorID: "0x1234", productID: "0x5678", prodName: "MT7612U Wireless", want: "MT7612U", wantOK: true},
		{name: "case-insensitive name", vendorID: "", productID: "", prodName: "alfa rt5372 adapter", want: "RT5372", wantOK: true},
		{name: "specific name beats generic", vendorID: "", productID: "", prodName: "RTL8812BU WiFi", want: "RTL8812BU", wantOK: true},
		{name: "no match", vendorID: "0x05ac", productID: "0x0220", prodName: "Keyboard", want: "", wantOK: false},
		{name: "empty everything", vendorID: "", productID: "", prodName: "", want: "", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := matchChipset(tt.vendorID, tt.productID, tt.prodName)
			if ok != tt.wantOK || got != tt.want {
				t.Errorf("matchChipset(%q, %q, %q) = (%q, %v), want (%q, %v)",
					tt.vendorID, tt.productID, tt.prodName, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestUSBAdapters_InjectableOutput(t *testing.T) {
	oldGoos, oldList := usbGoos, usbListOutput
	t.Cleanup(func() { usbGoos, usbListOutput = oldGoos, oldList })

	t.Run("linux lsusb output", func(t *testing.T) {
		usbGoos = "linux"
		usbListOutput = func() ([]byte, error) {
			return []byte("Bus 001 Device 004: ID 148f:5372 Ralink Technology, Corp. RT5372\n"), nil
		}
		got := USBAdapters()
		if len(got) != 1 || got[0].Chipset != "RT5372" {
			t.Fatalf("USBAdapters() = %+v, want one RT5372 adapter", got)
		}
		if got[0].Vendor != "148f" {
			t.Errorf("Vendor = %q, want 148f", got[0].Vendor)
		}
	})

	t.Run("darwin profiler json", func(t *testing.T) {
		usbGoos = "darwin"
		usbListOutput = func() ([]byte, error) {
			return []byte(usbProfilerFixture), nil
		}
		got := USBAdapters()
		if len(got) != 1 || got[0].Chipset != "RTL8812BU" || got[0].Vendor != "0x0bda" {
			t.Fatalf("USBAdapters() = %+v, want one RTL8812BU adapter with vendor 0x0bda", got)
		}
	})

	t.Run("probe error yields no adapters", func(t *testing.T) {
		usbGoos = "linux"
		usbListOutput = func() ([]byte, error) { return nil, fmt.Errorf("probe failed") }
		if got := USBAdapters(); got != nil {
			t.Errorf("USBAdapters() = %v with probe error, want nil", got)
		}
	})
}
