//go:build darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	fallbackInterface = "en0"
	ttlKey            = "net.inet.ip.ttl"
	hopLimitKey       = "net.inet6.ip6.hlim"
)

// CaptureSystemProxy records the current SOCKS proxy for the interface's service.
func CaptureSystemProxy(iface string) ProxyState {
	service, err := resolveNetworkService(iface)
	if err != nil {
		return ProxyState{}
	}
	out, err := stateCmd(5*time.Second, "networksetup", "-getsocksfirewallproxy", service)
	if err != nil {
		return ProxyState{}
	}
	st := ProxyState{Captured: true}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Enabled":
			st.Enabled = v == "Yes"
		case "Server":
			st.Host = v
		case "Port":
			st.Port, _ = strconv.Atoi(v)
		}
	}
	return st
}

// RestoreSystemProxy puts back the SOCKS proxy settings captured earlier.
func RestoreSystemProxy(iface string, st ProxyState) error {
	service, err := resolveNetworkService(iface)
	if err != nil {
		return fmt.Errorf("restore proxy: %w", err)
	}
	if st.Host != "" && st.Port > 0 && st.Port <= 65535 {
		if !validProxyHost(st.Host) {
			return fmt.Errorf("invalid saved proxy host %q", st.Host)
		}
		if out, err := stateCmd(5*time.Second, "networksetup", "-setsocksfirewallproxy", service, st.Host, strconv.Itoa(st.Port)); err != nil {
			return fmt.Errorf("restore SOCKS proxy: %w: %s", err, strings.TrimSpace(out))
		}
	}
	want := "off"
	if st.Enabled {
		want = "on"
	}
	if out, err := stateCmd(5*time.Second, "networksetup", "-setsocksfirewallproxystate", service, want); err != nil {
		return fmt.Errorf("restore SOCKS proxy state: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// ProxyHint returns guidance for using a local SOCKS proxy. macOS applies
// the proxy system-wide, so no hint is needed.
func ProxyHint(int) string { return "" }

// CaptureStealth records the current TTL, hop limit, and PF state.
func CaptureStealth(iface string) (*StealthState, error) {
	if _, err := ValidateInterface(iface); err != nil {
		return nil, fmt.Errorf("stealth: %w", err)
	}
	state := &StealthState{
		OriginalTTL:          readSysctl(ttlKey),
		OriginalIPv6HopLimit: readSysctl(hopLimitKey),
		Interface:            iface,
	}
	out, _ := stateCmd(3*time.Second, "pfctl", "-s", "info")
	state.PFWasEnabled = strings.Contains(out, "Status: Enabled")
	return state, nil
}

// EnableStealth applies traffic normalization on macOS.
func EnableStealth(iface string) (*StealthState, error) {
	state, err := CaptureStealth(iface)
	if err != nil {
		return nil, err
	}
	return state, ApplyStealth(state)
}

// ApplyStealth applies traffic normalization using a previously captured state.
func ApplyStealth(state *StealthState) error {
	if state.OriginalTTL <= 0 {
		return fmt.Errorf("failed to read current TTL")
	}
	if err := writeSysctl(ttlKey, 65); err != nil {
		return fmt.Errorf("failed to set TTL: %w", err)
	}
	if state.OriginalIPv6HopLimit > 0 {
		_ = writeSysctl(hopLimitKey, 65)
	}
	if err := loadPFRules(state.Interface); err != nil {
		return fmt.Errorf("failed to load PF rules: %w", err)
	}
	state.PFRulesAdded = true
	if !state.PFWasEnabled {
		_, _ = stateCmd(3*time.Second, "pfctl", "-e")
	}
	return nil
}

// pfLoadCmd passes the PF rules on stdin so no temporary file is needed.
func pfLoadCmd(ctx context.Context, iface string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "pfctl", "-a", "nowifi-stealth", "-f", "-")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("scrub out on %s all random-id min-ttl 64 max-mss 1460\n", iface))
	return cmd
}

var loadPFRules = func(iface string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return pfLoadCmd(ctx, iface).Run()
}

// RestoreStealth restores the captured TTL and hop limit and removes the PF rules.
func RestoreStealth(state *StealthState) error {
	if state == nil {
		return nil
	}
	var errs []error
	if state.OriginalTTL > 0 && state.OriginalTTL <= 255 {
		if err := writeSysctl(ttlKey, state.OriginalTTL); err != nil {
			errs = append(errs, err)
		}
	}
	if state.OriginalIPv6HopLimit > 0 && state.OriginalIPv6HopLimit <= 255 {
		if err := writeSysctl(hopLimitKey, state.OriginalIPv6HopLimit); err != nil {
			errs = append(errs, err)
		}
	}
	if state.PFRulesAdded {
		if out, err := stateCmd(3*time.Second, "pfctl", "-a", "nowifi-stealth", "-F", "all"); err != nil {
			errs = append(errs, fmt.Errorf("remove PF rules: %w: %s", err, strings.TrimSpace(out)))
		}
		if !state.PFWasEnabled {
			_, _ = stateCmd(3*time.Second, "pfctl", "-d")
		}
	}
	return joinErrs(errs)
}

// RemoveLeftoverStealth removes nowifi PF rules when no recorded state exists.
func RemoveLeftoverStealth(iface string) (bool, error) {
	if _, err := ValidateInterface(iface); err != nil {
		return false, err
	}
	out, err := stateCmd(3*time.Second, "pfctl", "-a", "nowifi-stealth", "-s", "rules")
	if err != nil || !strings.Contains(out, "scrub") {
		return false, nil
	}
	if out, err := stateCmd(3*time.Second, "pfctl", "-a", "nowifi-stealth", "-F", "all"); err != nil {
		return false, fmt.Errorf("remove PF rules: %w: %s", err, strings.TrimSpace(out))
	}
	return true, nil
}

// HardwareMAC returns the hardware MAC address of iface when known.
func HardwareMAC(iface string) (string, error) {
	if _, err := ValidateInterface(iface); err != nil {
		return "", err
	}
	out, err := stateCmd(5*time.Second, "networksetup", "-getmacaddress", iface)
	if err != nil {
		return "", fmt.Errorf("hardware MAC unavailable for %s", iface)
	}
	for _, f := range strings.Fields(out) {
		if strings.Count(f, ":") == 5 {
			return normalizeMAC(f)
		}
	}
	return "", fmt.Errorf("hardware MAC unavailable for %s", iface)
}

// AddRouteTracked installs an IPv4 route and reports whether it was new.
func AddRouteTracked(cidr, gateway string) (bool, error) {
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return false, fmt.Errorf("add route: invalid cidr %q: %w", cidr, err)
	}
	if net.ParseIP(gateway) == nil {
		return false, fmt.Errorf("add route: invalid gateway %q", gateway)
	}
	out, err := stateCmd(3*time.Second, "route", "-n", "add", "-net", cidr, gateway)
	if err != nil || strings.Contains(out, "File exists") {
		if strings.Contains(out, "File exists") || strings.Contains(out, "already in table") {
			return false, nil
		}
		return false, fmt.Errorf("route add: %w: %s", err, out)
	}
	return true, nil
}

// DeleteRoute removes an IPv4 route previously added via AddRoute. Missing
// route is not treated as error.
func DeleteRoute(cidr string) error {
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return fmt.Errorf("delete route: invalid cidr %q: %w", cidr, err)
	}
	out, err := stateCmd(3*time.Second, "route", "-n", "delete", "-net", cidr)
	if err != nil {
		if strings.Contains(out, "not in table") || strings.Contains(out, "not found") {
			return nil
		}
		return fmt.Errorf("route delete: %w: %s", err, out)
	}
	return nil
}

func wirelessInterfaces() map[string]bool {
	res := map[string]bool{}
	out, err := stateCmd(5*time.Second, "networksetup", "-listallhardwareports")
	if err != nil {
		return res
	}
	isWifi := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if port, ok := strings.CutPrefix(line, "Hardware Port:"); ok {
			port = strings.TrimSpace(port)
			isWifi = port == "Wi-Fi" || port == "AirPort"
		}
		if dev, ok := strings.CutPrefix(line, "Device:"); ok && isWifi {
			res[strings.TrimSpace(dev)] = true
		}
	}
	return res
}

func defaultRouteInterface() string {
	out, err := stateCmd(3*time.Second, "route", "-n", "get", "default")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		if dev, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok {
			return strings.TrimSpace(dev)
		}
	}
	return ""
}
