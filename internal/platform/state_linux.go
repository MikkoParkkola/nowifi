//go:build linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	fallbackInterface = "wlan0"
	ttlKey            = "net.ipv4.ip_default_ttl"
	hopLimitKey       = "net.ipv6.conf.all.hop_limit"
)

var proxyEnvKeys = []string{"ALL_PROXY", "all_proxy", "SOCKS_PROXY"}

// gsettingsCmd builds a gsettings invocation for the desktop user. Under
// sudo it targets the invoking user's session bus.
func gsettingsCmd(args ...string) []string {
	sudoUID := os.Getenv("SUDO_UID")
	if os.Geteuid() == 0 && sudoUID != "" && sudoUID != "0" {
		if uid, err := strconv.Atoi(sudoUID); err == nil && uid > 0 {
			if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
				bus := "/run/user/" + strconv.Itoa(uid) + "/bus"
				if _, err := os.Stat(bus); err == nil {
					return append([]string{"sudo", "-n", "-u", u.Username, "env",
						"DBUS_SESSION_BUS_ADDRESS=unix:path=" + bus, "gsettings"}, args...)
				}
			}
		}
	}
	return append([]string{"gsettings"}, args...)
}

// desktopProxy reports whether GNOME proxy settings of a desktop session
// can be changed. Without a session bus, gsettings would only change the
// settings of the root account.
var desktopProxy = func() bool {
	if !hasCmd("gsettings") {
		return false
	}
	if os.Geteuid() == 0 && os.Getenv("SUDO_UID") != "" && os.Getenv("SUDO_UID") != "0" {
		return gsettingsCmd()[0] == "sudo"
	}
	return os.Getenv("DBUS_SESSION_BUS_ADDRESS") != ""
}

func gsettingsGet(schema, key string) (string, bool) {
	out, err := stateCmd(5*time.Second, gsettingsCmd("get", schema, key)...)
	if err != nil {
		return "", false
	}
	return strings.Trim(strings.TrimSpace(out), "'"), true
}

func gsettingsSet(schema, key, value string) error {
	out, err := stateCmd(5*time.Second, gsettingsCmd("set", schema, key, value)...)
	if err != nil {
		return fmt.Errorf("gsettings set %s %s: %w: %s", schema, key, err, strings.TrimSpace(out))
	}
	return nil
}

// CaptureSystemProxy records the current proxy environment and GNOME settings.
func CaptureSystemProxy(string) ProxyState {
	st := ProxyState{Captured: true, Env: map[string]string{}}
	for _, k := range proxyEnvKeys {
		if v, ok := os.LookupEnv(k); ok {
			st.Env[k] = v
		}
	}
	if desktopProxy() {
		if mode, ok := gsettingsGet("org.gnome.system.proxy", "mode"); ok {
			st.Mode = mode
			st.Enabled = mode == "manual"
			st.Host, _ = gsettingsGet("org.gnome.system.proxy.socks", "host")
			port, _ := gsettingsGet("org.gnome.system.proxy.socks", "port")
			st.Port, _ = strconv.Atoi(port)
		}
	}
	return st
}

// RestoreSystemProxy puts back the proxy settings captured earlier.
func RestoreSystemProxy(_ string, st ProxyState) error {
	for _, k := range proxyEnvKeys {
		if v, ok := st.Env[k]; ok {
			_ = os.Setenv(k, v)
		} else {
			_ = os.Unsetenv(k)
		}
	}
	if st.Mode == "" {
		return nil
	}
	if !desktopProxy() {
		return fmt.Errorf("cannot reach the desktop session to restore the GNOME proxy; run `sudo nowifi reset` from that session")
	}
	switch st.Mode {
	case "none", "manual", "auto":
	default:
		return fmt.Errorf("invalid saved proxy mode %q", st.Mode)
	}
	var errs []error
	host := st.Host
	if host != "" && !validProxyHost(host) {
		return fmt.Errorf("invalid saved proxy host %q", host)
	}
	if host == "" {
		host = "''"
	}
	if err := gsettingsSet("org.gnome.system.proxy.socks", "host", host); err != nil {
		errs = append(errs, err)
	}
	if st.Port >= 0 && st.Port <= 65535 {
		if err := gsettingsSet("org.gnome.system.proxy.socks", "port", strconv.Itoa(st.Port)); err != nil {
			errs = append(errs, err)
		}
	}
	if err := gsettingsSet("org.gnome.system.proxy", "mode", st.Mode); err != nil {
		errs = append(errs, err)
	}
	return joinErrs(errs)
}

// SetSystemProxy configures a SOCKS proxy via environment variables and,
// where available, the desktop user's GNOME settings.
func SetSystemProxy(iface string, port int) error {
	proxyURL := fmt.Sprintf("socks5://127.0.0.1:%d", port)
	for _, k := range proxyEnvKeys {
		_ = os.Setenv(k, proxyURL)
	}
	if desktopProxy() {
		if _, ok := gsettingsGet("org.gnome.system.proxy", "mode"); !ok {
			return nil
		}
		_ = gsettingsSet("org.gnome.system.proxy.socks", "host", "127.0.0.1")
		_ = gsettingsSet("org.gnome.system.proxy.socks", "port", strconv.Itoa(port))
		_ = gsettingsSet("org.gnome.system.proxy", "mode", "manual")
	}
	return nil
}

// ClearSystemProxy removes the system-wide SOCKS proxy.
func ClearSystemProxy(iface string) error {
	for _, k := range proxyEnvKeys {
		_ = os.Unsetenv(k)
	}
	if desktopProxy() {
		_ = gsettingsSet("org.gnome.system.proxy", "mode", "none")
	}
	return nil
}

// ProxyHint explains how applications can use a local SOCKS proxy on Linux.
func ProxyHint(port int) string {
	prefix := "Linux cannot route every application through this proxy."
	if desktopProxy() {
		prefix = "GNOME proxy settings were updated. Other applications need to be pointed here."
	}
	return fmt.Sprintf("%s Use SOCKS5 host 127.0.0.1 and port %d, for example: export ALL_PROXY=socks5h://127.0.0.1:%d", prefix, port, port)
}

func stealthRule(kind, op, iface string) []string {
	if kind == "ip6tables" {
		return []string{"ip6tables", "-t", "mangle", op, "POSTROUTING", "-o", iface, "-j", "HL", "--hl-set", "64"}
	}
	return []string{"iptables", "-t", "mangle", op, "POSTROUTING", "-o", iface, "-j", "TTL", "--ttl-set", "64"}
}

// CaptureStealth records the current TTL and hop limit without changing them.
func CaptureStealth(iface string) (*StealthState, error) {
	if _, err := ValidateInterface(iface); err != nil {
		return nil, fmt.Errorf("stealth: %w", err)
	}
	return &StealthState{
		OriginalTTL:          readSysctl(ttlKey),
		OriginalIPv6HopLimit: readSysctl(hopLimitKey),
		Interface:            iface,
	}, nil
}

// EnableStealth applies traffic normalization on Linux.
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
	for _, kind := range []string{"iptables", "ip6tables"} {
		if _, err := stateCmd(3*time.Second, stealthRule(kind, "-A", state.Interface)...); err == nil {
			state.Rules = append(state.Rules, kind)
		}
	}
	state.PFRulesAdded = len(state.Rules) > 0
	if state.OriginalIPv6HopLimit > 0 {
		_ = writeSysctl(hopLimitKey, 65)
	}
	return nil
}

// RestoreStealth restores the captured TTL and hop limit and removes the
// exact firewall rules that were added.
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
	if state.PFRulesAdded || len(state.Rules) > 0 {
		if _, err := ValidateInterface(state.Interface); err != nil {
			errs = append(errs, fmt.Errorf("remove firewall rules: %w", err))
			return joinErrs(errs)
		}
		rules := state.Rules
		if len(rules) == 0 {
			rules = []string{"iptables", "ip6tables"}
		}
		for _, kind := range rules {
			if kind != "iptables" && kind != "ip6tables" {
				continue
			}
			if out, err := stateCmd(3*time.Second, stealthRule(kind, "-D", state.Interface)...); err != nil {
				lower := strings.ToLower(out)
				if strings.Contains(lower, "does a matching rule exist") || strings.Contains(lower, "no chain/target/match") {
					continue // already gone
				}
				errs = append(errs, fmt.Errorf("remove %s rule: %w: %s", kind, err, strings.TrimSpace(out)))
			}
		}
	}
	return joinErrs(errs)
}

// RemoveLeftoverStealth removes nowifi firewall rules on iface when no
// recorded state is available.
func RemoveLeftoverStealth(iface string) (bool, error) {
	if _, err := ValidateInterface(iface); err != nil {
		return false, err
	}
	removed := false
	for _, kind := range []string{"iptables", "ip6tables"} {
		for i := 0; i < 10; i++ {
			if _, err := stateCmd(3*time.Second, stealthRule(kind, "-C", iface)...); err != nil {
				break
			}
			if out, err := stateCmd(3*time.Second, stealthRule(kind, "-D", iface)...); err != nil {
				return removed, fmt.Errorf("remove %s rule: %w: %s", kind, err, strings.TrimSpace(out))
			}
			removed = true
		}
	}
	return removed, nil
}

// HardwareMAC returns the permanent MAC address of iface when known.
func HardwareMAC(iface string) (string, error) {
	if _, err := ValidateInterface(iface); err != nil {
		return "", err
	}
	out, err := stateCmd(3*time.Second, "ethtool", "-P", iface)
	if err != nil {
		return "", fmt.Errorf("permanent MAC unavailable for %s", iface)
	}
	fields := strings.Fields(out)
	if len(fields) == 0 {
		return "", fmt.Errorf("permanent MAC unavailable for %s", iface)
	}
	mac, err := normalizeMAC(fields[len(fields)-1])
	if err != nil || mac == "00:00:00:00:00:00" {
		return "", fmt.Errorf("permanent MAC unavailable for %s", iface)
	}
	return mac, nil
}

// AddRouteTracked installs an IPv4 route and reports whether it was new.
func AddRouteTracked(cidr, gateway string) (bool, error) {
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return false, fmt.Errorf("add route: invalid cidr %q: %w", cidr, err)
	}
	if net.ParseIP(gateway) == nil {
		return false, fmt.Errorf("add route: invalid gateway %q", gateway)
	}
	out, err := stateCmd(3*time.Second, "ip", "route", "add", cidr, "via", gateway)
	if err != nil {
		if strings.Contains(out, "File exists") || strings.Contains(out, "already exists") {
			return false, nil
		}
		return false, fmt.Errorf("ip route add: %w: %s", err, out)
	}
	return true, nil
}

// DeleteRoute removes an IPv4 route previously added via AddRoute. Missing
// route is not treated as error.
func DeleteRoute(cidr string) error {
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return fmt.Errorf("delete route: invalid cidr %q: %w", cidr, err)
	}
	out, err := stateCmd(3*time.Second, "ip", "route", "del", cidr)
	if err != nil {
		if strings.Contains(out, "No such process") || strings.Contains(out, "not found") {
			return nil
		}
		return fmt.Errorf("ip route del: %w: %s", err, out)
	}
	return nil
}

func wirelessInterfaces() map[string]bool {
	res := map[string]bool{}
	entries, _ := os.ReadDir("/sys/class/net")
	for _, e := range entries {
		base := filepath.Join("/sys/class/net", e.Name())
		if _, err := os.Stat(filepath.Join(base, "wireless")); err == nil {
			res[e.Name()] = true
		} else if _, err := os.Stat(filepath.Join(base, "phy80211")); err == nil {
			res[e.Name()] = true
		}
	}
	return res
}

func defaultRouteInterface() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	return parseDefaultRouteInterface(string(data))
}

func parseDefaultRouteInterface(table string) string {
	best, bestMetric := "", -1
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || f[1] != "00000000" {
			continue
		}
		metric, _ := strconv.Atoi(f[6])
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = f[0], metric
		}
	}
	return best
}
