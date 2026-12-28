// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// stateCmd runs a command used to capture or restore network state.
// Tests replace it to observe the exact commands issued.
var stateCmd = func(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	return string(out), err
}

// ProxyState is a snapshot of the system SOCKS proxy settings.
type ProxyState struct {
	Captured bool              `json:"captured"`
	Enabled  bool              `json:"enabled,omitempty"`
	Host     string            `json:"host,omitempty"`
	Port     int               `json:"port,omitempty"`
	Mode     string            `json:"mode,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
}

// WireGuardInterface is the only WireGuard interface nowifi brings up.
const WireGuardInterface = "wg-nowifi"

// WireGuardUp reports whether the nowifi WireGuard interface exists.
func WireGuardUp() bool {
	_, err := net.InterfaceByName(WireGuardInterface)
	return err == nil
}

// StopWireGuard brings down the nowifi WireGuard interface if it is up.
func StopWireGuard() error {
	if !WireGuardUp() {
		return nil
	}
	out, err := stateCmd(10*time.Second, "wg-quick", "down", WireGuardInterface)
	if err != nil {
		return fmt.Errorf("wg-quick down %s: %w: %s", WireGuardInterface, err, strings.TrimSpace(out))
	}
	return nil
}

func readSysctl(key string) int {
	out, err := stateCmd(3*time.Second, "sysctl", "-n", key)
	if err != nil {
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || v <= 0 || v > 255 {
		return 0
	}
	return v
}

func writeSysctl(key string, v int) error {
	out, err := stateCmd(3*time.Second, "sysctl", "-w", fmt.Sprintf("%s=%d", key, v))
	if err != nil {
		return fmt.Errorf("sysctl %s=%d: %w: %s", key, v, err, strings.TrimSpace(out))
	}
	return nil
}

// DisableStealth restores original TTL and removes stealth firewall rules.
func DisableStealth(state *StealthState) {
	_ = RestoreStealth(state)
}

// AddRoute installs an IPv4 route. An existing route is not an error.
func AddRoute(cidr, gateway string) error {
	_, err := AddRouteTracked(cidr, gateway)
	return err
}

// InterfaceCandidate describes a network interface for default selection.
type InterfaceCandidate struct {
	Name     string
	Wireless bool
	Up       bool
	HasAddr  bool
}

// pickInterface chooses the best interface: an active Wi-Fi interface first,
// then the default-route interface, then any Wi-Fi interface.
func pickInterface(cands []InterfaceCandidate, defaultRoute, fallback string) string {
	sorted := append([]InterfaceCandidate(nil), cands...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, c := range sorted {
		if c.Wireless && c.Up && c.HasAddr && c.Name == defaultRoute {
			return c.Name
		}
	}
	for _, c := range sorted {
		if c.Wireless && c.Up && c.HasAddr {
			return c.Name
		}
	}
	if defaultRoute != "" {
		for _, c := range sorted {
			if c.Name == defaultRoute {
				return c.Name
			}
		}
	}
	for _, c := range sorted {
		if c.Wireless {
			return c.Name
		}
	}
	for _, c := range sorted {
		if c.Up && c.HasAddr {
			return c.Name
		}
	}
	return fallback
}

// DefaultInterface returns the active Wi-Fi interface, falling back to the
// interface that carries the default route.
func DefaultInterface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fallbackInterface
	}
	wireless := wirelessInterfaces()
	var cands []InterfaceCandidate
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		c := InterfaceCandidate{
			Name:     ifc.Name,
			Wireless: wireless[ifc.Name],
			Up:       ifc.Flags&net.FlagUp != 0,
		}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
					c.HasAddr = true
					break
				}
			}
		}
		cands = append(cands, c)
	}
	return pickInterface(cands, defaultRouteInterface(), fallbackInterface)
}

// InterfaceExists reports whether a network interface with this name exists.
func InterfaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

func joinErrs(errs []error) error {
	return errors.Join(errs...)
}

func validProxyHost(host string) bool {
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	_, err := ValidateDomain(host)
	return err == nil
}

// RedactedSSID is reported when the operating system hides the network name.
const RedactedSSID = "<redacted>"

// UnknownSSID is reported when no Wi-Fi network name could be read.
const UnknownSSID = "<unknown>"

// NetworkName returns the SSID, or "" when it is hidden or unknown.
func (w *WifiInfo) NetworkName() string {
	if w == nil || w.SSID == RedactedSSID || w.SSID == UnknownSSID {
		return ""
	}
	return w.SSID
}

// InterfaceConnected reports whether iface is up and has a usable address.
func InterfaceConnected(name string) bool {
	ifc, err := net.InterfaceByName(name)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}
