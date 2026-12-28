//go:build darwin

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/discover"
	"github.com/MikkoParkkola/nowifi/internal/platform"
)

func unsupportedPlatformError() error { return errors.New("macOS privileged helper is unavailable") }

type commandRunner interface {
	Output(context.Context, string, ...string) ([]byte, error)
	Run(context.Context, string, ...string) error
}

type fixedCommandRunner struct{}

func (fixedCommandRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

func (fixedCommandRunner) Run(ctx context.Context, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Run()
}

type darwinNetworkOperations struct {
	paths Paths
	run   commandRunner
}

func newNetworkOperations(paths Paths) networkOperations {
	return darwinNetworkOperations{paths: paths, run: fixedCommandRunner{}}
}

func (o darwinNetworkOperations) Scan(_ context.Context, iface string) ([]Network, error) {
	found, err := discover.ScanNetworks(iface)
	if err != nil {
		return nil, fmt.Errorf("scan Wi-Fi: %w", err)
	}
	networks := make([]Network, 0, len(found))
	for _, n := range found {
		networks = append(networks, Network{
			SSID: n.SSID, BSSID: n.BSSID, Channel: n.Channel,
			Signal: n.Signal, Security: n.Security,
		})
	}
	return networks, nil
}

func (darwinNetworkOperations) Join(_ context.Context, iface, ssid, password string) error {
	// platform.JoinWiFi passes literal argv entries, including the password,
	// directly to networksetup. No shell or log statement sees the secret.
	if err := platform.JoinWiFi(iface, ssid, password); err != nil {
		return errors.New("join Wi-Fi network failed")
	}
	return nil
}

func (darwinNetworkOperations) Recover(_ context.Context, iface, ssid, wordlist, resumeFile string) (bool, bool, error) {
	results, err := crack.RunCrackWithOptions(iface, ssid, wordlist, 15*time.Minute, crack.Options{Connect: true, ResumeFile: resumeFile})
	if err != nil {
		return false, false, err
	}
	for _, result := range results {
		if result.Success && result.Password != "" {
			return true, result.Details == "Password recovered; connected automatically", nil
		}
	}
	return false, false, errors.New("no offline-audited password was recovered; a preserved capture can be resumed later")
}

type proxyState struct {
	Service string `json:"service"`
	Server  string `json:"server"`
	Port    int    `json:"port"`
	Enabled bool   `json:"enabled"`
}

func (o darwinNetworkOperations) SetProxy(ctx context.Context, iface string, port int) error {
	service, err := o.networkService(ctx, iface)
	if err != nil {
		return err
	}
	statePath := o.paths.proxyState()
	if _, err := os.Lstat(statePath); os.IsNotExist(err) {
		state, err := o.currentProxyState(ctx, service)
		if err != nil {
			return err
		}
		if err := writeProxyState(statePath, state); err != nil {
			return fmt.Errorf("save proxy restoration state: %w", err)
		}
	} else if err != nil {
		return err
	}
	return o.applyProxy(ctx, proxyState{
		Service: service, Server: "127.0.0.1", Port: port, Enabled: true,
	})
}

func (o darwinNetworkOperations) RestoreProxy(ctx context.Context, iface string) error {
	service, err := o.networkService(ctx, iface)
	if err != nil {
		return err
	}
	state, err := readProxyState(o.paths.proxyState())
	if os.IsNotExist(err) {
		state = proxyState{Service: service, Enabled: false}
	} else if err != nil {
		return fmt.Errorf("read proxy restoration state: %w", err)
	}
	if state.Service != service {
		return errors.New("saved proxy state belongs to a different network service")
	}
	if err := o.applyProxy(ctx, state); err != nil {
		return err
	}
	if err := os.Remove(o.paths.proxyState()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove proxy restoration state: %w", err)
	}
	return nil
}

func (o darwinNetworkOperations) restoreSavedProxy(ctx context.Context) error {
	state, err := readProxyState(o.paths.proxyState())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := o.applyProxy(ctx, state); err != nil {
		return err
	}
	return os.Remove(o.paths.proxyState())
}

func (o darwinNetworkOperations) RestoreNetwork(ctx context.Context, iface string) error {
	var errs []error
	if err := o.RestoreProxy(ctx, iface); err != nil {
		errs = append(errs, err)
	}
	for _, action := range []struct {
		name string
		args []string
	}{
		{name: "/usr/bin/dscacheutil", args: []string{"-flushcache"}},
		{name: "/usr/bin/killall", args: []string{"-HUP", "mDNSResponder"}},
		{name: "/usr/sbin/networksetup", args: []string{"-setairportpower", iface, "off"}},
		{name: "/usr/sbin/networksetup", args: []string{"-setairportpower", iface, "on"}},
		{name: "/sbin/ipconfig", args: []string{"set", iface, "DHCP"}},
	} {
		if err := o.run.Run(ctx, action.name, action.args...); err != nil {
			errs = append(errs, fmt.Errorf("restore network action %s failed: %w", action.name, err))
		}
	}
	return errors.Join(errs...)
}

func (o darwinNetworkOperations) networkService(ctx context.Context, iface string) (string, error) {
	out, err := o.run.Output(ctx, "/usr/sbin/networksetup", "-listallhardwareports")
	if err != nil {
		return "", fmt.Errorf("resolve network service: %w", err)
	}
	var service string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Hardware Port: ") {
			service = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port: "))
			continue
		}
		if line == "Device: "+iface {
			if !validServiceName(service) {
				return "", errors.New("invalid network service name")
			}
			return service, nil
		}
	}
	return "", fmt.Errorf("no network service found for interface %s", iface)
}

func validServiceName(service string) bool {
	if service == "" || len(service) > 128 || !utf8.ValidString(service) || strings.ContainsFunc(service, unicode.IsControl) {
		return false
	}
	for _, r := range service {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" ./_-", r) {
			return false
		}
	}
	return true
}

func (o darwinNetworkOperations) currentProxyState(ctx context.Context, service string) (proxyState, error) {
	out, err := o.run.Output(ctx, "/usr/sbin/networksetup", "-getsocksfirewallproxy", service)
	if err != nil {
		return proxyState{}, fmt.Errorf("read current proxy settings: %w", err)
	}
	state := proxyState{Service: service}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "Enabled":
			state.Enabled = strings.EqualFold(strings.TrimSpace(value), "yes")
		case "Server":
			state.Server = strings.TrimSpace(value)
		case "Port":
			state.Port, _ = strconv.Atoi(strings.TrimSpace(value))
		}
	}
	return state, nil
}

func (o darwinNetworkOperations) applyProxy(ctx context.Context, state proxyState) error {
	if state.Server != "" && state.Port > 0 {
		if state.Port > 65535 || strings.ContainsFunc(state.Server, unicode.IsControl) {
			return errors.New("invalid saved proxy settings")
		}
		if err := o.run.Run(ctx, "/usr/sbin/networksetup", "-setsocksfirewallproxy",
			state.Service, state.Server, strconv.Itoa(state.Port)); err != nil {
			return fmt.Errorf("configure SOCKS proxy: %w", err)
		}
	}
	enabled := "off"
	if state.Enabled {
		if state.Server == "" || state.Port < 1 || state.Port > 65535 {
			return errors.New("cannot enable proxy without a valid server and port")
		}
		enabled = "on"
	}
	if err := o.run.Run(ctx, "/usr/sbin/networksetup", "-setsocksfirewallproxystate",
		state.Service, enabled); err != nil {
		return fmt.Errorf("set SOCKS proxy state: %w", err)
	}
	return nil
}

func writeProxyState(path string, state proxyState) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if err := requireRootDirectory(dir); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if err := json.NewEncoder(file).Encode(state); err != nil {
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func readProxyState(path string) (proxyState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return proxyState{}, err
	}
	if len(data) > 4096 {
		return proxyState{}, errors.New("proxy state is too large")
	}
	var state proxyState
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&state); err != nil {
		return proxyState{}, errors.New("invalid proxy state")
	}
	if !validServiceName(state.Service) {
		return proxyState{}, errors.New("invalid proxy state service")
	}
	return state, nil
}
