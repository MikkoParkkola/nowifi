// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/MikkoParkkola/nowifi/internal/crack"
	"github.com/MikkoParkkola/nowifi/internal/platform"
	"github.com/MikkoParkkola/nowifi/internal/preflight"
	"github.com/MikkoParkkola/nowifi/internal/privilege"
)

var installPrivilegeFn = privilege.InstallWithAdministrator

func scanForConsumer(iface string, duration int) ([]crack.WifiTarget, error) {
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		networks, err := privilege.NewClient().Scan(ctx, iface)
		if err != nil {
			return nil, err
		}
		targets := make([]crack.WifiTarget, 0, len(networks))
		for _, network := range networks {
			targets = append(targets, crack.WifiTarget{
				SSID: network.SSID, BSSID: network.BSSID, Channel: network.Channel,
				Signal: network.Signal, Security: network.Security,
			})
		}
		return targets, nil
	}
	return crack.ScanTargets(iface, duration)
}

func joinForConsumer(iface, ssid, password string) error {
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return privilege.NewClient().Join(ctx, iface, ssid, password)
	}
	return platform.JoinWiFi(iface, ssid, password)
}

func recoverForConsumer(iface, ssid, wordlist string, timeout time.Duration, options crack.Options) ([]crack.Result, error) {
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Minute)
		defer cancel()
		recovered, connected, err := privilege.NewClient().Recover(ctx, iface, ssid, wordlist, options.ResumeFile)
		if err != nil {
			return nil, err
		}
		if !recovered {
			return []crack.Result{{Success: false, Details: "Password not recovered"}}, nil
		}
		if !connected {
			return nil, fmt.Errorf("password recovered but the selected network did not connect")
		}
		return []crack.Result{{Success: true, Password: "recovered", Details: "Password recovered; connected automatically"}}, nil
	}
	return crack.RunCrackWithOptions(iface, ssid, wordlist, timeout, options)
}

func (s *dashboardServer) handlePrivilegeInstall(w http.ResponseWriter, r *http.Request) {
	if !s.validMutation(w, r) {
		return
	}
	var request struct {
		Confirm bool `json:"confirm"`
	}
	if !decodeRequest(w, r, &request) || !request.Confirm {
		http.Error(w, "explicit administrator authorization required", http.StatusBadRequest)
		return
	}
	state.mu.Lock()
	if state.Status != "idle" && state.Status != "error" {
		state.mu.Unlock()
		http.Error(w, "busy", http.StatusConflict)
		return
	}
	state.Status = "installing"
	state.Message = "Waiting for macOS administrator authorization for the fixed network helper"
	state.mu.Unlock()
	go func() {
		err := installPrivilegeFn(context.Background())
		state.mu.Lock()
		if err != nil {
			state.Status = "error"
			state.Message = redactText(err.Error())
		} else {
			state.Status = "idle"
			state.Message = "Network helper installed with administrator authorization"
			AppendLog(state.Message)
		}
		state.Preflight = preflight.Assess(dashboardInterface)
		state.mu.Unlock()
		refreshWizard()
	}()
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, `{"ok":true}`)
}
