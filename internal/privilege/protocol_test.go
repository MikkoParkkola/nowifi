// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestProtocolAcceptsOnlyNarrowOperations(t *testing.T) {
	valid := []Request{
		{Version: protocolVersion, Operation: OpStatus},
		{Version: protocolVersion, Operation: OpScan, Interface: "en0"},
		{Version: protocolVersion, Operation: OpJoin, Interface: "en0", SSID: "Example", Password: "correct horse"},
		{Version: protocolVersion, Operation: OpJoin, Interface: "en0", SSID: "Open"},
		{Version: protocolVersion, Operation: OpRecover, Interface: "en0", SSID: "Example"},
		{Version: protocolVersion, Operation: OpRecover, Interface: "en0", SSID: "Example", ResumeFile: "/Users/test/.nowifi/captures/hash.22000"},
		{Version: protocolVersion, Operation: OpSetProxy, Interface: "en0", ProxyPort: 1080},
		{Version: protocolVersion, Operation: OpRestoreProxy, Interface: "en0"},
		{Version: protocolVersion, Operation: OpRestoreNetwork, Interface: "en0"},
	}
	for _, req := range valid {
		if err := validateRequest(req); err != nil {
			t.Errorf("valid request %s rejected: %v", req.Operation, err)
		}
	}

	invalid := []Request{
		{Version: 0, Operation: OpStatus},
		{Version: protocolVersion, Operation: "exec", Interface: "en0"},
		{Version: protocolVersion, Operation: OpScan, Interface: "en0;touch /tmp/pwned"},
		{Version: protocolVersion, Operation: OpScan, Interface: "en0", Password: "secret123"},
		{Version: protocolVersion, Operation: OpJoin, Interface: "en0", SSID: ""},
		{Version: protocolVersion, Operation: OpJoin, Interface: "en0", SSID: "Example", Password: "short"},
		{Version: protocolVersion, Operation: OpSetProxy, Interface: "en0", ProxyPort: -1},
		{Version: protocolVersion, Operation: OpRecover, Interface: "en0", SSID: "Example", Password: "unexpected"},
		{Version: protocolVersion, Operation: OpRecover, Interface: "en0", SSID: "Example", ResumeFile: "relative/hash"},
		{Version: protocolVersion, Operation: OpRestoreNetwork, Interface: "en0", ProxyPort: 1080},
	}
	for _, req := range invalid {
		if err := validateRequest(req); err == nil {
			t.Errorf("invalid request %s accepted", req.Operation)
		}
	}
}

func TestProtocolRejectsCommandInjectionFields(t *testing.T) {
	payload := []byte(`{"version":1,"operation":"wifi.join","interface":"en0","ssid":"Example","command":"/bin/sh","args":["-c","touch /tmp/pwned"]}`)
	if _, err := decodeRequest(payload); err == nil {
		t.Fatal("request with executable and arguments was accepted")
	}
}

func TestProtocolRejectsTrailingValuesAndUnknownResponseFields(t *testing.T) {
	if _, err := decodeRequest([]byte(`{"version":1,"operation":"status"} {}`)); err == nil {
		t.Fatal("multiple request values were accepted")
	}
	if _, err := decodeResponse([]byte(`{"version":1,"ok":true,"command":"id"}`)); err == nil {
		t.Fatal("unknown response command field was accepted")
	}
}

func TestRequestStringRedactsPassword(t *testing.T) {
	const password = "never-print-this-password"
	req := Request{Version: protocolVersion, Operation: OpJoin, Interface: "en0", SSID: "Example", Password: password}
	for _, rendered := range []string{fmt.Sprint(req), fmt.Sprintf("%+v", req)} {
		if strings.Contains(rendered, password) {
			t.Fatalf("password appeared in diagnostic output: %s", rendered)
		}
		if !strings.Contains(rendered, "<redacted>") {
			t.Fatalf("redaction marker missing: %s", rendered)
		}
	}
}

type recordingOperations struct{ calls []string }

func (o *recordingOperations) Scan(context.Context, string) ([]Network, error) {
	o.calls = append(o.calls, "scan")
	return nil, nil
}
func (o *recordingOperations) Join(context.Context, string, string, string) error {
	o.calls = append(o.calls, "join")
	return nil
}
func (o *recordingOperations) Recover(context.Context, string, string, string, string) (bool, bool, error) {
	o.calls = append(o.calls, "recover")
	return true, true, nil
}
func (o *recordingOperations) SetProxy(context.Context, string, int) error {
	o.calls = append(o.calls, "set-proxy")
	return nil
}
func (o *recordingOperations) RestoreProxy(context.Context, string) error {
	o.calls = append(o.calls, "restore-proxy")
	return nil
}
func (o *recordingOperations) RestoreNetwork(context.Context, string) error {
	o.calls = append(o.calls, "restore-network")
	return nil
}

func TestUnknownOperationCannotReachExecutor(t *testing.T) {
	ops := &recordingOperations{}
	resp := executeRequest(context.Background(), DefaultPaths(), ops, Request{
		Version: protocolVersion, Operation: "exec", Interface: "en0",
	})
	if resp.OK {
		t.Fatal("arbitrary exec operation succeeded")
	}
	if len(ops.calls) != 0 {
		t.Fatalf("unknown operation reached network executor: %v", ops.calls)
	}
}

func TestStatusDoesNotInvokeNetworkOperations(t *testing.T) {
	ops := &recordingOperations{}
	resp := executeRequest(context.Background(), DefaultPaths(), ops, Request{
		Version: protocolVersion, Operation: OpStatus,
	})
	if !resp.OK || resp.Status == nil || !resp.Status.Running {
		t.Fatalf("unexpected status response: %+v", resp)
	}
	if len(ops.calls) != 0 {
		t.Fatalf("status invoked network operations: %v", ops.calls)
	}
}
