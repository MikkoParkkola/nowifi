// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package privilege

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	protocolVersion = 1
	maxMessageSize  = 64 << 10
)

// Operation is one explicitly implemented privileged action. There is no
// operation that accepts an executable, shell fragment, or argument vector.
type Operation string

const (
	OpStatus         Operation = "status"
	OpScan           Operation = "wifi.scan"
	OpJoin           Operation = "wifi.join"
	OpRecover        Operation = "wifi.recover"
	OpSetProxy       Operation = "proxy.set"
	OpRestoreProxy   Operation = "proxy.restore"
	OpRestoreNetwork Operation = "network.restore"
)

// Request is the complete IPC input schema. Password is transported only on
// the local socket; String deliberately redacts it for logs and diagnostics.
type Request struct {
	Version    int       `json:"version"`
	Operation  Operation `json:"operation"`
	Interface  string    `json:"interface,omitempty"`
	SSID       string    `json:"ssid,omitempty"`
	Password   string    `json:"password,omitempty"`
	Wordlist   string    `json:"wordlist,omitempty"`
	ResumeFile string    `json:"resume_file,omitempty"`
	ProxyPort  int       `json:"proxy_port,omitempty"`
}

func (r Request) String() string {
	return fmt.Sprintf("{Version:%d Operation:%q Interface:%q SSID:%q Password:%q ProxyPort:%d}",
		r.Version, r.Operation, r.Interface, r.SSID, "<redacted>", r.ProxyPort)
}

// Network is the public scan result returned by the helper.
type Network struct {
	SSID     string `json:"ssid"`
	BSSID    string `json:"bssid,omitempty"`
	Channel  int    `json:"channel,omitempty"`
	Signal   int    `json:"signal_dbm"`
	Security string `json:"security,omitempty"`
}

// Status describes local helper installation and availability.
type Status struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Socket    string `json:"socket,omitempty"`
}

// Response is the single response envelope used by every operation.
type Response struct {
	Version   int       `json:"version"`
	OK        bool      `json:"ok"`
	Error     string    `json:"error,omitempty"`
	Status    *Status   `json:"status,omitempty"`
	Networks  []Network `json:"networks,omitempty"`
	Recovered bool      `json:"recovered,omitempty"`
	Connected bool      `json:"connected,omitempty"`
}

var interfacePattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`)

func validateRequest(r Request) error {
	if r.Version != protocolVersion {
		return fmt.Errorf("unsupported protocol version %d", r.Version)
	}
	validInterface := interfacePattern.MatchString(r.Interface)
	requireInterface := func() error {
		if !validInterface {
			return errors.New("invalid Wi-Fi interface")
		}
		return nil
	}
	rejectNetworkFields := func() error {
		if r.SSID != "" || r.Password != "" || r.Wordlist != "" || r.ResumeFile != "" {
			return errors.New("operation does not accept Wi-Fi credentials or recovery resources")
		}
		return nil
	}

	switch r.Operation {
	case OpStatus:
		if r.Interface != "" || r.SSID != "" || r.Password != "" || r.Wordlist != "" || r.ResumeFile != "" || r.ProxyPort != 0 {
			return errors.New("status accepts no operation parameters")
		}
		return nil
	case OpScan:
		if err := requireInterface(); err != nil {
			return err
		}
		if r.ProxyPort != 0 {
			return errors.New("scan does not accept a proxy port")
		}
		return rejectNetworkFields()
	case OpJoin:
		if err := requireInterface(); err != nil {
			return err
		}
		if r.ProxyPort != 0 {
			return errors.New("join does not accept a proxy port")
		}
		if !validSSID(r.SSID) {
			return errors.New("invalid SSID")
		}
		return validatePassword(r.Password)
	case OpRecover:
		if err := requireInterface(); err != nil {
			return err
		}
		if r.Password != "" || r.ProxyPort != 0 || !validSSID(r.SSID) {
			return errors.New("invalid passive recovery request")
		}
		if err := validateLocalPath(r.Wordlist, false); err != nil {
			return err
		}
		return validateLocalPath(r.ResumeFile, false)
	case OpSetProxy:
		if err := requireInterface(); err != nil {
			return err
		}
		if err := rejectNetworkFields(); err != nil {
			return err
		}
		if r.ProxyPort < 1 || r.ProxyPort > 65535 {
			return errors.New("proxy port must be between 1 and 65535")
		}
		return nil
	case OpRestoreProxy, OpRestoreNetwork:
		if err := requireInterface(); err != nil {
			return err
		}
		if r.ProxyPort != 0 {
			return errors.New("restore does not accept a proxy port")
		}
		return rejectNetworkFields()
	default:
		return fmt.Errorf("unsupported operation %q", r.Operation)
	}
}

func validateLocalPath(path string, required bool) error {
	if path == "" {
		if required {
			return errors.New("local path is required")
		}
		return nil
	}
	if len(path) > 4096 || strings.ContainsRune(path, '\x00') || !strings.HasPrefix(path, "/") || filepath.Clean(path) != path {
		return errors.New("local resource path must be absolute and clean")
	}
	return nil
}

func validSSID(ssid string) bool {
	if len(ssid) == 0 || len(ssid) > 32 || !utf8.ValidString(ssid) {
		return false
	}
	return !strings.ContainsFunc(ssid, unicode.IsControl)
}

func validatePassword(password string) error {
	if password == "" {
		return nil // Open network.
	}
	if len(password) == 64 {
		for _, c := range []byte(password) {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return errors.New("64-character Wi-Fi key must be hexadecimal")
			}
		}
		return nil
	}
	if len(password) < 8 || len(password) > 63 {
		return errors.New("Wi-Fi passphrase must contain 8 to 63 characters")
	}
	for _, c := range []byte(password) {
		if c < 0x20 || c > 0x7e {
			return errors.New("Wi-Fi passphrase must contain printable ASCII characters")
		}
	}
	return nil
}

func decodeRequest(data []byte) (Request, error) {
	var req Request
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, errors.New("invalid request JSON")
	}
	if err := requireJSONEnd(dec); err != nil {
		return Request{}, err
	}
	if err := validateRequest(req); err != nil {
		return Request{}, err
	}
	return req, nil
}

func decodeResponse(data []byte) (Response, error) {
	var resp Response
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return Response{}, errors.New("invalid helper response")
	}
	if err := requireJSONEnd(dec); err != nil {
		return Response{}, err
	}
	if resp.Version != protocolVersion {
		return Response{}, errors.New("helper protocol version mismatch")
	}
	return resp, nil
}

func requireJSONEnd(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("multiple JSON values are not allowed")
	}
	return nil
}
