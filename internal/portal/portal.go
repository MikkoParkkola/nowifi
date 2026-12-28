// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

// Package portal implements conservative automatic captive-portal completion.
// It only submits free-access forms when the caller has explicitly consented to
// the terms, and only registers a fabricated address when explicitly asked to.
package portal

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

const (
	maxResponseBytes = 512 * 1024
	maxPortalSteps   = 3
	maxRedirects     = 4
)

// LoginResult describes the outcome of an auto-login attempt.
type LoginResult struct {
	Success bool   `json:"success"`
	Method  string `json:"method"` // "click_through", "email", "free_link", "room_number", "social", "credentials", "manual"
	Details string `json:"details"`
}

// Options controls which external side effects AutoLoginWithOptions may take.
// The zero value is read-only: it never accepts terms or registers an address.
// When Username is set, login forms are filled with the stored credentials:
// password fields receive Password, user-name fields receive Username, and
// email fields receive Username in place of a fabricated address. A portal
// that needs a stored credential is no longer reported as unsupported.
type Options struct {
	AutoAcceptTerms bool
	AutoRegister    bool
	Username        string
	Password        string
}

// AutoLogin inspects a portal without accepting terms or registering. Callers
// that have explicit user consent should use AutoLoginWithOptions.
func AutoLogin(portalURL string) (*LoginResult, error) {
	return AutoLoginWithOptions(portalURL, Options{})
}

// AutoLoginWithOptions attempts to complete a free captive portal. Success is
// reported only when Verify confirms internet connectivity after a submission.
func AutoLoginWithOptions(portalURL string, options Options) (*LoginResult, error) {
	return autoLogin(portalURL, options, Verify)
}

func autoLogin(portalURL string, options Options, verify func() bool) (*LoginResult, error) {
	if portalURL == "" {
		return &LoginResult{Method: "manual", Details: "no portal URL"}, nil
	}
	if _, err := parseHTTPURL(portalURL); err != nil {
		return nil, fmt.Errorf("fetch portal: %w", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create portal session: %w", err)
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Jar:     jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("too many redirects")
			}
			if _, err := parseHTTPURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}

	response, err := request(client, http.MethodGet, portalURL, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch portal: %w", err)
	}

	lastMethod := "manual"
	for step := 0; ; step++ {
		if response.status < 200 || response.status >= 300 {
			return &LoginResult{Method: lastMethod, Details: fmt.Sprintf("portal returned HTTP %d", response.status)}, nil
		}

		page, parseErr := parsePage(response.body, response.finalURL)
		if parseErr != nil {
			return &LoginResult{Method: lastMethod, Details: "could not parse portal page"}, nil
		}
		if method, reason := unsupportedPortal(page, options); reason != "" {
			if lastMethod != "manual" {
				return &LoginResult{Method: lastMethod, Details: "connectivity check failed; " + reason}, nil
			}
			return &LoginResult{Method: method, Details: reason}, nil
		}

		candidates, reasons := portalCandidates(page, options)
		if len(candidates) != 1 {
			details := "no unambiguous automatic free-access action"
			if len(candidates) > 1 {
				details = "multiple possible portal actions; manual selection required"
			} else if len(reasons) > 0 {
				details = strings.Join(reasons, "; ")
			}
			if lastMethod != "manual" {
				details = "submitted portal form but connectivity check failed; " + details
			}
			return &LoginResult{Method: lastMethod, Details: details}, nil
		}
		if step >= maxPortalSteps {
			return &LoginResult{Method: lastMethod, Details: "portal required too many fresh-token steps"}, nil
		}

		candidate := candidates[0]
		lastMethod = candidate.kind
		response, err = candidate.execute(client)
		if err != nil {
			return nil, fmt.Errorf("submit %s: %w", candidate.kind, err)
		}
		if response.status < 200 || response.status >= 300 {
			return &LoginResult{Method: candidate.kind, Details: fmt.Sprintf("portal submission returned HTTP %d", response.status)}, nil
		}
		if verify() {
			return &LoginResult{
				Success: true,
				Method:  candidate.kind,
				Details: "portal completed and internet connectivity verified",
			}, nil
		}
		// The response is parsed on the next iteration so every submission uses
		// newly issued hidden tokens and the final response URL as its base.
	}
}

// DisposableEmail generates a random address used only when AutoRegister is
// explicitly enabled. It is not intended to receive mail.
func DisposableEmail() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8)
	for i := range b {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			b[i] = charset[0]
			continue
		}
		b[i] = charset[n.Int64()]
	}
	return fmt.Sprintf("guest.%s@protonmail.com", string(b))
}

// Verify checks internet connectivity using a canary that does not follow a
// captive-portal redirect. A response other than 204 is not internet access.
func Verify() bool {
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://connectivitycheck.gstatic.com/generate_204", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}

type portalResponse struct {
	body     string
	finalURL string
	status   int
}

func request(client *http.Client, method, target string, data url.Values) (*portalResponse, error) {
	if _, err := parseHTTPURL(target); err != nil {
		return nil, err
	}
	var body io.Reader
	if data != nil {
		if method == http.MethodGet {
			u, _ := url.Parse(target)
			u.RawQuery = data.Encode()
			target = u.String()
		} else {
			body = strings.NewReader(data.Encode())
		}
	}
	req, err := http.NewRequestWithContext(context.Background(), method, target, body)
	if err != nil {
		return nil, err
	}
	if data != nil && method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	contents, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(contents) > maxResponseBytes {
		return nil, fmt.Errorf("portal response exceeds %d bytes", maxResponseBytes)
	}
	return &portalResponse{
		body:     string(contents),
		finalURL: resp.Request.URL.String(),
		status:   resp.StatusCode,
	}, nil
}

func parseHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid portal URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("portal URL must use http or https with a valid host")
	}
	return u, nil
}

// resolveURL resolves a form or link target and rejects non-HTTP schemes.
func resolveURL(base, ref string) string {
	baseURL, err := parseHTTPURL(base)
	if err != nil {
		return ""
	}
	refURL, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	resolved := baseURL.ResolveReference(refURL)
	if _, err := parseHTTPURL(resolved.String()); err != nil {
		return ""
	}
	return resolved.String()
}
