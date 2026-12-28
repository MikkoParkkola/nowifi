// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package ui

import (
	"context"
	"net/http"
	"testing"
)

func TestPrivilegeInstallRequiresConfirmation(t *testing.T) {
	resetConsumerTestState(t)
	oldInstall := installPrivilegeFn
	t.Cleanup(func() { installPrivilegeFn = oldInstall })
	called := false
	installPrivilegeFn = func(context.Context) error {
		called = true
		return nil
	}
	server := &dashboardServer{csrfToken: testCSRFToken}
	response := mutationRequest(server.routes(), http.MethodPost, "/api/privilege/install", testCSRFToken, `{}`)
	if response.Code != http.StatusBadRequest || called {
		t.Fatalf("unconfirmed helper installation returned %d, called = %v", response.Code, called)
	}
	response = mutationRequest(server.routes(), http.MethodPost, "/api/privilege/install", "wrong-token", `{"confirm":true}`)
	if response.Code != http.StatusForbidden || called {
		t.Fatalf("CSRF-less helper installation returned %d, called = %v", response.Code, called)
	}
}
