// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestTryAutoPortalLoginDoesNotConsentByDefault(t *testing.T) {
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts.Add(1)
			return
		}
		fmt.Fprint(w, `<form method="post" action="/accept">
			<input type="hidden" name="token" value="fresh">
			<input type="checkbox" name="terms">
			<p>Accept terms and conditions for free internet access</p>
			<input type="submit" value="Connect">
		</form>`)
	}))
	defer server.Close()

	result := tryAutoPortalLogin(&Config{PortalURL: server.URL})
	if result.Method != AutoPortalLogin || result.Success || posts.Load() != 0 {
		t.Fatalf("result = %#v, posts = %d", result, posts.Load())
	}
}

func TestTryAutoPortalLoginRequiresPortalURL(t *testing.T) {
	for _, config := range []*Config{nil, {}} {
		result := tryAutoPortalLogin(config)
		if result.Method != AutoPortalLogin || result.Success {
			t.Fatalf("result = %#v", result)
		}
	}
}
