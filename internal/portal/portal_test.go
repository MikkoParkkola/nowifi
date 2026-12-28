// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package portal

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDisposableEmail(t *testing.T) {
	first := DisposableEmail()
	second := DisposableEmail()
	if !strings.HasPrefix(first, "guest.") || !strings.HasSuffix(first, "@protonmail.com") {
		t.Fatalf("unexpected generated address %q", first)
	}
	if first == second {
		t.Fatal("generated addresses must be unique")
	}
}

func TestParseFormPreservesHiddenFieldsAndRelativeAction(t *testing.T) {
	action, fields := parseForm(`<form action="../accept?source=portal" method="post">
		<input type="hidden" name="csrf" value="token&amp;fresh">
		<input type="hidden" name="empty" value="">
		<input type="submit" value="Accept terms">
	</form>`, "http://portal.example/nested/login")
	if action != "http://portal.example/accept?source=portal" {
		t.Fatalf("action = %q", action)
	}
	if len(fields) != 2 || fields[0].Value != "token&fresh" || fields[1].Name != "empty" {
		t.Fatalf("hidden fields not preserved: %#v", fields)
	}
}

func TestResolveURLRejectsArbitrarySchemes(t *testing.T) {
	for _, target := range []string{"javascript:alert(1)", "data:text/html,x", "file:///tmp/x", "//example.com/relative-host"} {
		if got := resolveURL("https://portal.example/login", target); target != "//example.com/relative-host" && got != "" {
			t.Errorf("resolveURL accepted %q as %q", target, got)
		}
	}
	if got := resolveURL("https://portal.example/login", "//example.com/free"); got != "https://example.com/free" {
		t.Fatalf("safe scheme-relative URL = %q", got)
	}
}

func TestAutoLoginConsentGating(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		options Options
	}{
		{name: "default terms", body: termsForm, options: Options{}},
		{name: "registration alone does not accept terms", body: emailTermsForm, options: Options{AutoRegister: true}},
		{name: "default registration", body: emailForm, options: Options{}},
		{name: "terms alone does not register", body: emailForm, options: Options{AutoAcceptTerms: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
					return
				}
				fmt.Fprint(w, tt.body)
			}))
			defer server.Close()

			result, err := autoLogin(server.URL, tt.options, func() bool {
				t.Fatal("verification must not run without a submission")
				return false
			})
			if err != nil {
				t.Fatal(err)
			}
			if result.Success || posts.Load() != 0 {
				t.Fatalf("result = %#v, posts = %d", result, posts.Load())
			}
		})
	}
}

// A portal whose login form asks for a username and password must submit
// the stored credentials from Options, accepting the terms checkbox, and
// verify before reporting success.
func TestAutoLoginCredentialFormSubmitsOptions(t *testing.T) {
	var verifyCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `<form action="/login" method="post">
				<input type="text" name="username">
				<input type="password" name="password">
				<input type="checkbox" name="terms" value="yes">
				<p>Accept the terms and conditions</p>
				<input type="submit" name="go" value="Log in">
			</form>`)
			return
		}
		if r.URL.Path != "/login" {
			http.Error(w, "wrong path", http.StatusBadRequest)
			return
		}
		if r.FormValue("username") != "me@example.com" || r.FormValue("password") != "secret" || r.FormValue("terms") != "yes" {
			http.Error(w, "credentials not submitted", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()

	result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true, Username: "me@example.com", Password: "secret"}, func() bool {
		verifyCalls.Add(1)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success || verifyCalls.Load() != 1 {
		t.Fatalf("result = %#v, verifyCalls = %d", result, verifyCalls.Load())
	}
}

// A portal that only asks for an e-mail address must submit the provided
// username there instead of generating a disposable address, without
// treating the submission as a registration.
func TestAutoLoginEmailFormUsesUsernameWithoutRegistration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `<form action="/login" method="post">
				<input type="email" name="email">
				<input type="submit" name="go" value="Connect">
			</form>`)
			return
		}
		if r.FormValue("email") != "me@example.com" {
			http.Error(w, "username not used for e-mail field", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()

	result, err := autoLogin(server.URL, Options{Username: "me@example.com"}, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success {
		t.Fatalf("result = %#v", result)
	}
}

func TestAutoLoginHiddenFieldsAndVerifiedSuccess(t *testing.T) {
	var verifyCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `<form action="/accept" method="post">
				<input type="hidden" name="csrf" value="fresh-token">
				<input type="hidden" name="empty" value="">
				<input type="checkbox" name="terms" value="accepted">
				<p>Accept terms and conditions for free internet access</p>
				<input type="submit" name="connect" value="Connect">
			</form>`)
			return
		}
		if r.URL.Path != "/accept" || r.FormValue("csrf") != "fresh-token" || r.FormValue("terms") != "accepted" || r.FormValue("connect") != "Connect" {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if _, present := r.Form["empty"]; !present {
			http.Error(w, "empty hidden field omitted", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "done")
	}))
	defer server.Close()

	result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true}, func() bool {
		verifyCalls.Add(1)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.Method != "click_through" || verifyCalls.Load() != 1 {
		t.Fatalf("result = %#v, verify calls = %d", result, verifyCalls.Load())
	}
}

func TestAutoLoginFreshTokenAcrossSteps(t *testing.T) {
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, tokenForm("first"))
			return
		}
		step := posts.Add(1)
		switch step {
		case 1:
			if r.FormValue("token") != "first" {
				http.Error(w, "first token missing", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, tokenForm("second"))
		case 2:
			if r.FormValue("token") != "second" {
				http.Error(w, "fresh token missing", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, "done")
		default:
			http.Error(w, "unbounded portal loop", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true}, func() bool {
		return posts.Load() == 2
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success || posts.Load() != 2 {
		t.Fatalf("result = %#v, posts = %d", result, posts.Load())
	}
}

func TestAutoLoginRegistrationRequiresBothConsents(t *testing.T) {
	var registered atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, emailTermsForm)
			return
		}
		if !strings.HasSuffix(r.FormValue("email"), "@protonmail.com") || r.FormValue("terms") != "on" {
			http.Error(w, "invalid registration", http.StatusBadRequest)
			return
		}
		registered.Store(true)
	}))
	defer server.Close()

	result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true, AutoRegister: true}, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.Method != "email" || !registered.Load() {
		t.Fatalf("result = %#v, registered = %v", result, registered.Load())
	}
}

func TestAutoLoginUnsupportedPortalHasNoSideEffects(t *testing.T) {
	tests := map[string]string{
		"payment":                   `<form method="post"><input name="card_number"><button>Pay and connect</button></form>`,
		"captcha":                   `<form method="post"><div class="g-recaptcha">CAPTCHA</div><button>Continue</button></form>`,
		"otp":                       `<form method="post"><input name="one_time_code" autocomplete="one-time-code"><button>Continue</button></form>`,
		"sso":                       `<a href="https://accounts.google.com/oauth">Sign in with Google</a>`,
		"password":                  `<form method="post"><input type="password" name="password"><button>Connect</button></form>`,
		"password named like email": `<form method="post"><input type="password" name="email_password"><button>Connect</button></form>`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts.Add(1)
					return
				}
				fmt.Fprint(w, body)
			}))
			defer server.Close()

			result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true, AutoRegister: true}, func() bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			if result.Success || posts.Load() != 0 {
				t.Fatalf("result = %#v, posts = %d", result, posts.Load())
			}
		})
	}
}

func TestAutoLoginFreeLinkMustBeUnambiguous(t *testing.T) {
	t.Run("unique free trial link", func(t *testing.T) {
		var clicks atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/free" {
				clicks.Add(1)
				return
			}
			fmt.Fprint(w, `<a href="/free">Start free trial</a>`)
		}))
		defer server.Close()

		result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true}, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		if !result.Success || result.Method != "free_link" || clicks.Load() != 1 {
			t.Fatalf("result = %#v, clicks = %d", result, clicks.Load())
		}
	})

	t.Run("ambiguous links", func(t *testing.T) {
		var clicks atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				clicks.Add(1)
				return
			}
			fmt.Fprint(w, `<a href="/one">Free trial</a><a href="/two">Free internet access</a>`)
		}))
		defer server.Close()

		result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true}, func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		if result.Success || clicks.Load() != 0 {
			t.Fatalf("result = %#v, clicks = %d", result, clicks.Load())
		}
	})
}

func TestAutoLoginDoesNotReportSuccessWithoutVerification(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, termsForm)
		}
	}))
	defer server.Close()

	result, err := autoLogin(server.URL, Options{AutoAcceptTerms: true}, func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if result.Success {
		t.Fatalf("unverified portal reported success: %#v", result)
	}
}

func TestAutoLoginRejectsNonHTTPURL(t *testing.T) {
	if _, err := AutoLogin("file:///tmp/portal.html"); err == nil {
		t.Fatal("expected non-HTTP URL to be rejected")
	}
}

func TestAutoLoginLimitsResponseSize(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", maxResponseBytes+1))
	}))
	defer server.Close()
	if _, err := AutoLogin(server.URL); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected response-size error, got %v", err)
	}
}

const termsForm = `<form action="/accept" method="post">
	<input type="hidden" name="token" value="fresh">
	<input type="checkbox" name="terms">
	<p>Accept terms and conditions for free internet access</p>
	<input type="submit" value="Connect">
</form>`

const emailForm = `<form action="/register" method="post">
	<input type="email" name="email">
	<input type="submit" value="Register">
</form>`

const emailTermsForm = `<form action="/register" method="post">
	<input type="hidden" name="token" value="registration-token">
	<input type="email" name="email">
	<input type="checkbox" name="terms">
	<p>Accept terms and conditions</p>
	<input type="submit" value="Register">
</form>`

func tokenForm(token string) string {
	return fmt.Sprintf(`<form action="/accept" method="post">
		<input type="hidden" name="token" value=%q>
		<p>Accept terms and conditions for free access</p>
		<input type="submit" value="Continue">
	</form>`, token)
}
