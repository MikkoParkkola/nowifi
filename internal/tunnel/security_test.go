// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const testToken = "security-test-token-1234"

func TestServersRequireCredential(t *testing.T) {
	cfg := HTTP3ServerConfig{Listen: "127.0.0.1:0", Hostname: "test.local"}
	starts := map[string]func() error{
		"quic":      func() error { _, err := ListenHTTP3Tunnel(cfg); return err },
		"h2":        func() error { _, err := ListenH2Proxy(cfg); return err },
		"sse":       func() error { _, err := ListenSSERelay(cfg); return err },
		"grpc":      func() error { _, err := ListenGRPCTunnel(cfg); return err },
		"connectip": func() error { _, err := ListenConnectIP(cfg); return err },
		"h3":        func() error { _, err := ListenH3Unified(cfg); return err },
		"all":       func() error { _, err := ListenAllModes(cfg); return err },
	}
	for name, start := range starts {
		if err := start(); err == nil {
			t.Errorf("%s server started without a credential", name)
		}
	}
}

func TestHTTPModesRejectMissingCredential(t *testing.T) {
	cfg := HTTP3ServerConfig{Listen: "127.0.0.1:0", Hostname: "test.local", AuthToken: testToken}
	type closer interface {
		Addr() string
		Close() error
	}
	check := func(name string, srv closer, client *http.Client) {
		defer func() { _ = srv.Close() }()
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+srv.Addr()+"/stream?probe=1", nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status = %d, want 401", name, resp.StatusCode)
		}
	}
	tcp := insecureHTTPClient()
	h2, err := ListenH2Proxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	check("h2", h2, tcp)
	sse, err := ListenSSERelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	check("sse", sse, tcp)
	g, err := ListenGRPCTunnel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	check("grpc", g, tcp)
	all, err := ListenAllModes(cfg)
	if err != nil {
		t.Fatal(err)
	}
	check("all", all, tcp)

	tr := &http3.Transport{TLSClientConfig: insecureTLSConfig()}
	defer func() { _ = tr.Close() }()
	h3c := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	h3, err := ListenH3Unified(cfg)
	if err != nil {
		t.Fatal(err)
	}
	check("h3", h3, h3c)
	cip, err := ListenConnectIP(cfg)
	if err != nil {
		t.Fatal(err)
	}
	check("connectip", cip, h3c)
}

func TestPrivateTargetsBlockedByDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	p := serverPolicy{token: testToken}
	for _, target := range []string{ln.Addr().String(), "10.0.0.1:80", "192.168.1.1:80", "169.254.169.254:80", "[::1]:80", "[::ffff:127.0.0.1]:80"} {
		if _, err := p.dial(context.Background(), target); !errors.Is(err, errPrivateTarget) {
			t.Errorf("dial %s err = %v, want private target refusal", target, err)
		}
	}
	if isPrivateAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Error("public address treated as private")
	}
	p.allowPrivate = true
	c, err := p.dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("opt-in private dial: %v", err)
	}
	_ = c.Close()
}

func TestPacketPolicy(t *testing.T) {
	p := serverPolicy{token: testToken}
	v4 := make([]byte, 20)
	v4[0] = 0x45
	copy(v4[16:], []byte{10, 0, 0, 1})
	if p.allowPacket(v4) {
		t.Error("private IPv4 packet allowed")
	}
	copy(v4[16:], []byte{1, 1, 1, 1})
	if !p.allowPacket(v4) {
		t.Error("public IPv4 packet blocked")
	}
	v6 := make([]byte, 40)
	v6[0] = 0x60
	copy(v6[24:], netip.MustParseAddr("fd00::1").AsSlice())
	if p.allowPacket(v6) || p.allowPacket(nil) || p.allowPacket([]byte{0x45}) {
		t.Error("unexpected packet allowed")
	}
}

func TestStreamHeaderAuth(t *testing.T) {
	p := serverPolicy{token: testToken}
	if _, ok := p.streamTarget("example.com:443"); ok {
		t.Error("unauthenticated stream accepted")
	}
	if target, ok := p.streamTarget(testToken + "\nexample.com:443"); !ok || target != "example.com:443" {
		t.Errorf("authenticated stream rejected: %q", target)
	}
}

func TestPinnedCertificateAndScopedCredential(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := WriteSelfSignedCertFiles("test.local", cert, key); err != nil {
		t.Fatal(err)
	}
	pin, err := CertFingerprint(cert)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ListenSSERelay(HTTP3ServerConfig{Listen: "127.0.0.1:0", CertFile: cert, KeyFile: key, AuthToken: testToken})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	base := "https://" + srv.Addr()
	defer func() { _ = SetClientSecurity("", "") }()

	if err := SetClientSecurity(testToken, pin, base); err != nil {
		t.Fatal(err)
	}
	if clientToken("https://other.example") != "" {
		t.Error("credential leaked to an unlisted server")
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/stream?probe=1", nil)
	resp, err := sseDo(base, req)
	if err != nil {
		t.Fatalf("pinned request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	other := httptest.NewTLSServer(http.NotFoundHandler())
	defer other.Close()
	if err := SetClientSecurity(testToken, pin, other.URL); err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", other.Listener.Addr().String(), applyPin(nil, other.URL))
	if err == nil {
		_ = conn.Close()
		t.Fatal("mismatched certificate accepted")
	}
	if err := SetClientSecurity(testToken, "nope"); err == nil {
		t.Error("invalid pin accepted")
	}
}

func TestGenerateTokenAndChiselAuth(t *testing.T) {
	a, _ := GenerateToken()
	b, _ := GenerateToken()
	if len(a) < MinTokenLength || a == b {
		t.Error("tokens are not unique and long enough")
	}
	u, auth := splitChiselAuth("https://nowifi:pw@example.com:443")
	if u != "https://example.com:443" || auth != "nowifi:pw" {
		t.Errorf("splitChiselAuth = %q, %q", u, auth)
	}
}
