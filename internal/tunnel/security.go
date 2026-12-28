// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// MinTokenLength is the shortest accepted tunnel server credential.
const MinTokenLength = 16

// GenerateToken returns a random per-user tunnel credential.
func GenerateToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// serverPolicy enforces client authentication and forwarding limits.
type serverPolicy struct {
	token        string
	allowPrivate bool
}

func newServerPolicy(cfg HTTP3ServerConfig) (serverPolicy, error) {
	if len(cfg.AuthToken) < MinTokenLength {
		return serverPolicy{}, fmt.Errorf("tunnel server requires a credential of at least %d characters", MinTokenLength)
	}
	return serverPolicy{token: cfg.AuthToken, allowPrivate: cfg.AllowPrivateTargets}, nil
}

func (p serverPolicy) authorized(token string) bool {
	if p.token == "" || token == "" {
		return false
	}
	a, b := sha256.Sum256([]byte(p.token)), sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// requireAuth rejects HTTP requests without the server credential.
func (p serverPolicy) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !p.authorized(token) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// streamTarget authenticates a raw stream header and returns its target.
func (p serverPolicy) streamTarget(header string) (string, bool) {
	token, target, ok := strings.Cut(header, "\n")
	if !ok || !p.authorized(token) {
		return "", false
	}
	return target, true
}

var errPrivateTarget = errors.New("forwarding to private or local addresses is disabled")

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

// isPrivateAddr reports whether ip is private, local, or otherwise not a
// public internet destination.
func isPrivateAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() || !ip.IsGlobalUnicast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// dial connects to target, checking the resolved address at connect time so
// DNS answers cannot redirect the connection to a private address.
func (p serverPolicy) dial(ctx context.Context, target string) (net.Conn, error) {
	if err := validateTargetHostPort(target); err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	if !p.allowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || isPrivateAddr(ap.Addr()) {
				return errPrivateTarget
			}
			return nil
		}
	}
	// #nosec G704 -- authenticated tunnel clients choose targets; private ranges are blocked above.
	return d.DialContext(ctx, "tcp", target)
}

// allowPacket reports whether an IP packet from a client may be forwarded.
func (p serverPolicy) allowPacket(pkt []byte) bool {
	if p.allowPrivate {
		return true
	}
	if len(pkt) == 0 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return false
		}
		return !isPrivateAddr(netip.AddrFrom4([4]byte(pkt[16:20])))
	case 6:
		if len(pkt) < 40 {
			return false
		}
		return !isPrivateAddr(netip.AddrFrom16([16]byte(pkt[24:40])))
	}
	return false
}

// CertFingerprint returns the SHA-256 fingerprint of a PEM certificate file.
func CertFingerprint(certFile string) (string, error) {
	data, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("%s is not a PEM certificate", certFile)
	}
	return fingerprint(block.Bytes), nil
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// NormalizePin validates and normalizes a SHA-256 certificate fingerprint.
func NormalizePin(pin string) (string, error) {
	pin = strings.ToLower(strings.TrimSpace(pin))
	pin = strings.TrimPrefix(pin, "sha256:")
	pin = strings.ReplaceAll(pin, ":", "")
	b, err := hex.DecodeString(pin)
	if err != nil || len(b) != sha256.Size {
		return "", errors.New("certificate pin must be a SHA-256 fingerprint (64 hex characters)")
	}
	return pin, nil
}

// clientSecurity holds the credential and pin used for the user's own servers.
type clientSecurity struct {
	token string
	pin   string
	hosts map[string]bool
}

var (
	clientSecMu sync.RWMutex
	clientSec   clientSecurity
)

// SetClientSecurity configures the credential and certificate pin sent to
// the listed servers only. Other hosts never receive the credential.
func SetClientSecurity(token, pin string, servers ...string) error {
	if pin != "" {
		norm, err := NormalizePin(pin)
		if err != nil {
			return err
		}
		pin = norm
	}
	hosts := map[string]bool{}
	for _, s := range servers {
		if h := serverHost(s); h != "" {
			hosts[h] = true
		}
	}
	clientSecMu.Lock()
	clientSec = clientSecurity{token: token, pin: pin, hosts: hosts}
	clientSecMu.Unlock()
	return nil
}

func serverHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func securityFor(server string) (token, pin string) {
	clientSecMu.RLock()
	defer clientSecMu.RUnlock()
	if !clientSec.hosts[serverHost(server)] {
		return "", ""
	}
	return clientSec.token, clientSec.pin
}

func clientToken(server string) string {
	token, _ := securityFor(server)
	return token
}

func authHeader(server string) http.Header {
	h := http.Header{}
	if t := clientToken(server); t != "" {
		h.Set("Authorization", "Bearer "+t)
	}
	return h
}

func addAuth(req *http.Request, server string) {
	if t := clientToken(server); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
}

func streamHeader(server, target string) string {
	if t := clientToken(server); t != "" {
		return t + "\n" + target
	}
	return target
}

// applyPin makes cfg accept exactly the pinned certificate for server.
func applyPin(cfg *tls.Config, server string) *tls.Config {
	_, pin := securityFor(server)
	if pin == "" {
		return cfg
	}
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg.InsecureSkipVerify = true //nolint:gosec // replaced by the exact certificate pin checked below
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 || subtle.ConstantTimeCompare([]byte(fingerprint(raw[0])), []byte(pin)) != 1 {
			return errors.New("server certificate does not match the pinned fingerprint")
		}
		return nil
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || subtle.ConstantTimeCompare([]byte(fingerprint(cs.PeerCertificates[0].Raw)), []byte(pin)) != 1 {
			return errors.New("server certificate does not match the pinned fingerprint")
		}
		return nil
	}
	return cfg
}

// connServers remembers which server a live connection belongs to.
var connServers sync.Map

func bindConn(conn any, server string) { connServers.Store(conn, server) }

func connServer(conn any) string {
	v, _ := connServers.Load(conn)
	s, _ := v.(string)
	return s
}

func capsuleHeader(server string) http.Header {
	h := authHeader(server)
	h["Capsule-Protocol"] = []string{"?1"}
	return h
}

var sseClients sync.Map

// sseClient returns an HTTP client for the SSE server, honoring a pin.
func sseClient(baseURL string) *http.Client {
	_, pin := securityFor(baseURL)
	if pin == "" {
		return http.DefaultClient
	}
	key := baseURL + "|" + pin
	if c, ok := sseClients.Load(key); ok {
		return c.(*http.Client)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = applyPin(&tls.Config{MinVersion: tls.VersionTLS12}, baseURL)
	c, _ := sseClients.LoadOrStore(key, &http.Client{Transport: tr})
	return c.(*http.Client)
}

func sseDo(baseURL string, req *http.Request) (*http.Response, error) {
	addAuth(req, baseURL)
	return sseClient(baseURL).Do(req) //nolint:gosec // G704: the user configures this server
}
