// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// vpsServerName is the name on the self-signed VPS certificate.
const vpsServerName = "nowifi-vps.invalid"

type vpsSecurity struct {
	password    string
	fingerprint string
	certID      string
	script      string
}

func ecKeyPEM() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// newVPSSecurity creates a per-server credential, a pinned host key, and a
// pinned TLS certificate, and renders the cloud-init script that uses them.
func newVPSSecurity(ttlHours int) (*vpsSecurity, error) {
	password, err := generateWorkerToken()
	if err != nil {
		return nil, err
	}
	hostKey, hostPEM, err := ecKeyPEM()
	if err != nil {
		return nil, err
	}
	pub, err := ssh.NewPublicKey(&hostKey.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub.Marshal())

	tlsKey, tlsPEM, err := ecKeyPEM()
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: vpsServerName},
		DNSNames:              []string{vpsServerName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &tlsKey.PublicKey, tlsKey)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certSum := sha256.Sum256(der)
	certID := hex.EncodeToString(certSum[:8])

	dir := filepath.Join(nowifiDir(), "vps")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, certID+".pem"), certPEM, 0o600); err != nil {
		return nil, err
	}

	expiry := ""
	if ttlHours > 0 {
		expiry = fmt.Sprintf("\n# Stop the tunnel services after %d hours. The VPS itself keeps running.\n(sleep %d; pkill -f '/usr/local/bin/chisel server' || true) &\n", ttlHours, ttlHours*3600)
	}
	script := strings.NewReplacer(
		"__AUTH__", "nowifi:"+password,
		"__HOSTKEY__", strings.TrimSpace(string(hostPEM)),
		"__TLSCERT__", strings.TrimSpace(string(certPEM)),
		"__TLSKEY__", strings.TrimSpace(string(tlsPEM)),
		"__EXPIRY__", expiry,
	).Replace(CloudInitScript)

	return &vpsSecurity{
		password:    password,
		fingerprint: base64.StdEncoding.EncodeToString(sum[:]),
		certID:      certID,
		script:      script,
	}, nil
}

func (v *vpsSecurity) clientURL(ip string) string {
	q := url.Values{}
	q.Set("nowifi_fp", v.fingerprint)
	q.Set("nowifi_ca", v.certID)
	u := url.URL{
		Scheme:   "https",
		User:     url.UserPassword("nowifi", v.password),
		Host:     net.JoinHostPort(ip, "443"),
		RawQuery: q.Encode(),
	}
	return u.String()
}
