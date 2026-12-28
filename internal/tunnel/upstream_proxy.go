// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	proxyHandshakeTimeout = 15 * time.Second
	maxSOCKSSessions      = 64
)

type upstreamProxyConfig struct {
	address   string
	scheme    string
	tlsName   string
	username  string
	password  string
	hasAuth   bool
	timeout   time.Duration
	tlsConfig *tls.Config
}

// StartUpstreamProxy exposes a local SOCKS5 listener whose connections are
// chained through an HTTP CONNECT, HTTPS CONNECT, or SOCKS5 upstream proxy.
// Credentials are taken only from the explicitly configured URL userinfo and
// are never included in returned errors.
func StartUpstreamProxy(proxyURL string, localPort int, timeout time.Duration) (*Handle, error) {
	return startUpstreamProxy(proxyURL, localPort, timeout, nil)
}

func startUpstreamProxy(proxyURL string, localPort int, timeout time.Duration, tlsConfig *tls.Config) (*Handle, error) {
	if timeout <= 0 {
		timeout = proxyHandshakeTimeout
	}
	cfg, err := parseUpstreamProxyURL(proxyURL)
	if err != nil {
		return nil, err
	}
	cfg.timeout = timeout
	cfg.tlsConfig = tlsConfig

	return startLocalSOCKSForwarder(localPort, "upstream_proxy", cfg.dialContext, nil)
}

func parseUpstreamProxyURL(raw string) (*upstreamProxyConfig, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// url.Error can contain the original URL, including its password. Do
		// not propagate it into logs or user-facing results.
		return nil, errors.New("upstream proxy: invalid URL")
	}
	if u.Host == "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("upstream proxy: URL must contain only scheme, optional userinfo, host, and port")
	}

	cfg := &upstreamProxyConfig{scheme: strings.ToLower(u.Scheme), tlsName: u.Hostname()}
	var defaultPort string
	switch cfg.scheme {
	case "http":
		defaultPort = "80"
	case "https":
		defaultPort = "443"
	case "socks5":
		defaultPort = "1080"
	default:
		return nil, errors.New("upstream proxy: scheme must be http, https, or socks5")
	}

	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("upstream proxy: invalid port")
	}
	cfg.address = net.JoinHostPort(u.Hostname(), strconv.Itoa(portNumber))

	if u.User != nil {
		cfg.hasAuth = true
		cfg.username = u.User.Username()
		cfg.password, _ = u.User.Password()
		if len(cfg.username) > 255 || len(cfg.password) > 255 {
			return nil, errors.New("upstream proxy: username and password must each fit in 255 bytes")
		}
	}
	return cfg, nil
}

func (cfg *upstreamProxyConfig) dialContext(ctx context.Context, target string) (net.Conn, error) {
	host, port, address, err := normalizeProxyTarget(target)
	if err != nil {
		return nil, err
	}
	if cfg.scheme == "socks5" {
		return cfg.dialSOCKS5(ctx, host, port)
	}
	return cfg.dialHTTPConnect(ctx, address)
}

func (cfg *upstreamProxyConfig) dialHTTPConnect(ctx context.Context, target string) (net.Conn, error) {
	raw, err := (&net.Dialer{Timeout: cfg.timeout}).DialContext(ctx, "tcp", cfg.address)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy dial: %w", err)
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = raw.Close()
		}
	}()
	stopClose := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopClose()
	if err = setConnDeadline(raw, ctx, cfg.timeout); err != nil {
		return nil, err
	}

	conn := raw
	if cfg.scheme == "https" {
		tlsConfig := cfg.tlsConfig
		if tlsConfig == nil {
			tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsConfig = tlsConfig.Clone()
		}
		if tlsConfig.ServerName == "" {
			tlsConfig.ServerName = cfg.tlsName
		}
		tlsConn := tls.Client(raw, tlsConfig)
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("upstream proxy TLS handshake: %w", err)
		}
		conn = tlsConn
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if cfg.hasAuth {
		token := base64.StdEncoding.EncodeToString([]byte(cfg.username + ":" + cfg.password))
		req.Header.Set("Proxy-Authorization", "Basic "+token)
	}
	if err = req.Write(conn); err != nil {
		return nil, fmt.Errorf("upstream proxy CONNECT write: %w", err)
	}
	reader := bufio.NewReader(conn)
	resp, readErr := http.ReadResponse(reader, req)
	if readErr != nil {
		return nil, fmt.Errorf("upstream proxy CONNECT response: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT rejected with status %d", resp.StatusCode)
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	succeeded = true
	return &bufferedProxyConn{Conn: conn, reader: reader}, nil
}

func (cfg *upstreamProxyConfig) dialSOCKS5(ctx context.Context, host string, port int) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: cfg.timeout}).DialContext(ctx, "tcp", cfg.address)
	if err != nil {
		return nil, fmt.Errorf("upstream SOCKS5 dial: %w", err)
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	if err = setConnDeadline(conn, ctx, cfg.timeout); err != nil {
		return nil, err
	}

	methods := []byte{0x00}
	if cfg.hasAuth {
		methods = append(methods, 0x02)
	}
	// SOCKS5 auth field limit: RFC 1929 allows up to 255 bytes per field.
	if len(cfg.username) > 255 || len(cfg.password) > 255 {
		return nil, errors.New("upstream SOCKS5: username or password exceeds 255 bytes")
	}
	greeting := []byte{0x05, byte(len(methods))} //nolint:gosec // method list is fixed at one or two entries.
	greeting = append(greeting, methods...)
	if err = writeProxyBytes(conn, greeting); err != nil {
		return nil, err
	}
	selection := make([]byte, 2)
	if _, err = io.ReadFull(conn, selection); err != nil {
		return nil, fmt.Errorf("upstream SOCKS5 method response: %w", err)
	}
	if selection[0] != 0x05 {
		return nil, errors.New("upstream SOCKS5: invalid version")
	}
	switch selection[1] {
	case 0x00:
	case 0x02:
		if !cfg.hasAuth {
			return nil, errors.New("upstream SOCKS5: authentication required")
		}
		auth := []byte{0x01, byte(len(cfg.username))} //nolint:gosec // length validated against the 255-byte SOCKS5 limit above.
		auth = append(auth, cfg.username...)
		auth = append(auth, byte(len(cfg.password))) //nolint:gosec // length validated against the 255-byte SOCKS5 limit above.
		auth = append(auth, cfg.password...)
		if err = writeProxyBytes(conn, auth); err != nil {
			return nil, err
		}
		result := make([]byte, 2)
		if _, err = io.ReadFull(conn, result); err != nil {
			return nil, fmt.Errorf("upstream SOCKS5 authentication response: %w", err)
		}
		if result[1] != 0x00 {
			return nil, errors.New("upstream SOCKS5: authentication rejected")
		}
	default:
		return nil, errors.New("upstream SOCKS5: no acceptable authentication method")
	}

	request := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		request = append(request, 0x01)
		request = append(request, ip.To4()...)
	case ip != nil:
		request = append(request, 0x04)
		request = append(request, ip.To16()...)
	case len(host) > 0 && len(host) <= 255:
		request = append(request, 0x03, byte(len(host))) //nolint:gosec // host length validated <= 255 in the case guard.
		request = append(request, host...)
	default:
		return nil, errors.New("upstream SOCKS5: invalid target host")
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port)) //nolint:gosec // port range-checked to 0..65535 in normalizeProxyTarget.
	request = append(request, portBytes[:]...)
	if err = writeProxyBytes(conn, request); err != nil {
		return nil, err
	}

	header := make([]byte, 4)
	if _, err = io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("upstream SOCKS5 CONNECT response: %w", err)
	}
	if header[0] != 0x05 || header[1] != 0x00 {
		return nil, errors.New("upstream SOCKS5: CONNECT rejected")
	}
	var bindLength int
	switch header[3] {
	case 0x01:
		bindLength = 4
	case 0x04:
		bindLength = 16
	case 0x03:
		length := []byte{0}
		if _, err = io.ReadFull(conn, length); err != nil {
			return nil, err
		}
		bindLength = int(length[0])
	default:
		return nil, errors.New("upstream SOCKS5: invalid bind address")
	}
	if _, err = io.ReadFull(conn, make([]byte, bindLength+2)); err != nil {
		return nil, fmt.Errorf("upstream SOCKS5 bind response: %w", err)
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	succeeded = true
	return conn, nil
}

// normalizeProxyTarget also accepts the unbracketed IPv6 form produced by
// the shared local SOCKS parser, then restores a valid network authority.
func normalizeProxyTarget(target string) (host string, port int, address string, err error) {
	host, portText, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		lastColon := strings.LastIndexByte(target, ':')
		if lastColon <= 0 {
			return "", 0, "", fmt.Errorf("invalid proxy target %q", target)
		}
		host, portText = target[:lastColon], target[lastColon+1:]
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") {
			return "", 0, "", fmt.Errorf("invalid proxy target %q", target)
		}
	}
	port, err = strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 || host == "" {
		return "", 0, "", fmt.Errorf("invalid proxy target %q", target)
	}
	return host, port, net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func setConnDeadline(conn net.Conn, ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	return conn.SetDeadline(deadline)
}

func writeProxyBytes(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return fmt.Errorf("upstream proxy write: %w", err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

type bufferedProxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (conn *bufferedProxyConn) Read(p []byte) (int, error) {
	return conn.reader.Read(p)
}

type localSOCKSForwarder struct {
	listener net.Listener
	dial     func(context.Context, string) (net.Conn, error)
	onClose  func()
	ctx      context.Context
	cancel   context.CancelFunc
	slots    chan struct{}
	wg       *sync.WaitGroup

	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	conns     map[net.Conn]struct{}
}

func startLocalSOCKSForwarder(localPort int, method string, dial func(context.Context, string) (net.Conn, error), onClose func()) (*Handle, error) {
	ctx, cancel := context.WithCancel(context.Background())
	listenCfg := &net.ListenConfig{}
	listener, err := listenCfg.Listen(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		cancel()
		return nil, fmt.Errorf("%s: listen: %w", method, err)
	}
	forwarder := &localSOCKSForwarder{
		listener: listener,
		dial:     dial,
		onClose:  onClose,
		ctx:      ctx,
		cancel:   cancel,
		slots:    make(chan struct{}, maxSOCKSSessions),
		wg:       &sync.WaitGroup{},
		conns:    make(map[net.Conn]struct{}),
	}
	handle := &Handle{
		LocalPort: listener.Addr().(*net.TCPAddr).Port,
		Method:    method,
		Active:    true,
		stop:      make(chan struct{}),
		wg:        forwarder.wg,
	}
	handle.extraStop = forwarder.close
	forwarder.wg.Add(1)
	go forwarder.serve()
	return handle, nil
}

func (forwarder *localSOCKSForwarder) serve() {
	defer forwarder.wg.Done()
	for {
		client, err := forwarder.listener.Accept()
		if err != nil {
			if forwarder.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !forwarder.track(client) {
			continue
		}
		select {
		case forwarder.slots <- struct{}{}:
			forwarder.wg.Add(1)
			go forwarder.handle(client)
		case <-forwarder.ctx.Done():
			forwarder.untrackAndClose(client)
			return
		}
	}
}

func (forwarder *localSOCKSForwarder) handle(client net.Conn) {
	defer forwarder.wg.Done()
	defer func() { <-forwarder.slots }()
	defer forwarder.untrackAndClose(client)
	_ = client.SetDeadline(time.Now().Add(proxyHandshakeTimeout))
	target, err := socks5Handshake(client)
	if err != nil {
		return
	}
	dialContext, cancelDial := context.WithTimeout(forwarder.ctx, proxyHandshakeTimeout)
	remote, err := forwarder.dial(dialContext, target)
	cancelDial()
	if err != nil {
		socks5SendFail(client)
		return
	}
	if !forwarder.track(remote) {
		return
	}
	defer forwarder.untrackAndClose(remote)
	if err := socks5SendSuccess(client); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, client)
		closeProxyWrite(remote)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, remote)
		closeProxyWrite(client)
		done <- struct{}{}
	}()
	<-done
	_ = client.Close()
	_ = remote.Close()
	<-done
}

func closeProxyWrite(conn net.Conn) {
	if writer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = writer.CloseWrite()
	}
}

func (forwarder *localSOCKSForwarder) track(conn net.Conn) bool {
	forwarder.mu.Lock()
	defer forwarder.mu.Unlock()
	if forwarder.closed {
		_ = conn.Close()
		return false
	}
	forwarder.conns[conn] = struct{}{}
	return true
}

func (forwarder *localSOCKSForwarder) untrackAndClose(conn net.Conn) {
	forwarder.mu.Lock()
	delete(forwarder.conns, conn)
	forwarder.mu.Unlock()
	_ = conn.Close()
}

func (forwarder *localSOCKSForwarder) close() {
	forwarder.closeOnce.Do(func() {
		forwarder.cancel()
		_ = forwarder.listener.Close()
		forwarder.mu.Lock()
		forwarder.closed = true
		connections := make([]net.Conn, 0, len(forwarder.conns))
		for conn := range forwarder.conns {
			connections = append(connections, conn)
		}
		forwarder.mu.Unlock()
		for _, conn := range connections {
			_ = conn.Close()
		}
		if forwarder.onClose != nil {
			forwarder.onClose()
		}
	})
}
