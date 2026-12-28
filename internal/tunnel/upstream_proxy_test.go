// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package tunnel

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testProxyUsername = "proxy-user"
const testProxyPassword = "proxy-password"

type testTCPServer struct {
	listener net.Listener
	handler  func(net.Conn)
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
}

func newTestTCPServer(t *testing.T, listener net.Listener, handler func(net.Conn)) *testTCPServer {
	t.Helper()
	server := &testTCPServer{listener: listener, handler: handler, conns: make(map[net.Conn]struct{})}
	server.wg.Add(1)
	go server.serve()
	t.Cleanup(server.close)
	return server
}

func (server *testTCPServer) serve() {
	defer server.wg.Done()
	for {
		conn, err := server.listener.Accept()
		if err != nil {
			return
		}
		server.mu.Lock()
		server.conns[conn] = struct{}{}
		server.mu.Unlock()
		server.wg.Add(1)
		go func() {
			defer server.wg.Done()
			defer func() {
				server.mu.Lock()
				delete(server.conns, conn)
				server.mu.Unlock()
				_ = conn.Close()
			}()
			server.handler(conn)
		}()
	}
}

func (server *testTCPServer) close() {
	_ = server.listener.Close()
	server.mu.Lock()
	for conn := range server.conns {
		_ = conn.Close()
	}
	server.mu.Unlock()
	server.wg.Wait()
}

func startEchoServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := newTestTCPServer(t, listener, func(conn net.Conn) {
		_, _ = io.Copy(conn, conn)
	})
	return server.listener.Addr().String()
}

func startHTTPTestProxy(t *testing.T, tlsConfig *tls.Config) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	authenticated := &atomic.Int32{}
	expected := "Basic " + base64.StdEncoding.EncodeToString([]byte(testProxyUsername+":"+testProxyPassword))
	newTestTCPServer(t, listener, func(client net.Conn) {
		reader := bufio.NewReader(client)
		request, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_ = request.Body.Close()
		if request.Method != http.MethodConnect || request.Header.Get("Proxy-Authorization") != expected {
			_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return
		}
		authenticated.Add(1)
		upstream, err := net.DialTimeout("tcp", request.Host, time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relayTestConnections(&bufferedProxyConn{Conn: client, reader: reader}, upstream)
	})
	return listener.Addr().String(), authenticated
}

func startSOCKS5TestProxy(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	authenticated := &atomic.Int32{}
	newTestTCPServer(t, listener, func(client net.Conn) {
		greeting := make([]byte, 2)
		if _, err := io.ReadFull(client, greeting); err != nil || greeting[0] != 0x05 {
			return
		}
		methods := make([]byte, int(greeting[1]))
		if _, err := io.ReadFull(client, methods); err != nil || !bytes.Contains(methods, []byte{0x02}) {
			return
		}
		_, _ = client.Write([]byte{0x05, 0x02})
		authHeader := make([]byte, 2)
		if _, err := io.ReadFull(client, authHeader); err != nil || authHeader[0] != 0x01 {
			return
		}
		credentials := make([]byte, int(authHeader[1])+1)
		if _, err := io.ReadFull(client, credentials); err != nil {
			return
		}
		password := make([]byte, int(credentials[len(credentials)-1]))
		if _, err := io.ReadFull(client, password); err != nil {
			return
		}
		username := string(credentials[:len(credentials)-1])
		if username != testProxyUsername || string(password) != testProxyPassword {
			_, _ = client.Write([]byte{0x01, 0x01})
			return
		}
		authenticated.Add(1)
		_, _ = client.Write([]byte{0x01, 0x00})
		header := make([]byte, 4)
		if _, err := io.ReadFull(client, header); err != nil || header[1] != 0x01 {
			return
		}
		var host string
		switch header[3] {
		case 0x01:
			address := make([]byte, 4)
			if _, err := io.ReadFull(client, address); err != nil {
				return
			}
			host = net.IP(address).String()
		case 0x03:
			length := make([]byte, 1)
			if _, err := io.ReadFull(client, length); err != nil {
				return
			}
			address := make([]byte, int(length[0]))
			if _, err := io.ReadFull(client, address); err != nil {
				return
			}
			host = string(address)
		default:
			return
		}
		portBytes := make([]byte, 2)
		if _, err := io.ReadFull(client, portBytes); err != nil {
			return
		}
		upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBytes)))), time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		_, _ = client.Write(socks5Success)
		relayTestConnections(client, upstream)
	})
	return listener.Addr().String(), authenticated
}

func relayTestConnections(left, right net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(left, right); done <- struct{}{} }()
	go func() { _, _ = io.Copy(right, left); done <- struct{}{} }()
	<-done
	_ = left.Close()
	_ = right.Close()
	<-done
}

func connectTestSOCKS(port int, target string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err = io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, []byte{0x05, 0x00}) {
		_ = conn.Close()
		return nil, errors.New("local SOCKS greeting rejected")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	request := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	request = append(request, host...)
	targetPort, _ := strconv.Atoi(portText)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(targetPort))
	request = append(request, portBytes...)
	if _, err = conn.Write(request); err != nil {
		_ = conn.Close()
		return nil, err
	}
	response := make([]byte, 10)
	if _, err = io.ReadFull(conn, response); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if response[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("local SOCKS CONNECT failed with code %d", response[1])
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func requireEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	payload := []byte{0x00, 0x01, 0x42, 0x7f, 0xff, 'n', 'o', 'w', 'i', 'f', 'i'}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write tunneled payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read tunneled payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload changed: got %v want %v", got, payload)
	}
}

func TestUpstreamProxyForwardsWithAuthentication(t *testing.T) {
	echoAddress := startEchoServer(t)
	httpAddress, httpAuth := startHTTPTestProxy(t, nil)

	certificateServer := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := certificateServer.Certificate()
	tlsServerConfig := &tls.Config{Certificates: certificateServer.TLS.Certificates}
	certificateServer.Close()
	httpsAddress, httpsAuth := startHTTPTestProxy(t, tlsServerConfig)
	roots := x509.NewCertPool()
	roots.AddCert(certificate)

	socksAddress, socksAuth := startSOCKS5TestProxy(t)
	credential := testProxyUsername + ":" + testProxyPassword + "@"
	tests := []struct {
		name      string
		proxyURL  string
		tlsConfig *tls.Config
		auth      *atomic.Int32
	}{
		{name: "http", proxyURL: "http://" + credential + httpAddress, auth: httpAuth},
		{name: "https", proxyURL: "https://" + credential + httpsAddress, tlsConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, auth: httpsAuth},
		{name: "socks5", proxyURL: "socks5://" + credential + socksAddress, auth: socksAuth},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handle, err := startUpstreamProxy(test.proxyURL, 0, 2*time.Second, test.tlsConfig)
			if err != nil {
				t.Fatalf("start upstream proxy: %v", err)
			}
			defer handle.Stop()
			conn, err := connectTestSOCKS(handle.LocalPort, echoAddress)
			if err != nil {
				t.Fatalf("connect through upstream: %v", err)
			}
			defer conn.Close()
			requireEcho(t, conn)
			if test.auth.Load() == 0 {
				t.Fatal("upstream did not receive the configured authentication")
			}
		})
	}
}

func TestUpstreamProxyAuthenticationRejected(t *testing.T) {
	echoAddress := startEchoServer(t)
	httpAddress, _ := startHTTPTestProxy(t, nil)
	socksAddress, _ := startSOCKS5TestProxy(t)
	for _, proxyURL := range []string{
		"http://wrong:credentials@" + httpAddress,
		"socks5://wrong:credentials@" + socksAddress,
	} {
		handle, err := StartUpstreamProxy(proxyURL, 0, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := connectTestSOCKS(handle.LocalPort, echoAddress)
		if err == nil {
			_ = conn.Close()
			handle.Stop()
			t.Fatalf("%s: wrong upstream credentials unexpectedly succeeded", strings.SplitN(proxyURL, ":", 2)[0])
		}
		handle.Stop()
	}
}

func TestHTTPSUpstreamRequiresTrustedCertificate(t *testing.T) {
	certificateServer := httptest.NewTLSServer(http.NotFoundHandler())
	tlsConfig := &tls.Config{Certificates: certificateServer.TLS.Certificates}
	certificateServer.Close()
	proxyAddress, _ := startHTTPTestProxy(t, tlsConfig)
	handle, err := StartUpstreamProxy("https://"+proxyAddress, 0, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Stop()
	conn, err := connectTestSOCKS(handle.LocalPort, startEchoServer(t))
	if err == nil {
		_ = conn.Close()
		t.Fatal("untrusted HTTPS proxy certificate unexpectedly succeeded")
	}
}

func TestUpstreamProxyStopClosesListenerAndSession(t *testing.T) {
	echoAddress := startEchoServer(t)
	proxyAddress, _ := startHTTPTestProxy(t, nil)
	handle, err := StartUpstreamProxy("http://proxy-user:proxy-password@"+proxyAddress, 0, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := connectTestSOCKS(handle.LocalPort, echoAddress)
	if err != nil {
		t.Fatal(err)
	}
	port := handle.LocalPort
	handle.Stop()
	if handle.Active {
		t.Fatal("handle remained active after Stop")
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("established session remained open after Stop")
	}
	_ = conn.Close()
	if other, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
		_ = other.Close()
		t.Fatal("local listener remained open after Stop")
	}
}

func TestUpstreamProxyStopCancelsInFlightHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 1)
	newTestTCPServer(t, listener, func(conn net.Conn) {
		accepted <- struct{}{}
		_, _ = io.Copy(io.Discard, conn)
	})
	handle, err := StartUpstreamProxy("http://"+listener.Addr().String(), 0, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	echoAddress := startEchoServer(t)
	connectResult := make(chan error, 1)
	go func() {
		conn, err := connectTestSOCKS(handle.LocalPort, echoAddress)
		if conn != nil {
			_ = conn.Close()
		}
		connectResult <- err
	}()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		handle.Stop()
		t.Fatal("upstream did not receive CONNECT")
	}
	handle.Stop()
	select {
	case err := <-connectResult:
		if err == nil {
			t.Fatal("stalled CONNECT unexpectedly succeeded during Stop")
		}
	case <-time.After(time.Second):
		t.Fatal("Stop did not cancel the in-flight CONNECT")
	}
}

func TestProxyErrorsDoNotExposeURLCredentials(t *testing.T) {
	_, err := parseUpstreamProxyURL("http://user:very-secret-password@%zz")
	if err == nil {
		t.Fatal("invalid URL unexpectedly accepted")
	}
	if strings.Contains(err.Error(), "very-secret-password") || strings.Contains(err.Error(), "user") {
		t.Fatalf("error exposed URL credentials: %v", err)
	}
}
