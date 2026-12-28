// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package tunnel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testSSHServer struct {
	address  string
	hostKey  ssh.PublicKey
	listener net.Listener
	config   *ssh.ServerConfig
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
}

func newSSHTestSigner(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return privateKey, signer
}

func startSSHTestServer(t *testing.T, authorized ssh.PublicKey) *testSSHServer {
	t.Helper()
	_, hostSigner := newSSHTestSigner(t)
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if metadata.User() != "tester" || !bytes.Equal(key.Marshal(), authorized.Marshal()) {
				return nil, errors.New("key rejected")
			}
			return nil, nil
		},
	}
	config.AddHostKey(hostSigner)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &testSSHServer{address: listener.Addr().String(), hostKey: hostSigner.PublicKey(), listener: listener, config: config, conns: make(map[net.Conn]struct{})}
	server.wg.Add(1)
	go server.serve()
	t.Cleanup(server.close)
	return server
}

func (server *testSSHServer) serve() {
	defer server.wg.Done()
	for {
		raw, err := server.listener.Accept()
		if err != nil {
			return
		}
		server.mu.Lock()
		server.conns[raw] = struct{}{}
		server.mu.Unlock()
		server.wg.Add(1)
		go func() {
			defer server.wg.Done()
			defer func() {
				server.mu.Lock()
				delete(server.conns, raw)
				server.mu.Unlock()
				_ = raw.Close()
			}()
			server.handle(raw)
		}()
	}
}

func (server *testSSHServer) handle(raw net.Conn) {
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	connection, channels, requests, err := ssh.NewServerConn(raw, server.config)
	if err != nil {
		return
	}
	defer connection.Close()
	_ = raw.SetDeadline(time.Time{})
	go ssh.DiscardRequests(requests)
	var channelWG sync.WaitGroup
	defer channelWG.Wait()
	for newChannel := range channels {
		if newChannel.ChannelType() != "direct-tcpip" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only direct-tcpip supported")
			continue
		}
		var message struct {
			DestinationHost string
			DestinationPort uint32
			OriginHost      string
			OriginPort      uint32
		}
		if err := ssh.Unmarshal(newChannel.ExtraData(), &message); err != nil {
			_ = newChannel.Reject(ssh.Prohibited, "invalid direct-tcpip request")
			continue
		}
		target := net.JoinHostPort(message.DestinationHost, strconv.Itoa(int(message.DestinationPort)))
		upstream, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			_ = newChannel.Reject(ssh.ConnectionFailed, "target unavailable")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			_ = upstream.Close()
			continue
		}
		go ssh.DiscardRequests(channelRequests)
		channelWG.Add(1)
		go func() {
			defer channelWG.Done()
			defer upstream.Close()
			defer channel.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(upstream, channel); done <- struct{}{} }()
			go func() { _, _ = io.Copy(channel, upstream); done <- struct{}{} }()
			<-done
			_ = upstream.Close()
			_ = channel.Close()
			<-done
		}()
	}
}

func (server *testSSHServer) close() {
	_ = server.listener.Close()
	server.mu.Lock()
	for conn := range server.conns {
		_ = conn.Close()
	}
	server.mu.Unlock()
	server.wg.Wait()
}

func writeSSHIdentity(t *testing.T, home string, privateKey ed25519.PrivateKey) {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519"), pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeSSHKnownHosts(t *testing.T, home string, address string, hostKey ssh.PublicKey) {
	t.Helper()
	line := knownhosts.Line([]string{address}, hostKey)
	if err := os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSSHDynamicForwardKeyFilePayloadAndStop(t *testing.T) {
	userKey, userSigner := newSSHTestSigner(t)
	server := startSSHTestServer(t, userSigner.PublicKey())
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeSSHIdentity(t, home, userKey)
	writeSSHKnownHosts(t, home, server.address, server.hostKey)
	echoAddress := startEchoServer(t)

	handle, err := startSSHDynamicForward("ssh://tester@"+server.address, 0, 2*time.Second, "unused", home, "")
	if err != nil {
		t.Fatalf("start SSH dynamic forward: %v", err)
	}
	conn, err := connectTestSOCKS(handle.LocalPort, echoAddress)
	if err != nil {
		handle.Stop()
		t.Fatalf("connect through SSH: %v", err)
	}
	requireEcho(t, conn)
	port := handle.LocalPort
	handle.Stop()
	if handle.Active {
		t.Fatal("handle remained active after Stop")
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("SSH session remained open after Stop")
	}
	_ = conn.Close()
	if other, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
		_ = other.Close()
		t.Fatal("local listener remained open after Stop")
	}
}

func TestSSHDynamicForwardRejectsUnauthorizedKey(t *testing.T) {
	_, authorizedSigner := newSSHTestSigner(t)
	server := startSSHTestServer(t, authorizedSigner.PublicKey())
	unauthorizedKey, _ := newSSHTestSigner(t)
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeSSHIdentity(t, home, unauthorizedKey)
	writeSSHKnownHosts(t, home, server.address, server.hostKey)
	handle, err := startSSHDynamicForward("ssh://tester@"+server.address, 0, time.Second, "unused", home, "")
	if err == nil {
		handle.Stop()
		t.Fatal("unauthorized key unexpectedly authenticated")
	}
}

func TestSSHDynamicForwardUsesSSHAgent(t *testing.T) {
	userKey, userSigner := newSSHTestSigner(t)
	server := startSSHTestServer(t, userSigner.PublicKey())
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeSSHKnownHosts(t, home, server.address, server.hostKey)

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: userKey}); err != nil {
		t.Fatal(err)
	}
	socketDir, err := os.MkdirTemp("/tmp", "nowifi-agent-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = agent.ServeAgent(keyring, conn)
		_ = conn.Close()
	}()

	handle, err := startSSHDynamicForward("ssh://tester@"+server.address, 0, 2*time.Second, "unused", home, socket)
	if err != nil {
		t.Fatalf("agent authentication failed: %v", err)
	}
	conn, err := connectTestSOCKS(handle.LocalPort, startEchoServer(t))
	if err != nil {
		handle.Stop()
		t.Fatal(err)
	}
	requireEcho(t, conn)
	_ = conn.Close()
	handle.Stop()
	_ = listener.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("SSH agent connection remained open")
	}
}

func TestSSHDynamicForwardRejectsUnknownHostKey(t *testing.T) {
	userKey, userSigner := newSSHTestSigner(t)
	server := startSSHTestServer(t, userSigner.PublicKey())
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeSSHIdentity(t, home, userKey)
	_, unknownSigner := newSSHTestSigner(t)
	writeSSHKnownHosts(t, home, server.address, unknownSigner.PublicKey())
	handle, err := startSSHDynamicForward("ssh://tester@"+server.address, 0, time.Second, "unused", home, "")
	if err == nil {
		handle.Stop()
		t.Fatal("unknown SSH host key unexpectedly authenticated")
	}
}

func TestSSHDynamicForwardHandshakeIsBounded(t *testing.T) {
	userKey, _ := newSSHTestSigner(t)
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeSSHIdentity(t, home, userKey)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stalled := newTestTCPServer(t, listener, func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	})
	_, hostSigner := newSSHTestSigner(t)
	writeSSHKnownHosts(t, home, stalled.listener.Addr().String(), hostSigner.PublicKey())
	started := time.Now()
	handle, err := startSSHDynamicForward("ssh://tester@"+stalled.listener.Addr().String(), 0, 50*time.Millisecond, "unused", home, "")
	if err == nil {
		handle.Stop()
		t.Fatal("stalled SSH handshake unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("SSH handshake deadline was not enforced: %v", elapsed)
	}
}

func TestParseSSHServerURLDefaultsAndPasswordRejection(t *testing.T) {
	username, address, err := parseSSHServerURL("ssh://example.com", "os-user")
	if err != nil || username != "os-user" || address != "example.com:22" {
		t.Fatalf("default parsing = %q, %q, %v", username, address, err)
	}
	username, address, err = parseSSHServerURL("ssh://alice@example.com:2222", "os-user")
	if err != nil || username != "alice" || address != "example.com:2222" {
		t.Fatalf("explicit parsing = %q, %q, %v", username, address, err)
	}
	if _, _, err := parseSSHServerURL("ssh://alice:secret@example.com", "os-user"); err == nil {
		t.Fatal("URL password was accepted")
	}
}
