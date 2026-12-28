// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package udpws

import (
	"errors"
	"io"
	"log"
	"os"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

const testToken = "udpws-test-token-1234"

func dialTest(remote, origin string) (*websocket.Conn, error) {
	return (&Client{RemoteURL: remote, OriginURL: origin, Token: testToken}).dial()
}

func TestBridgeRequiresCredential(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	if _, _, err := (&Server{HTTPAddr: "127.0.0.1:0", UDPTarget: "127.0.0.1:9", Logger: quiet}).Serve(); err == nil {
		t.Fatal("server started without a credential")
	}
	srv := &Server{HTTPAddr: "127.0.0.1:0", UDPTarget: "127.0.0.1:9", Token: testToken, Logger: quiet}
	addr, stop, err := srv.Serve()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	remote := "ws://" + addr + "/udp"
	if ws, err := (&Client{RemoteURL: remote}).dial(); err == nil {
		_ = ws.Close()
		t.Fatal("unauthenticated client accepted")
	}
	ws, err := (&Client{RemoteURL: remote, Token: testToken}).dial()
	if err != nil {
		t.Fatalf("authenticated client rejected: %v", err)
	}
	_ = ws.Close()
	if _, err := (&Client{RemoteURL: "://bad"}).dial(); err == nil {
		t.Fatal("invalid URL accepted")
	}
	if (&Server{}).authorized("") {
		t.Fatal("empty credential authorized")
	}
}

func TestBridgeClosesOnInvalidTarget(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	for _, target := range []string{"bad target", "[fe80::1%nowifi-missing]:9"} {
		addr, stop, err := (&Server{HTTPAddr: "127.0.0.1:0", UDPTarget: target, Token: testToken, Logger: quiet}).Serve()
		if err != nil {
			t.Fatal(err)
		}
		ws, err := dialTest("ws://"+addr+"/udp", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		var msg []byte
		if err := websocket.Message.Receive(ws, &msg); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: connection stayed open", target)
		}
		_ = ws.Close()
		stop()
	}
}
