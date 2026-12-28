// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuildAdditiveARPPacketKeepsVictimAddressOutOfInterfaceIdentity(t *testing.T) {
	ownIP := net.ParseIP("192.168.87.66")
	ownMAC, _ := net.ParseMAC("02:00:00:00:00:66")
	victimMAC, _ := net.ParseMAC("00:50:56:c0:00:08")
	gatewayMAC, _ := net.ParseMAC("00:50:56:c0:00:01")
	packet, err := buildAdditiveARPPacket(ownIP, ownMAC, victimMAC, gatewayMAC)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) != 42 {
		t.Fatalf("packet length = %d, want 42", len(packet))
	}
	if !bytes.Equal(packet[6:12], ownMAC) {
		t.Fatal("outer Ethernet source was changed to another client")
	}
	if !bytes.Equal(packet[22:28], victimMAC) {
		t.Fatal("ARP sender hardware address does not identify roaming client")
	}
	if !bytes.Equal(packet[28:32], ownIP.To4()) || !bytes.Equal(packet[38:42], ownIP.To4()) {
		t.Fatal("ARP packet does not consistently use our unique IP")
	}
}

func TestParsePortalCookieBoundsAndValidatesHeader(t *testing.T) {
	line := "192.0.2.10.443 > 192.168.87.66.80: GET / HTTP/1.1 Cookie: session=abc123; theme=dark"
	if got := parsePortalCookie(line); got != "session=abc123; theme=dark" {
		t.Fatalf("parsePortalCookie() = %q", got)
	}
	if got := parsePortalCookie("Set-Cookie: session=not-a-client-cookie"); got != "" {
		t.Fatalf("accepted non-client cookie: %q", got)
	}
}

func TestReplayPortalCookieDoesNotLeakToRedirectOrigin(t *testing.T) {
	redirected := false
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		redirected = true
		if cookie := request.Header.Get("Cookie"); cookie != "" {
			t.Errorf("cookie leaked to redirect origin: %q", cookie)
		}
	}))
	defer other.Close()
	portal := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Location", other.URL)
		writer.WriteHeader(http.StatusFound)
	}))
	defer portal.Close()
	_ = replayPortalCookie(portal.URL, "session=secret", func() bool { return false })
	if redirected {
		t.Fatal("portal replay followed a redirect and exposed the cookie to another origin")
	}
}

func TestBuildAdditiveARPPacketRejectsInvalidAddresses(t *testing.T) {
	mac := net.HardwareAddr{0, 1, 2, 3, 4, 5}
	if _, err := buildAdditiveARPPacket(net.ParseIP("::1"), mac, mac, mac); err == nil {
		t.Fatal("expected IPv6-only input to be rejected")
	}
}
