//go:build linux

// Copyright (C) 2026 Mikko Parkkola. All rights reserved.
// Licensed under AGPL-3.0. See LICENSE file.

package bypass

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func sendAdditiveARPObservationOS(ifaceName string, ownIP net.IP, ownMAC, victimMAC, gatewayMAC net.HardwareAddr) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return err
	}
	packet, err := buildAdditiveARPPacket(ownIP, ownMAC, victimMAC, gatewayMAC)
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ARP)))
	if err != nil {
		return fmt.Errorf("open ARP socket: %w", err)
	}
	defer unix.Close(fd)
	destination := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ARP),
		Ifindex:  iface.Index,
		Hatype:   unix.ARPHRD_ETHER,
		Halen:    6,
		Addr:     [8]uint8{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	for range 4 {
		if err := unix.Sendto(fd, packet, 0, destination); err != nil {
			return fmt.Errorf("send ARP observation: %w", err)
		}
	}
	return nil
}

func htons(value int) uint16 {
	return uint16(value>>8) | uint16(value<<8)
}
