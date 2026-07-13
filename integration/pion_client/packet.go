package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

type udpPacket struct {
	source, destination         netip.Addr
	sourcePort, destinationPort uint16
	payload                     []byte
}

func makeUDPv4(
	source netip.Addr,
	destination netip.Addr,
	sourcePort uint16,
	destinationPort uint16,
	payload []byte,
) ([]byte, error) {
	if !source.Is4() || !destination.Is4() || len(payload) > 1252 {
		return nil, errors.New("invalid UDP/IPv4 packet fields")
	}
	packet := make([]byte, 28+len(payload))
	packet[0] = 0x45
	// The payload guard above proves this conversion is at most 1280.
	//nolint:gosec // G115: packet length is bounded before allocation
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	sourceBytes, destinationBytes := source.As4(), destination.As4()
	copy(packet[12:16], sourceBytes[:])
	copy(packet[16:20], destinationBytes[:])
	binary.BigEndian.PutUint16(packet[10:12], ipv4Checksum(packet[:20]))
	binary.BigEndian.PutUint16(packet[20:22], sourcePort)
	binary.BigEndian.PutUint16(packet[22:24], destinationPort)
	// The same payload guard bounds the UDP datagram length.
	//nolint:gosec // G115: packet length is bounded before allocation
	binary.BigEndian.PutUint16(packet[24:26], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet, nil
}

func parseUDPv4(packet []byte) (udpPacket, error) {
	if len(packet) < 28 || packet[0] != 0x45 || packet[9] != 17 ||
		int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) ||
		int(binary.BigEndian.Uint16(packet[24:26])) != len(packet)-20 {
		return udpPacket{}, errors.New("invalid UDP/IPv4 packet")
	}
	var source, destination [4]byte
	copy(source[:], packet[12:16])
	copy(destination[:], packet[16:20])
	return udpPacket{
		source: netip.AddrFrom4(source), destination: netip.AddrFrom4(destination),
		sourcePort:      binary.BigEndian.Uint16(packet[20:22]),
		destinationPort: binary.BigEndian.Uint16(packet[22:24]), payload: packet[28:],
	}, nil
}

func ipv4Checksum(header []byte) uint16 {
	var sum uint32
	for index := 0; index < len(header); index += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[index : index+2]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func makeUDPv6(source, destination netip.Addr, sourcePort, destinationPort uint16, payload []byte) ([]byte, error) {
	if !source.Is6() || source.Is4In6() || !destination.Is6() || destination.Is4In6() ||
		len(payload) == 0 || len(payload) > 1232 {
		return nil, errors.New("invalid UDP/IPv6 packet fields")
	}
	packet := make([]byte, 48+len(payload))
	packet[0] = 0x60
	// The payload guard proves that the IPv6 payload length is at most 1240.
	//nolint:gosec // G115: length is bounded before allocation
	binary.BigEndian.PutUint16(packet[4:6], uint16(8+len(payload)))
	packet[6], packet[7] = 17, 64
	sourceBytes, destinationBytes := source.As16(), destination.As16()
	copy(packet[8:24], sourceBytes[:])
	copy(packet[24:40], destinationBytes[:])
	binary.BigEndian.PutUint16(packet[40:42], sourcePort)
	binary.BigEndian.PutUint16(packet[42:44], destinationPort)
	// The payload guard also bounds the UDP length.
	//nolint:gosec // G115: length is bounded before allocation
	binary.BigEndian.PutUint16(packet[44:46], uint16(8+len(payload)))
	copy(packet[48:], payload)
	return packet, nil
}
