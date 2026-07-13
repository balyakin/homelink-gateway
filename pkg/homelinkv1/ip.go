package homelinkv1

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// IPPacket contains validated header metadata and caller-owned packet bytes.
type IPPacket struct {
	Family      byte
	Source      netip.Addr
	Destination netip.Addr
	Packet      []byte
}

// InspectIP validates a packet for the given HomeLink frame family.
func InspectIP(family byte, packet []byte) (IPPacket, error) {
	switch family {
	case FrameIPv4:
		return InspectIPv4(packet)
	case FrameIPv6:
		return InspectIPv6(packet)
	default:
		return IPPacket{}, fmt.Errorf("%w: unknown family", ErrBadIPPacket)
	}
}

// InspectIPv4 validates a minimal, option-free IPv4 header.
func InspectIPv4(packet []byte) (IPPacket, error) {
	if len(packet) < 20 || len(packet) > MaxIPPacketLen || packet[0]>>4 != 4 || packet[0]&0x0f != 5 ||
		int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) || binary.BigEndian.Uint16(packet[6:8])&0x8000 != 0 {
		return IPPacket{}, fmt.Errorf("%w: invalid IPv4 header", ErrBadIPPacket)
	}
	var sourceBytes, destinationBytes [4]byte
	copy(sourceBytes[:], packet[12:16])
	copy(destinationBytes[:], packet[16:20])
	return IPPacket{
		Family: FrameIPv4, Source: netip.AddrFrom4(sourceBytes), Destination: netip.AddrFrom4(destinationBytes),
		Packet: packet,
	}, nil
}

// InspectIPv6 validates an IPv6 packet without jumbogram support.
func InspectIPv6(packet []byte) (IPPacket, error) {
	if len(packet) < 40 || len(packet) > MaxIPPacketLen || packet[0]>>4 != 6 {
		return IPPacket{}, fmt.Errorf("%w: invalid IPv6 header", ErrBadIPPacket)
	}
	payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
	if payloadLength == 0 || 40+payloadLength != len(packet) {
		return IPPacket{}, fmt.Errorf("%w: invalid IPv6 payload length", ErrBadIPPacket)
	}
	var sourceBytes, destinationBytes [16]byte
	copy(sourceBytes[:], packet[8:24])
	copy(destinationBytes[:], packet[24:40])
	return IPPacket{
		Family: FrameIPv6, Source: netip.AddrFrom16(sourceBytes), Destination: netip.AddrFrom16(destinationBytes),
		Packet: packet,
	}, nil
}

// FamilyFromPacket identifies IPv4 or IPv6 from the version nibble.
func FamilyFromPacket(packet []byte) (byte, error) {
	if len(packet) == 0 {
		return 0, ErrBadIPPacket
	}
	switch packet[0] >> 4 {
	case 4:
		return FrameIPv4, nil
	case 6:
		return FrameIPv6, nil
	default:
		return 0, ErrBadIPPacket
	}
}
