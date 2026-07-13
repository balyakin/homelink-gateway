package homelinkv1

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const (
	// FrameHeaderLen is the exact HomeLink/1 binary header length.
	FrameHeaderLen = 28
	// MaxIPPacketLen is the fixed HomeLink/1 TUN MTU.
	MaxIPPacketLen = 1280
	// MaxFrameLen is the largest DataChannel IP message.
	MaxFrameLen = FrameHeaderLen + MaxIPPacketLen
	// FrameIPv4 identifies an IPv4 payload.
	FrameIPv4 byte = 1
	// FrameIPv6 identifies an IPv6 payload.
	FrameIPv6 byte = 2
)

const frameMagic = "WTUN"

// Frame is a decoded HomeLink/1 frame. Packet aliases the caller-owned input.
type Frame struct {
	Family   byte
	Tag      uint64
	Sequence uint64
	Packet   []byte
}

// EncodeFrame encodes one complete validated raw IP packet.
func EncodeFrame(family byte, tag, sequence uint64, packet []byte) ([]byte, error) {
	if tag == 0 || sequence == 0 || len(packet) == 0 || len(packet) > MaxIPPacketLen {
		return nil, ErrBadFrame
	}
	if _, err := InspectIP(family, packet); err != nil {
		return nil, fmt.Errorf("%w: validate packet", ErrBadFrame)
	}
	encoded := make([]byte, FrameHeaderLen+len(packet))
	copy(encoded[0:4], frameMagic)
	encoded[4] = ProtocolVersion
	encoded[5] = family
	binary.BigEndian.PutUint16(encoded[6:8], 0)
	binary.BigEndian.PutUint64(encoded[8:16], tag)
	binary.BigEndian.PutUint64(encoded[16:24], sequence)
	// The packet-length guard above proves this conversion is at most 1280.
	//nolint:gosec // G115: guarded by MaxIPPacketLen before allocation
	binary.BigEndian.PutUint16(encoded[24:26], uint16(len(packet)))
	binary.BigEndian.PutUint16(encoded[26:28], 0)
	copy(encoded[FrameHeaderLen:], packet)
	return encoded, nil
}

// DecodeFrame decodes and validates one frame for expectedTag.
func DecodeFrame(data []byte, expectedTag uint64) (Frame, error) {
	if len(data) < FrameHeaderLen+1 || len(data) > MaxFrameLen || expectedTag == 0 {
		return Frame{}, ErrBadFrame
	}
	if !bytes.Equal(data[0:4], []byte(frameMagic)) || data[4] != ProtocolVersion ||
		(data[5] != FrameIPv4 && data[5] != FrameIPv6) || binary.BigEndian.Uint16(data[6:8]) != 0 ||
		binary.BigEndian.Uint16(data[26:28]) != 0 {
		return Frame{}, ErrBadFrame
	}
	tag := binary.BigEndian.Uint64(data[8:16])
	sequence := binary.BigEndian.Uint64(data[16:24])
	payloadLength := int(binary.BigEndian.Uint16(data[24:26]))
	if tag == 0 || tag != expectedTag || sequence == 0 || payloadLength == 0 || payloadLength > MaxIPPacketLen ||
		FrameHeaderLen+payloadLength != len(data) {
		return Frame{}, ErrBadFrame
	}
	packet := data[FrameHeaderLen:]
	if _, err := InspectIP(data[5], packet); err != nil {
		return Frame{}, fmt.Errorf("%w: validate packet", ErrBadFrame)
	}
	return Frame{Family: data[5], Tag: tag, Sequence: sequence, Packet: packet}, nil
}
