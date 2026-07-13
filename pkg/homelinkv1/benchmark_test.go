package homelinkv1

import (
	"encoding/hex"
	"testing"
)

func benchmarkPacket() []byte {
	packet, _ := hex.DecodeString("450000140001400040012e9c0a49000201010101")
	return packet
}

func benchmarkPSK() [PSKLength]byte {
	decoded, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	var psk [PSKLength]byte
	copy(psk[:], decoded)
	return psk
}

func BenchmarkEncodeFrame(benchmark *testing.B) {
	packet := benchmarkPacket()
	benchmark.ReportAllocs()
	for benchmark.Loop() {
		_, _ = EncodeFrame(FrameIPv4, 1, 1, packet)
	}
}

func BenchmarkDecodeFrame(benchmark *testing.B) {
	packet := benchmarkPacket()
	frame, _ := EncodeFrame(FrameIPv4, 1, 1, packet)
	benchmark.ReportAllocs()
	for benchmark.Loop() {
		_, _ = DecodeFrame(frame, 1)
	}
}

func BenchmarkInspectIPv4(benchmark *testing.B) {
	packet := benchmarkPacket()
	benchmark.ReportAllocs()
	for benchmark.Loop() {
		_, _ = InspectIPv4(packet)
	}
}

func BenchmarkHMACSign(benchmark *testing.B) {
	envelope := Envelope{Version: 1, Type: "c.offer", SessionID: "550e8400-e29b-41d4-a716-446655440000", Sequence: 1}
	psk := benchmarkPSK()
	benchmark.ReportAllocs()
	for benchmark.Loop() {
		_, _ = SignEnvelope(envelope, psk)
	}
}

func BenchmarkHMACVerify(benchmark *testing.B) {
	envelope := Envelope{Version: 1, Type: "c.offer", SessionID: "550e8400-e29b-41d4-a716-446655440000", Sequence: 1}
	psk := benchmarkPSK()
	envelope.MACB64U, _ = SignEnvelope(envelope, psk)
	benchmark.ReportAllocs()
	for benchmark.Loop() {
		_ = VerifyEnvelopeMAC(envelope, psk)
	}
}
