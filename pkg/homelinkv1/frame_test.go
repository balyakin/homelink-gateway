package homelinkv1

import (
	"encoding/hex"
	"errors"
	"testing"
)

func goldenPacket(t *testing.T) []byte {
	t.Helper()
	packet, err := hex.DecodeString("450000140001400040012e9c0a49000201010101")
	if err != nil {
		t.Fatalf("DecodeString() error = %v", err)
	}
	return packet
}

func TestFrameGoldenVector(t *testing.T) {
	// ARRANGE
	tag := uint64(0x0102030405060708)
	want := "5754554e010100000102030405060708000000000000002a00140000450000140001400040012e9c0a49000201010101"

	// ACT
	encoded, err := EncodeFrame(FrameIPv4, tag, 42, goldenPacket(t))

	// ASSERT
	if err != nil || hex.EncodeToString(encoded) != want {
		t.Fatalf("EncodeFrame() = %x, %v", encoded, err)
	}
	decoded, err := DecodeFrame(encoded, tag)
	if err != nil || decoded.Sequence != 42 || &decoded.Packet[0] != &encoded[FrameHeaderLen] {
		t.Fatalf("DecodeFrame() = %+v, %v", decoded, err)
	}
}

func TestDecodeFrameTruncationsAndMutations(t *testing.T) {
	encoded, err := EncodeFrame(FrameIPv4, 1, 1, goldenPacket(t))
	if err != nil {
		t.Fatalf("EncodeFrame() error = %v", err)
	}
	for length := 0; length <= 27; length++ {
		t.Run(string(rune('a'+length)), func(t *testing.T) {
			// ARRANGE
			truncated := encoded[:length]

			// ACT
			_, decodeErr := DecodeFrame(truncated, 1)

			// ASSERT
			if !errors.Is(decodeErr, ErrBadFrame) {
				t.Fatalf("DecodeFrame() error = %v", decodeErr)
			}
		})
	}
	mutations := []int{0, 4, 5, 6, 8, 24, 26}
	for _, offset := range mutations {
		mutated := append([]byte(nil), encoded...)
		mutated[offset] ^= 0xff
		if _, err := DecodeFrame(mutated, 1); !errors.Is(err, ErrBadFrame) {
			t.Fatalf("DecodeFrame(offset %d) error = %v", offset, err)
		}
	}
	zeroSequence := append([]byte(nil), encoded...)
	for index := 16; index < 24; index++ {
		zeroSequence[index] = 0
	}
	if _, err := DecodeFrame(zeroSequence, 1); !errors.Is(err, ErrBadFrame) {
		t.Fatalf("DecodeFrame(zero sequence) error = %v", err)
	}
}
