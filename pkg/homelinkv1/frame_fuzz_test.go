package homelinkv1

import (
	"encoding/hex"
	"testing"
)

func FuzzDecodeFrame(fuzz *testing.F) {
	packet, _ := hex.DecodeString("450000140001400040012e9c0a49000201010101")
	valid, _ := EncodeFrame(FrameIPv4, 0x0102030405060708, 42, packet)
	seeds := [][]byte{
		valid, {}, {0x57}, valid[:27], append(append([]byte(nil), valid...), 0),
		append([]byte{0}, valid[1:]...), append([]byte(nil), valid[:len(valid)-1]...),
		make([]byte, MaxFrameLen+1),
	}
	for _, seed := range seeds {
		fuzz.Add(seed)
	}
	fuzz.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxFrameLen+1 {
			return
		}
		frame, err := DecodeFrame(data, 0x0102030405060708)
		if err == nil {
			if len(frame.Packet) == 0 || len(frame.Packet) > MaxIPPacketLen {
				t.Fatal("DecodeFrame() returned invalid packet bounds")
			}
		}
	})
}
