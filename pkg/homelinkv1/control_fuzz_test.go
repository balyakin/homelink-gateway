package homelinkv1

import "testing"

func FuzzControlMessage(fuzz *testing.F) {
	seeds := [][]byte{
		[]byte(`{"v":1,"type":"ping","id":42,"sent_at_ms":1710000000000}`),
		{}, {'{'}, []byte(`{}`), []byte(`{"v":2}`), []byte(`{"v":1,"v":1}`),
		{0xff}, make([]byte, MaxControlMessageLen+1),
	}
	for _, seed := range seeds {
		fuzz.Add(seed)
	}
	fuzz.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > MaxControlMessageLen {
			return
		}
		var ping ControlPing
		if StrictDecode(data, ControlPingShape, &ping) == nil {
			_ = ValidateControlPing(ping)
		}
	})
}
