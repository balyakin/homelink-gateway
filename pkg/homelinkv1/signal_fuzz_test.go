package homelinkv1

import "testing"

func FuzzSignalEnvelope(fuzz *testing.F) {
	seeds := [][]byte{
		[]byte(`{"v":1,"type":"c.offer","session_id":"550e8400-e29b-41d4-a716-446655440000","seq":1,"ts_ms":1710000000000,"payload_b64u":"e30","mac_b64u":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`),
		{}, {'{'}, []byte(`{}`), []byte(`{"v":2}`), []byte(`{"v":1,"v":1}`),
		{0xff}, make([]byte, MaxSignalingMessageLen+1),
	}
	for _, seed := range seeds {
		fuzz.Add(seed)
	}
	fuzz.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > MaxSignalingMessageLen {
			return
		}
		var envelope Envelope
		_ = StrictDecode(data, EnvelopeShape, &envelope)
	})
}
