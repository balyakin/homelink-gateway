package homelinkv1

import (
	"errors"
	"testing"
)

func TestStrictDecode(t *testing.T) {
	testCases := []struct {
		name    string
		data    string
		wantErr bool
	}{
		{name: "valid", data: `{"type":"offer","sdp":"v=0\\r\\n"}`},
		{name: "duplicate", data: `{"type":"offer","type":"offer","sdp":"x"}`, wantErr: true},
		{name: "case mismatch", data: `{"Type":"offer","sdp":"x"}`, wantErr: true},
		{name: "unknown", data: `{"type":"offer","sdp":"x","extra":1}`, wantErr: true},
		{name: "missing", data: `{"type":"offer"}`, wantErr: true},
		{name: "null", data: `{"type":"offer","sdp":null}`, wantErr: true},
		{name: "wrong kind", data: `{"type":"offer","sdp":1}`, wantErr: true},
		{name: "trailing", data: `{"type":"offer","sdp":"x"}{}`, wantErr: true},
		{name: "invalid escape", data: `{"type":"offer","sdp":"\x"}`, wantErr: true},
		{name: "lone high surrogate", data: `{"type":"offer","sdp":"\ud800"}`, wantErr: true},
		{name: "lone low surrogate", data: `{"type":"offer","sdp":"\udc00"}`, wantErr: true},
		{name: "surrogate pair", data: `{"type":"offer","sdp":"\ud83d\ude00"}`},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE
			var description SessionDescription

			// ACT
			err := StrictDecode([]byte(testCase.data), SessionDescriptionShape, &description)

			// ASSERT
			if testCase.wantErr && !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("StrictDecode() error = %v, want ErrInvalidJSON", err)
			}
			if !testCase.wantErr && err != nil {
				t.Fatalf("StrictDecode() error = %v", err)
			}
		})
	}
}

func TestStrictDecodeRejectsInvalidTargetAndUTF8(t *testing.T) {
	testCases := []struct {
		name   string
		data   []byte
		target any
	}{
		{name: "nil", data: []byte(`{}`)},
		{name: "value", data: []byte(`{}`), target: EmptyPayload{}},
		{name: "invalid UTF-8", data: []byte{'{', '"', 0xff, '"', ':', '1', '}'}, target: &EmptyPayload{}},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE

			// ACT
			err := StrictDecode(testCase.data, EmptyPayloadShape, testCase.target)

			// ASSERT
			if !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("StrictDecode() error = %v, want ErrInvalidJSON", err)
			}
		})
	}
}
