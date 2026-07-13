package device

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestValidateRecord(t *testing.T) {
	base := validRecord(2)
	now := time.Date(2026, 7, 12, 12, 1, 0, 0, time.UTC)
	testCases := []struct {
		name   string
		mutate func(*Record)
	}{
		{name: "valid", mutate: func(*Record) {}},
		{name: "ID", mutate: func(value *Record) { value.DeviceID = "bad" }},
		{name: "name", mutate: func(value *Record) { value.DisplayName = "x\n" }},
		{name: "pair", mutate: func(value *Record) { value.ClientIPv6 = netip.MustParseAddr("fd73:686f:6d65::3") }},
		{name: "zero PSK", mutate: func(value *Record) { value.PSK = [32]byte{} }},
		{name: "zero time", mutate: func(value *Record) { value.CreatedAt = time.Time{} }},
		{name: "future", mutate: func(value *Record) { value.CreatedAt = now.Add(6 * time.Minute) }},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE
			record := base
			testCase.mutate(&record)

			// ACT
			err := ValidateRecord(record, now)

			// ASSERT
			if testCase.name == "valid" && err != nil {
				t.Fatalf("ValidateRecord() error = %v", err)
			}
			if testCase.name != "valid" && !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("ValidateRecord() error = %v", err)
			}
		})
	}
}

func TestValidateDisplayNameAndAddressPair(t *testing.T) {
	for _, name := range []string{"iPhone", "Телефон"} {
		if err := ValidateDisplayName(name); err != nil {
			t.Fatalf("ValidateDisplayName(%q) error = %v", name, err)
		}
	}
	for _, name := range []string{"", strings.Repeat("x", 65), string([]byte{0xff})} {
		if err := ValidateDisplayName(name); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("ValidateDisplayName() error = %v", err)
		}
	}
	host, err := ValidateAddressPair(netip.MustParseAddr("10.73.0.254"), netip.MustParseAddr("fd73:686f:6d65::fe"))
	if err != nil || host != 254 {
		t.Fatalf("ValidateAddressPair() = %d, %v", host, err)
	}
	for _, pair := range [][2]netip.Addr{
		{netip.MustParseAddr("10.74.0.2"), netip.MustParseAddr("fd73:686f:6d65::2")},
		{netip.MustParseAddr("10.73.0.2"), netip.MustParseAddr("fd73:686f:6d65::102")},
	} {
		if _, err := ValidateAddressPair(pair[0], pair[1]); !errors.Is(err, ErrInvalidRecord) {
			t.Fatalf("ValidateAddressPair() error = %v", err)
		}
	}
}
