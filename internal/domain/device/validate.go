package device

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

var (
	// ErrInvalidRecord reports a device invariant violation.
	ErrInvalidRecord = errors.New("invalid device record")
	// ErrTooManyRecords reports the hard 253-record limit.
	ErrTooManyRecords = errors.New("too many device records")
	// ErrDuplicateDeviceID reports a duplicate identifier.
	ErrDuplicateDeviceID = errors.New("duplicate device ID")
	// ErrDuplicateIPv4 reports a duplicate IPv4 allocation.
	ErrDuplicateIPv4 = errors.New("duplicate client IPv4")
	// ErrDuplicateIPv6 reports a duplicate IPv6 allocation.
	ErrDuplicateIPv6 = errors.New("duplicate client IPv6")
)

var (
	clientIPv4Prefix = netip.MustParsePrefix("10.73.0.0/24")
	clientIPv6Prefix = netip.MustParsePrefix("fd73:686f:6d65::/64")
)

// ValidateRecord validates all domain invariants. A zero now skips the boundary future-time check.
func ValidateRecord(record Record, now time.Time) error {
	if !homelinkv1.IsCanonicalUUIDv4(record.DeviceID) {
		return fmt.Errorf("%w: device ID", ErrInvalidRecord)
	}
	if err := ValidateDisplayName(record.DisplayName); err != nil {
		return err
	}
	host, err := ValidateAddressPair(record.ClientIPv4, record.ClientIPv6)
	if err != nil || host < 2 || host > 254 {
		return fmt.Errorf("%w: address pair", ErrInvalidRecord)
	}
	var pskAggregate byte
	for _, value := range record.PSK {
		pskAggregate |= value
	}
	if pskAggregate == 0 {
		return fmt.Errorf("%w: zero PSK", ErrInvalidRecord)
	}
	if record.CreatedAt.IsZero() || record.CreatedAt.Location() != time.UTC || record.CreatedAt.Nanosecond() != 0 {
		return fmt.Errorf("%w: creation time", ErrInvalidRecord)
	}
	if !now.IsZero() && record.CreatedAt.After(now.Add(5*time.Minute)) {
		return fmt.Errorf("%w: creation time in future", ErrInvalidRecord)
	}
	return nil
}

// ValidateDisplayName accepts 1..64 valid non-control Unicode code points.
func ValidateDisplayName(name string) error {
	if !utf8.ValidString(name) {
		return fmt.Errorf("%w: display name UTF-8", ErrInvalidRecord)
	}
	count := 0
	for _, character := range name {
		count++
		if unicode.IsControl(character) {
			return fmt.Errorf("%w: display name control character", ErrInvalidRecord)
		}
	}
	if count < 1 || count > 64 {
		return fmt.Errorf("%w: display name length", ErrInvalidRecord)
	}
	return nil
}

// ValidateAddressPair returns the shared host byte for a fixed client address pair.
func ValidateAddressPair(ipv4, ipv6 netip.Addr) (byte, error) {
	if !ipv4.Is4() || !clientIPv4Prefix.Contains(ipv4) || !ipv6.Is6() || !clientIPv6Prefix.Contains(ipv6) {
		return 0, fmt.Errorf("%w: address pool", ErrInvalidRecord)
	}
	v4 := ipv4.As4()
	v6 := ipv6.As16()
	v6Base := clientIPv6Prefix.Addr().As16()
	for index := 0; index < 15; index++ {
		if v6[index] != v6Base[index] {
			return 0, fmt.Errorf("%w: IPv6 host range", ErrInvalidRecord)
		}
	}
	if v4[3] != v6[15] {
		return 0, fmt.Errorf("%w: address host mismatch", ErrInvalidRecord)
	}
	return v4[3], nil
}
