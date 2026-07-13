package devices

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"time"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

// PairRequest contains validated operator pairing input.
type PairRequest struct {
	DisplayName string
	OutputPath  string
}

// PairResult deliberately excludes the PSK and bundle contents.
type PairResult struct {
	DeviceID   string
	OutputPath string
}

// DeviceSummary is the secret-free list value.
type DeviceSummary struct {
	DeviceID    string
	DisplayName string
	ClientIPv4  netip.Addr
	ClientIPv6  netip.Addr
	Enabled     bool
}

// RotateRequest contains a device identifier and new exclusive bundle path.
type RotateRequest struct {
	DeviceID   string
	OutputPath string
}

// RotateResult deliberately excludes both old and new PSKs.
type RotateResult struct {
	DeviceID   string
	OutputPath string
}

// PairingBundle is the exact schema-2 iOS import document.
type PairingBundle struct {
	SchemaVersion       int      `json:"schema_version" validate:"required,eq=2"`
	ProfileID           string   `json:"profile_id" validate:"required,uuid4"`
	DeviceID            string   `json:"device_id" validate:"required,uuid4"`
	DisplayName         string   `json:"display_name" validate:"required,max=64"`
	ClientIPv4          string   `json:"client_ipv4" validate:"required,ip4_addr"`
	ClientIPv6          string   `json:"client_ipv6" validate:"required,ip6_addr"`
	SignalingURL        string   `json:"signaling_url" validate:"required,url"`
	PSKB64U             string   `json:"psk_b64u" validate:"required,len=43"`
	BootstrapBypassIPs  []string `json:"bootstrap_bypass_ips" validate:"required,min=1,max=8,dive,ip4_addr"`
	BootstrapBypassIPv6 []string `json:"bootstrap_bypass_ipv6" validate:"max=8,dive,ip6_addr"`
}

// Clock supplies canonical UTC creation times.
type Clock interface{ Now() time.Time }

// Service owns secret-safe device administration use cases.
type Service struct {
	repository   Repository
	bundleWriter BundleWriter
	clock        Clock
	entropy      io.Reader
	signalingURL string
	bypassIPv4   []string
	bypassIPv6   []string
}

// NewService validates and defensively copies device administration dependencies.
func NewService(
	repository Repository,
	bundleWriter BundleWriter,
	clock Clock,
	entropy io.Reader,
	signalingURL string,
	bypassIPv4 []string,
	bypassIPv6 []string,
) (*Service, error) {
	if repository == nil || bundleWriter == nil || clock == nil || entropy == nil {
		return nil, errors.New("device service dependencies are required")
	}
	if signalingURL == "" || len(bypassIPv4) < 1 || len(bypassIPv4) > 8 || len(bypassIPv6) > 8 {
		return nil, errors.New("device service pairing configuration is invalid")
	}
	return &Service{
		repository: repository, bundleWriter: bundleWriter, clock: clock, entropy: entropy,
		signalingURL: signalingURL, bypassIPv4: append([]string{}, bypassIPv4...),
		bypassIPv6: append([]string{}, bypassIPv6...),
	}, nil
}

// List returns sorted secret-free summaries.
func (service *Service) List(ctx context.Context) ([]DeviceSummary, error) {
	snapshot, err := service.repository.Load(ctx)
	if err != nil {
		return nil, err
	}
	records := snapshot.Records()
	summaries := make([]DeviceSummary, 0, len(records))
	for _, record := range records {
		summaries = append(summaries, DeviceSummary{
			DeviceID: record.DeviceID, DisplayName: record.DisplayName, ClientIPv4: record.ClientIPv4,
			ClientIPv6: record.ClientIPv6, Enabled: record.Enabled,
		})
	}
	slices.SortFunc(summaries, func(left, right DeviceSummary) int {
		if left.DeviceID < right.DeviceID {
			return -1
		}
		if left.DeviceID > right.DeviceID {
			return 1
		}
		return 0
	})
	return summaries, nil
}

// Revoke idempotently disables a record.
func (service *Service) Revoke(ctx context.Context, deviceID string) error {
	return service.setEnabled(ctx, deviceID, false)
}

// Enable idempotently enables a record without changing its key or addresses.
func (service *Service) Enable(ctx context.Context, deviceID string) error {
	return service.setEnabled(ctx, deviceID, true)
}

func (service *Service) setEnabled(ctx context.Context, deviceID string, enabled bool) error {
	if !homelinkv1.IsCanonicalUUIDv4(deviceID) {
		return ErrInvalidRequest
	}
	return service.repository.WithExclusive(ctx, func(callbackCtx context.Context, transaction Transaction) error {
		snapshot, err := transaction.Load(callbackCtx)
		if err != nil {
			return err
		}
		record, ok := snapshot.Lookup(deviceID)
		if !ok {
			return ErrDeviceNotFound
		}
		if record.Enabled == enabled {
			return nil
		}
		record.Enabled = enabled
		state, err := transaction.Replace(callbackCtx, record)
		if state == CommitUncertain {
			return &CommitUncertainError{Operation: "replace device record"}
		}
		if err != nil || state != CommitDurable {
			return errors.Join(ErrStorageUnavailable, err)
		}
		return nil
	})
}

var (
	// ErrInvalidRequest reports unsafe operator input.
	ErrInvalidRequest = errors.New("invalid device request")
	// ErrDeviceNotFound reports an unknown device.
	ErrDeviceNotFound = errors.New("device not found")
	// ErrAddressPoolExhausted reports that all 253 stable pairs remain occupied.
	ErrAddressPoolExhausted = errors.New("device address pool exhausted")
	// ErrOutputAlreadyExists reports an exclusive bundle output collision.
	ErrOutputAlreadyExists = errors.New("pairing bundle output already exists")
	// ErrStorageUnavailable reports a definite pre-publication storage failure.
	ErrStorageUnavailable = errors.New("device storage unavailable")
)

// CommitUncertainError requires manual verification without exposing secret material.
type CommitUncertainError struct{ Operation string }

func (commitError *CommitUncertainError) Error() string {
	return commitError.Operation + ": commit visibility is known but crash durability is uncertain; " +
		"do not reload; run verify-config"
}
