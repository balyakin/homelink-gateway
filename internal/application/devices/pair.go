package devices

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/balyakin/homelink-gateway/internal/domain/device"
)

// Pair allocates the minimum never-reused address pair and publishes bundle before record.
func (service *Service) Pair(ctx context.Context, request PairRequest) (PairResult, error) {
	if err := validatePairingInput(request.DisplayName, request.OutputPath); err != nil {
		return PairResult{}, err
	}
	var result PairResult
	err := service.repository.WithExclusive(ctx, func(callbackCtx context.Context, transaction Transaction) error {
		snapshot, err := transaction.Load(callbackCtx)
		if err != nil {
			return err
		}
		host, err := minimumFreeHost(snapshot)
		if err != nil {
			return err
		}
		deviceID, err := randomUUIDv4(service.entropy)
		if err != nil {
			return err
		}
		profileID, err := randomUUIDv4(service.entropy)
		if err != nil {
			return err
		}
		psk, encodedPSK, err := randomPSK(service.entropy)
		if err != nil {
			return err
		}
		ipv4, ipv6 := addressPair(host)
		createdAt := service.clock.Now().UTC().Truncate(time.Second)
		record := device.Record{
			DeviceID: deviceID, DisplayName: request.DisplayName, ClientIPv4: ipv4, ClientIPv6: ipv6,
			PSK: psk, Enabled: true, CreatedAt: createdAt,
		}
		if err := device.ValidateRecord(record, createdAt); err != nil {
			return err
		}
		bundle := service.makeBundle(record, profileID, encodedPSK)
		bundleState, bundleErr := service.bundleWriter.WriteExclusive(callbackCtx, request.OutputPath, bundle, 0o600)
		if bundleState == CommitUncertain {
			return &CommitUncertainError{Operation: "publish pairing bundle"}
		}
		if bundleState == CommitNotPublished && errors.Is(bundleErr, fs.ErrExist) {
			return ErrOutputAlreadyExists
		}
		if bundleErr != nil || bundleState != CommitDurable {
			return errors.Join(ErrStorageUnavailable, bundleErr)
		}
		recordState, recordErr := transaction.Create(callbackCtx, record)
		if recordState == CommitDurable && recordErr == nil {
			result = PairResult{DeviceID: deviceID, OutputPath: request.OutputPath}
			return nil
		}
		if recordState == CommitUncertain {
			return &CommitUncertainError{Operation: "publish device record"}
		}
		removeState, removeErr := service.bundleWriter.Remove(callbackCtx, request.OutputPath)
		if removeState == CommitUncertain {
			return errors.Join(&CommitUncertainError{Operation: "remove orphan pairing bundle"}, recordErr, removeErr)
		}
		return errors.Join(ErrStorageUnavailable, recordErr, removeErr)
	})
	return result, err
}

func (service *Service) makeBundle(record device.Record, profileID, encodedPSK string) PairingBundle {
	return PairingBundle{
		SchemaVersion: 2, ProfileID: profileID, DeviceID: record.DeviceID, DisplayName: record.DisplayName,
		ClientIPv4: record.ClientIPv4.String(), ClientIPv6: record.ClientIPv6.String(),
		SignalingURL: service.signalingURL, PSKB64U: encodedPSK,
		BootstrapBypassIPs:  append([]string{}, service.bypassIPv4...),
		BootstrapBypassIPv6: append([]string{}, service.bypassIPv6...),
	}
}

func validatePairingInput(displayName, outputPath string) error {
	if err := device.ValidateDisplayName(displayName); err != nil {
		return errors.Join(ErrInvalidRequest, err)
	}
	clean := filepath.Clean(outputPath)
	base := filepath.Base(outputPath)
	if !filepath.IsAbs(outputPath) || clean != outputPath || base == "." || base == string(filepath.Separator) ||
		strings.ContainsRune(base, 0) ||
		outputPath == "/etc/homelink" || strings.HasPrefix(outputPath, "/etc/homelink/") {
		return ErrInvalidRequest
	}
	return nil
}

func minimumFreeHost(snapshot device.Snapshot) (byte, error) {
	for host := 2; host <= 254; host++ {
		ipv4, _ := addressPair(byte(host))
		if !snapshot.ContainsIPv4(ipv4) {
			return byte(host), nil
		}
	}
	return 0, ErrAddressPoolExhausted
}

func addressPair(host byte) (netip.Addr, netip.Addr) {
	ipv4 := netip.AddrFrom4([4]byte{10, 73, 0, host})
	ipv6Bytes := netip.MustParseAddr("fd73:686f:6d65::").As16()
	ipv6Bytes[15] = host
	return ipv4, netip.AddrFrom16(ipv6Bytes)
}

func randomUUIDv4(reader io.Reader) (string, error) {
	var value [16]byte
	if _, err := io.ReadFull(reader, value[:]); err != nil {
		return "", fmt.Errorf("read UUID entropy: %w", err)
	}
	value[6] = value[6]&0x0f | 0x40
	value[8] = value[8]&0x3f | 0x80
	var encoded [36]byte
	hex.Encode(encoded[0:8], value[0:4])
	encoded[8] = '-'
	hex.Encode(encoded[9:13], value[4:6])
	encoded[13] = '-'
	hex.Encode(encoded[14:18], value[6:8])
	encoded[18] = '-'
	hex.Encode(encoded[19:23], value[8:10])
	encoded[23] = '-'
	hex.Encode(encoded[24:36], value[10:16])
	return string(encoded[:]), nil
}

func randomPSK(reader io.Reader) ([32]byte, string, error) {
	var psk [32]byte
	if _, err := io.ReadFull(reader, psk[:]); err != nil {
		return psk, "", fmt.Errorf("read PSK entropy: %w", err)
	}
	return psk, base64.RawURLEncoding.EncodeToString(psk[:]), nil
}
