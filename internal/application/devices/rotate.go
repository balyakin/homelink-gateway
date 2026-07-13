package devices

import (
	"context"
	"errors"
	"io/fs"

	"github.com/balyakin/homelink-gateway/pkg/homelinkv1"
)

// Rotate publishes a new bundle before replacing only the device PSK.
func (service *Service) Rotate(ctx context.Context, request RotateRequest) (RotateResult, error) {
	if !homelinkv1.IsCanonicalUUIDv4(request.DeviceID) || validatePairingInput("rotation", request.OutputPath) != nil {
		return RotateResult{}, ErrInvalidRequest
	}
	var result RotateResult
	err := service.repository.WithExclusive(ctx, func(callbackCtx context.Context, transaction Transaction) error {
		snapshot, err := transaction.Load(callbackCtx)
		if err != nil {
			return err
		}
		record, ok := snapshot.Lookup(request.DeviceID)
		if !ok {
			return ErrDeviceNotFound
		}
		profileID, err := randomUUIDv4(service.entropy)
		if err != nil {
			return err
		}
		psk, encodedPSK, err := randomPSK(service.entropy)
		if err != nil {
			return err
		}
		bundle := service.makeBundle(record, profileID, encodedPSK)
		bundleState, bundleErr := service.bundleWriter.WriteExclusive(callbackCtx, request.OutputPath, bundle, 0o600)
		if bundleState == CommitUncertain {
			return &CommitUncertainError{Operation: "publish rotated pairing bundle"}
		}
		if bundleState == CommitNotPublished && errors.Is(bundleErr, fs.ErrExist) {
			return ErrOutputAlreadyExists
		}
		if bundleErr != nil || bundleState != CommitDurable {
			return errors.Join(ErrStorageUnavailable, bundleErr)
		}
		record.PSK = psk
		recordState, recordErr := transaction.Replace(callbackCtx, record)
		if recordState == CommitDurable && recordErr == nil {
			result = RotateResult{DeviceID: record.DeviceID, OutputPath: request.OutputPath}
			return nil
		}
		if recordState == CommitUncertain {
			return &CommitUncertainError{Operation: "replace rotated device record"}
		}
		removeState, removeErr := service.bundleWriter.Remove(callbackCtx, request.OutputPath)
		if removeState == CommitUncertain {
			return errors.Join(&CommitUncertainError{Operation: "remove uncommitted rotated bundle"}, recordErr, removeErr)
		}
		return errors.Join(ErrStorageUnavailable, recordErr, removeErr)
	})
	return result, err
}
