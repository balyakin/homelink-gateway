package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/balyakin/homelink-gateway/internal/application/devices"
	"github.com/balyakin/homelink-gateway/internal/platform/config"
)

const cliDeviceID = "c8886cc5-6f32-493e-88f4-6649ead8c0de"

type cliFakeService struct{ operationErr error }

func (service *cliFakeService) Pair(_ context.Context, request devices.PairRequest) (devices.PairResult, error) {
	return devices.PairResult{DeviceID: cliDeviceID, OutputPath: request.OutputPath}, service.operationErr
}
func (service *cliFakeService) List(context.Context) ([]devices.DeviceSummary, error) {
	return []devices.DeviceSummary{{
		DeviceID: cliDeviceID, DisplayName: "Phone",
		ClientIPv4: netip.MustParseAddr("10.73.0.2"), ClientIPv6: netip.MustParseAddr("fd73:686f:6d65::2"),
		Enabled: true,
	}}, service.operationErr
}
func (service *cliFakeService) Revoke(context.Context, string) error { return service.operationErr }
func (service *cliFakeService) Enable(context.Context, string) error { return service.operationErr }
func (service *cliFakeService) Rotate(
	_ context.Context,
	request devices.RotateRequest,
) (devices.RotateResult, error) {
	return devices.RotateResult(request), service.operationErr
}

func TestRunCLIExactSuccessOutput(t *testing.T) {
	tests := []struct {
		name, command, expected string
	}{
		{"pair", "pair --config=/x --name=Phone --output=/tmp/pair.json",
			`{"device_id":"c8886cc5-6f32-493e-88f4-6649ead8c0de","output_path":"/tmp/pair.json","reload_required":true}` + "\n"},
		{"list", "list --config=/x",
			`[{"device_id":"c8886cc5-6f32-493e-88f4-6649ead8c0de","display_name":"Phone","client_ipv4":"10.73.0.2","client_ipv6":"fd73:686f:6d65::2","enabled":true}]` + "\n"},
		{"revoke", "revoke --config=/x --device=" + cliDeviceID,
			`{"device_id":"c8886cc5-6f32-493e-88f4-6649ead8c0de","status":"revoked","reload_required":true}` + "\n"},
		{"enable", "enable --config=/x --device=" + cliDeviceID,
			`{"device_id":"c8886cc5-6f32-493e-88f4-6649ead8c0de","status":"enabled","reload_required":true}` + "\n"},
		{"rotate", "rotate --config=/x --device=" + cliDeviceID + " --output=/tmp/rotate.json",
			`{"device_id":"c8886cc5-6f32-493e-88f4-6649ead8c0de","output_path":"/tmp/rotate.json","reload_required":true}` + "\n"},
		{"verify", "verify-config --config=/x", `{"status":"ok"}` + "\n"},
	}
	loader := func(context.Context, string) (cliDeviceService, config.Config, error) {
		return &cliFakeService{}, config.Config{}, nil
	}
	verifier := func(context.Context, config.Config) error { return nil }
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCLI(
				context.Background(), splitCLI(testCase.command), &stdout, &stderr, loader, verifier,
			)
			if code != 0 || stdout.String() != testCase.expected || stderr.Len() != 0 {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunCLIErrorContract(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		loadErr    error
		operation  error
		verifyErr  error
		wantCode   int
		wantStderr string
	}{
		{"usage", []string{"unknown"}, nil, nil, nil, 2,
			"homelinkctl: usage: invalid command or flags\n"},
		{"config", []string{"list", "--config=/x"}, errCLIConfig, nil, nil, 3,
			"homelinkctl: configuration_invalid: configuration or runtime verification failed\n"},
		{"invalid", []string{"revoke", "--config=/x", "--device=" + cliDeviceID}, nil,
			devices.ErrInvalidRequest, nil, 2, "homelinkctl: invalid_request: request validation failed\n"},
		{"not found", []string{"enable", "--config=/x", "--device=" + cliDeviceID}, nil,
			devices.ErrDeviceNotFound, nil, 4, "homelinkctl: device_not_found: device was not found\n"},
		{"exists", []string{"pair", "--config=/x", "--name=Phone", "--output=/tmp/x"}, nil,
			devices.ErrOutputAlreadyExists, nil, 4,
			"homelinkctl: output_already_exists: pairing bundle output already exists\n"},
		{"uncertain", []string{"rotate", "--config=/x", "--device=" + cliDeviceID, "--output=/tmp/x"}, nil,
			&devices.CommitUncertainError{Operation: "canary-secret"}, nil, 5,
			"homelinkctl: commit_uncertain: commit durability is uncertain; do not reload; run verify-config\n"},
		{"verify", []string{"verify-config", "--config=/x"}, nil, nil, errors.New("canary-secret"), 3,
			"homelinkctl: configuration_invalid: configuration or runtime verification failed\n"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			loader := func(context.Context, string) (cliDeviceService, config.Config, error) {
				return &cliFakeService{operationErr: testCase.operation}, config.Config{}, testCase.loadErr
			}
			verifier := func(context.Context, config.Config) error { return testCase.verifyErr }
			var stdout, stderr bytes.Buffer
			code := runCLI(context.Background(), testCase.args, &stdout, &stderr, loader, verifier)
			if code != testCase.wantCode || stdout.Len() != 0 || stderr.String() != testCase.wantStderr {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
	if code := runCLI(context.Background(), nil, nil, nil, nil, nil); code != 1 {
		t.Fatalf("nil writers code=%d", code)
	}
}

func splitCLI(value string) []string {
	var result []string
	for _, field := range bytes.Fields([]byte(value)) {
		result = append(result, string(field))
	}
	return result
}

func TestVerifyRenameNoReplace(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, ".pairing.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyRenameNoReplace(context.Background(), directory); err != nil {
		t.Fatalf("verifyRenameNoReplace() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, ".pairing.lock")); err != nil {
		t.Fatalf("probe changed lock file: %v", err)
	}
	for _, probeErr := range []error{nil, unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP, unix.ENOENT} {
		if err := requireRenameNoReplace(probeErr); err == nil {
			t.Fatalf("requireRenameNoReplace(%v) succeeded", probeErr)
		}
	}
	if err := requireRenameNoReplace(unix.EEXIST); err != nil {
		t.Fatalf("requireRenameNoReplace(EEXIST) error = %v", err)
	}
}
