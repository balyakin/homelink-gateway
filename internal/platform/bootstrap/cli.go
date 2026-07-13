// Package bootstrap is the sole composition root for both HomeLink executables.
package bootstrap

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/balyakin/homelink-gateway/internal/adapter/devicestore"
	"github.com/balyakin/homelink-gateway/internal/application/devices"
	"github.com/balyakin/homelink-gateway/internal/platform/config"
)

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

type cliDeviceService interface {
	Pair(context.Context, devices.PairRequest) (devices.PairResult, error)
	List(context.Context) ([]devices.DeviceSummary, error)
	Revoke(context.Context, string) error
	Enable(context.Context, string) error
	Rotate(context.Context, devices.RotateRequest) (devices.RotateResult, error)
}

type cliLoader func(context.Context, string) (cliDeviceService, config.Config, error)
type runtimeVerifier func(context.Context, config.Config) error

// RunCLI parses the exact homelinkctl grammar and returns its process exit code.
func RunCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runCLI(ctx, args, stdout, stderr, loadCLIService, verifyRuntime)
}

func runCLI(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	load cliLoader,
	verify runtimeVerifier,
) int {
	if stdout == nil || stderr == nil {
		return 1
	}
	command, values, err := parseCLI(args)
	if err != nil {
		writeCLIError(stderr, "usage", "invalid command or flags")
		return 2
	}
	opCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	service, loadedConfig, err := load(opCtx, values.config)
	if err != nil {
		code, stable, message := classifyCLIError(err)
		writeCLIError(stderr, stable, message)
		return code
	}
	var output any
	switch command {
	case "pair":
		result, operationErr := service.Pair(opCtx, devices.PairRequest{DisplayName: values.name, OutputPath: values.output})
		err = operationErr
		output = struct {
			DeviceID       string `json:"device_id"`
			OutputPath     string `json:"output_path"`
			ReloadRequired bool   `json:"reload_required"`
		}{result.DeviceID, result.OutputPath, true}
	case "list":
		var summaries []devices.DeviceSummary
		summaries, err = service.List(opCtx)
		output = makeListOutput(summaries)
	case "revoke":
		err = service.Revoke(opCtx, values.device)
		output = struct {
			DeviceID       string `json:"device_id"`
			Status         string `json:"status"`
			ReloadRequired bool   `json:"reload_required"`
		}{values.device, "revoked", true}
	case "enable":
		err = service.Enable(opCtx, values.device)
		output = struct {
			DeviceID       string `json:"device_id"`
			Status         string `json:"status"`
			ReloadRequired bool   `json:"reload_required"`
		}{values.device, "enabled", true}
	case "rotate":
		result, operationErr := service.Rotate(opCtx, devices.RotateRequest{
			DeviceID: values.device, OutputPath: values.output,
		})
		err = operationErr
		output = struct {
			DeviceID       string `json:"device_id"`
			OutputPath     string `json:"output_path"`
			ReloadRequired bool   `json:"reload_required"`
		}{result.DeviceID, result.OutputPath, true}
	case "verify-config":
		err = verify(opCtx, loadedConfig)
		if err != nil {
			err = errors.Join(errCLIConfig, err)
		}
		output = struct {
			Status string `json:"status"`
		}{"ok"}
	}
	if err != nil {
		code, stable, message := classifyCLIError(err)
		writeCLIError(stderr, stable, message)
		return code
	}
	if err := json.NewEncoder(stdout).Encode(output); err != nil {
		writeCLIError(stderr, "internal_error", "internal failure")
		return 1
	}
	return 0
}

type cliValues struct{ config, name, output, device string }

func parseCLI(args []string) (string, cliValues, error) {
	if len(args) == 0 {
		return "", cliValues{}, errors.New("command is required")
	}
	command := args[0]
	allowed := map[string]map[string]bool{
		"pair": {"config": true, "name": true, "output": true}, "list": {"config": true},
		"revoke": {"config": true, "device": true}, "enable": {"config": true, "device": true},
		"rotate": {"config": true, "device": true, "output": true}, "verify-config": {"config": true},
	}
	wanted, ok := allowed[command]
	if !ok {
		return "", cliValues{}, errors.New("unknown command")
	}
	seen := map[string]bool{}
	for _, argument := range args[1:] {
		if !strings.HasPrefix(argument, "--") {
			continue
		}
		name := strings.TrimPrefix(strings.SplitN(argument, "=", 2)[0], "--")
		if !wanted[name] || seen[name] {
			return "", cliValues{}, errors.New("invalid or duplicate flag")
		}
		seen[name] = true
	}
	set := flag.NewFlagSet(command, flag.ContinueOnError)
	set.SetOutput(io.Discard)
	var values cliValues
	if wanted["config"] {
		set.StringVar(&values.config, "config", "", "")
	}
	if wanted["name"] {
		set.StringVar(&values.name, "name", "", "")
	}
	if wanted["output"] {
		set.StringVar(&values.output, "output", "", "")
	}
	if wanted["device"] {
		set.StringVar(&values.device, "device", "", "")
	}
	if err := set.Parse(args[1:]); err != nil || set.NArg() != 0 {
		return "", cliValues{}, errors.New("invalid flags")
	}
	for name := range wanted {
		if !seen[name] {
			return "", cliValues{}, errors.New("missing flag")
		}
	}
	if values.config == "" || wanted["name"] && values.name == "" ||
		wanted["output"] && values.output == "" || wanted["device"] && values.device == "" {
		return "", cliValues{}, errors.New("empty flag")
	}
	return command, values, nil
}

func loadCLIService(ctx context.Context, path string) (cliDeviceService, config.Config, error) {
	loaded, err := config.Load(ctx, path, config.NewValidator())
	if err != nil {
		return nil, config.Config{}, errors.Join(errCLIConfig, err)
	}
	gid, err := groupID()
	if err != nil {
		return nil, config.Config{}, errors.Join(errCLIConfig, err)
	}
	if _, err := config.LoadSecrets(ctx, loaded, gid); err != nil {
		return nil, config.Config{}, errors.Join(errCLIConfig, err)
	}
	repository, err := devicestore.NewRepository(loaded.Devices.Directory, gid)
	if err != nil {
		return nil, config.Config{}, errors.Join(errCLIConfig, err)
	}
	if _, err := repository.Load(ctx); err != nil {
		return nil, config.Config{}, errors.Join(errCLIConfig, err)
	}
	service, err := devices.NewService(
		repository, devicestore.NewBundleWriter(), wallClock{}, rand.Reader,
		loaded.Public.SignalingURL, loaded.Public.BootstrapBypassIPs,
		loaded.Public.BootstrapBypassIPv6,
	)
	if err != nil {
		err = errors.Join(errCLIConfig, err)
	}
	return service, loaded, err
}

func groupID() (uint32, error) {
	group, err := user.LookupGroup("homelink")
	if err != nil {
		return 0, errors.New("homelink group is unavailable")
	}
	value, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil {
		return 0, errors.New("homelink group is invalid")
	}
	return uint32(value), nil
}

type listItem struct {
	DeviceID    string `json:"device_id"`
	DisplayName string `json:"display_name"`
	ClientIPv4  string `json:"client_ipv4"`
	ClientIPv6  string `json:"client_ipv6"`
	Enabled     bool   `json:"enabled"`
}

func makeListOutput(summaries []devices.DeviceSummary) []listItem {
	result := make([]listItem, 0, len(summaries))
	for _, item := range summaries {
		result = append(result, listItem{
			item.DeviceID, item.DisplayName, item.ClientIPv4.String(), item.ClientIPv6.String(), item.Enabled,
		})
	}
	return result
}

func verifyRuntime(ctx context.Context, loaded config.Config) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	gid, err := groupID()
	if err != nil {
		return err
	}
	if err := config.VerifyNetworkEnvironment(ctx, loaded, gid); err != nil {
		return err
	}
	forwarding, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil || strings.TrimSpace(string(forwarding)) != "1" {
		return errors.New("IPv4 forwarding is not enabled")
	}
	if err := verifyRenameNoReplace(ctx, loaded.Devices.Directory); err != nil {
		return err
	}
	return nil
}

func verifyRenameNoReplace(ctx context.Context, directory string) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	directoryFD, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.New("open device directory for RENAME_NOREPLACE verification")
	}
	probeErr := unix.Renameat2(
		directoryFD,
		".pairing.lock",
		directoryFD,
		".pairing.lock",
		unix.RENAME_NOREPLACE,
	)
	closeErr := unix.Close(directoryFD)
	if err := requireRenameNoReplace(probeErr); err != nil {
		return errors.Join(err, closeErr)
	}
	if closeErr != nil {
		return errors.New("close RENAME_NOREPLACE verification directory")
	}
	return context.Cause(ctx)
}

func requireRenameNoReplace(probeErr error) error {
	if errors.Is(probeErr, unix.EEXIST) {
		return nil
	}
	return errors.New("RENAME_NOREPLACE is unsupported")
}

func classifyCLIError(err error) (int, string, string) {
	var uncertain *devices.CommitUncertainError
	switch {
	case errors.As(err, &uncertain):
		return 5, "commit_uncertain", "commit durability is uncertain; do not reload; run verify-config"
	case errors.Is(err, devices.ErrInvalidRequest):
		return 2, "invalid_request", "request validation failed"
	case errors.Is(err, devices.ErrDeviceNotFound):
		return 4, "device_not_found", "device was not found"
	case errors.Is(err, devices.ErrOutputAlreadyExists):
		return 4, "output_already_exists", "pairing bundle output already exists"
	case errors.Is(err, devices.ErrAddressPoolExhausted):
		return 4, "address_pool_exhausted", "device address pool is exhausted"
	case errors.Is(err, devices.ErrStorageUnavailable), errors.Is(err, os.ErrPermission), errors.Is(err, os.ErrNotExist):
		return 3, "configuration_unavailable", "configuration or storage is unavailable"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return 3, "operation_unavailable", "operation could not complete"
	case errors.Is(err, errCLIConfig):
		return 3, "configuration_invalid", "configuration or runtime verification failed"
	default:
		return 1, "internal_error", "internal failure"
	}
}
func writeCLIError(output io.Writer, code, message string) {
	_, _ = io.WriteString(output, "homelinkctl: "+code+": "+message+"\n")
}

var errCLIConfig = errors.New("CLI configuration invalid")
