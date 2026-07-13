package config

import (
	"context"
	"errors"
)

const networkEnvironmentPath = "/etc/homelink/network.env"

// VerifyNetworkEnvironment securely checks the exact root-owned network bridge file.
func VerifyNetworkEnvironment(ctx context.Context, value Config, homelinkGID uint32) error {
	return verifyNetworkEnvironmentOwned(ctx, value, networkEnvironmentPath, 0, homelinkGID)
}

func verifyNetworkEnvironmentOwned(
	ctx context.Context,
	value Config,
	path string,
	uid, gid uint32,
) error {
	data, err := readOwnedFile(ctx, path, uid, gid, 0o640, 1, 256)
	if err != nil {
		return errors.New("network environment is unavailable")
	}
	want := "TUN_NAME=" + value.Network.TUNName + "\nWAN_IF=" + value.Network.WAN + "\n"
	if string(data) != want {
		return errors.New("network environment does not match config")
	}
	return nil
}
