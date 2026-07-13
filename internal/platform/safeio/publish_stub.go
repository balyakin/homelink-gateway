//go:build !linux

package safeio

import (
	"context"
	"errors"
	"io/fs"
)

var errUnsupportedPlatform = errors.New("safe file publication is supported only on Linux")

func writeFilePlatform(
	context.Context,
	string,
	string,
	string,
	string,
	[]byte,
	fs.FileMode,
	int,
	int,
	bool,
) (CommitState, error) {
	return CommitNotPublished, errUnsupportedPlatform
}

func removePlatform(string, string) (CommitState, error) {
	return CommitNotPublished, errUnsupportedPlatform
}
