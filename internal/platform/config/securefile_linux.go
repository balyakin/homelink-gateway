//go:build linux

package config

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func readOwnedFile(
	ctx context.Context,
	path string,
	uid uint32,
	gid uint32,
	mode uint32,
	minimum int64,
	maximum int64,
) (data []byte, returnErr error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." {
		return nil, errors.New("secure file path is invalid")
	}
	directoryFD, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(path), &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, errors.New("open secure parent directory")
	}
	descriptor, err := unix.Openat(
		directoryFD,
		filepath.Base(path),
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		0,
	)
	directoryCloseErr := unix.Close(directoryFD)
	if err != nil || directoryCloseErr != nil {
		if err == nil {
			err = unix.Close(descriptor)
		}
		return nil, errors.Join(errors.New("open secure file"), err, directoryCloseErr)
	}
	var metadata unix.Stat_t
	if err := unix.Fstat(descriptor, &metadata); err != nil ||
		metadata.Mode&unix.S_IFMT != unix.S_IFREG || metadata.Mode&0o7777 != mode ||
		metadata.Uid != uid || metadata.Gid != gid || metadata.Size < minimum || metadata.Size > maximum {
		return nil, errors.Join(errors.New("secure file metadata is invalid"), unix.Close(descriptor))
	}
	file := os.NewFile(uintptr(descriptor), filepath.Base(path))
	if file == nil {
		return nil, errors.Join(errors.New("wrap secure file"), unix.Close(descriptor))
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	data, err = io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(data)) < minimum || int64(len(data)) > maximum {
		return nil, errors.Join(errors.New("read secure file"), err)
	}
	return data, nil
}
