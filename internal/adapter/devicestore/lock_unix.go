//go:build linux

package devicestore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

type fileLock struct{ descriptor int }

func acquireFileLock(ctx context.Context, directory string, uid, gid uint32, exclusive bool) (*fileLock, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("device lock context deadline is required")
	}
	directoryFD, err := unix.Openat2(unix.AT_FDCWD, directory, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open devices directory for locking: %w", err)
	}
	openFlags := unix.O_RDONLY
	if exclusive {
		openFlags = unix.O_RDWR
	}
	descriptor, err := unix.Openat(directoryFD, ".pairing.lock", openFlags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	directoryCloseErr := unix.Close(directoryFD)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open device lock: %w", err), directoryCloseErr)
	}
	if directoryCloseErr != nil {
		return nil, errors.Join(fmt.Errorf("close devices directory: %w", directoryCloseErr), unix.Close(descriptor))
	}
	var metadata unix.Stat_t
	if err := unix.Fstat(descriptor, &metadata); err != nil {
		return nil, errors.Join(fmt.Errorf("inspect device lock: %w", err), unix.Close(descriptor))
	}
	if metadata.Mode&unix.S_IFMT != unix.S_IFREG || metadata.Mode&0o7777 != 0o640 ||
		metadata.Uid != uid || metadata.Gid != gid || metadata.Size != 0 {
		return nil, errors.Join(errors.New("invalid .pairing.lock metadata"), unix.Close(descriptor))
	}
	operation := unix.LOCK_SH | unix.LOCK_NB
	if exclusive {
		operation = unix.LOCK_EX | unix.LOCK_NB
	}
	for {
		if err := unix.Flock(descriptor, operation); err == nil {
			return &fileLock{descriptor: descriptor}, nil
		} else if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			closeErr := unix.Close(descriptor)
			return nil, errors.Join(fmt.Errorf("lock device repository: %w", err), closeErr)
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil, errors.Join(context.Cause(ctx), unix.Close(descriptor))
		case <-timer.C:
		}
	}
}

func (lock *fileLock) release() error {
	return errors.Join(unix.Flock(lock.descriptor, unix.LOCK_UN), unix.Close(lock.descriptor))
}
