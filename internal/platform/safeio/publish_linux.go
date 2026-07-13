//go:build linux

package safeio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"golang.org/x/sys/unix"
)

func writeFilePlatform(
	ctx context.Context,
	stagingDirectory string,
	targetDirectory string,
	stagingName string,
	targetName string,
	data []byte,
	mode fs.FileMode,
	uid int,
	gid int,
	exclusive bool,
) (state CommitState, returnErr error) {
	stagingDirectoryFD, err := openDirectory(stagingDirectory)
	if err != nil {
		return CommitNotPublished, fmt.Errorf("open staging directory: %w", err)
	}
	defer func() {
		if closeErr := unix.Close(stagingDirectoryFD); closeErr != nil {
			if state != CommitNotPublished {
				state = CommitUncertain
				returnErr = errors.Join(returnErr, ErrCommitUncertain)
			}
			returnErr = errors.Join(returnErr, closeErr)
		}
	}()
	targetDirectoryFD, err := openDirectory(targetDirectory)
	if err != nil {
		return CommitNotPublished, fmt.Errorf("open target directory: %w", err)
	}
	defer func() {
		if closeErr := unix.Close(targetDirectoryFD); closeErr != nil {
			if state != CommitNotPublished {
				state = CommitUncertain
				returnErr = errors.Join(returnErr, ErrCommitUncertain)
			}
			returnErr = errors.Join(returnErr, closeErr)
		}
	}()
	var stagingMetadata, targetMetadata unix.Stat_t
	stagingStatErr := unix.Fstat(stagingDirectoryFD, &stagingMetadata)
	targetStatErr := unix.Fstat(targetDirectoryFD, &targetMetadata)
	if stagingStatErr != nil || targetStatErr != nil || stagingMetadata.Dev != targetMetadata.Dev {
		return CommitNotPublished, errors.Join(
			errors.New("staging and target directories must be on the same filesystem"),
			stagingStatErr,
			targetStatErr,
		)
	}
	fileDescriptor, err := unix.Openat(
		stagingDirectoryFD,
		stagingName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC,
		uint32(mode.Perm()),
	)
	if err != nil {
		return CommitNotPublished, fmt.Errorf("create staging file: %w", err)
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			returnErr = errors.Join(returnErr, unix.Unlinkat(stagingDirectoryFD, stagingName, 0))
		}
	}()
	if err := unix.Fchown(fileDescriptor, uid, gid); err != nil {
		return CommitNotPublished, errors.Join(fmt.Errorf("set staging owner: %w", err), unix.Close(fileDescriptor))
	}
	if err := unix.Fchmod(fileDescriptor, uint32(mode.Perm())); err != nil {
		return CommitNotPublished, errors.Join(fmt.Errorf("set staging mode: %w", err), unix.Close(fileDescriptor))
	}
	if err := writeFull(fileDescriptor, data); err != nil {
		return CommitNotPublished, errors.Join(err, unix.Close(fileDescriptor))
	}
	if err := unix.Fsync(fileDescriptor); err != nil {
		return CommitNotPublished, errors.Join(fmt.Errorf("sync staging file: %w", err), unix.Close(fileDescriptor))
	}
	if err := unix.Close(fileDescriptor); err != nil {
		return CommitNotPublished, fmt.Errorf("close staging file: %w", err)
	}
	state, err = publishStaged(ctx, stagingDirectoryFD, targetDirectoryFD, stagingName, targetName, exclusive)
	if state != CommitNotPublished {
		cleanupStaging = false
	}
	return state, err
}

func publishStaged(
	ctx context.Context,
	stagingDirectoryFD int,
	targetDirectoryFD int,
	stagingName string,
	targetName string,
	exclusive bool,
) (CommitState, error) {
	if err := context.Cause(ctx); err != nil {
		return CommitNotPublished, err
	}
	if err := validateBaseName(stagingName); err != nil {
		return CommitNotPublished, fmt.Errorf("validate staging name: %w", err)
	}
	if err := validateBaseName(targetName); err != nil {
		return CommitNotPublished, fmt.Errorf("validate target name: %w", err)
	}
	var renameErr error
	if exclusive {
		renameErr = unix.Renameat2(stagingDirectoryFD, stagingName, targetDirectoryFD, targetName, unix.RENAME_NOREPLACE)
	} else {
		renameErr = unix.Renameat(stagingDirectoryFD, stagingName, targetDirectoryFD, targetName)
	}
	if renameErr != nil {
		return CommitNotPublished, fmt.Errorf("publish staged file: %w", renameErr)
	}
	targetSyncErr := unix.Fsync(targetDirectoryFD)
	var stagingSyncErr error
	if stagingDirectoryFD != targetDirectoryFD {
		stagingSyncErr = unix.Fsync(stagingDirectoryFD)
	}
	if syncErr := errors.Join(targetSyncErr, stagingSyncErr); syncErr != nil {
		return CommitUncertain, errors.Join(ErrCommitUncertain, fmt.Errorf("sync published directories: %w", syncErr))
	}
	return CommitDurable, nil
}

func removePlatform(directory, name string) (CommitState, error) {
	directoryFD, err := openDirectory(directory)
	if err != nil {
		return CommitNotPublished, fmt.Errorf("open removal directory: %w", err)
	}
	if err := unix.Unlinkat(directoryFD, name, 0); err != nil {
		return CommitNotPublished, errors.Join(fmt.Errorf("remove file: %w", err), unix.Close(directoryFD))
	}
	syncErr := unix.Fsync(directoryFD)
	closeErr := unix.Close(directoryFD)
	if syncErr != nil || closeErr != nil {
		return CommitUncertain, errors.Join(ErrCommitUncertain, syncErr, closeErr)
	}
	return CommitDurable, nil
}

func openDirectory(path string) (int, error) {
	return unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
}

func writeFull(fileDescriptor int, data []byte) error {
	for len(data) > 0 {
		written, err := unix.Write(fileDescriptor, data)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("write staging file: %w", err)
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}
