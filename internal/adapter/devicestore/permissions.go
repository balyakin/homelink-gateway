package devicestore

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func validateFileInfo(info fs.FileInfo, mode fs.FileMode, uid, gid uint32) error {
	permissionBits := os.FileMode(os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	if !info.Mode().IsRegular() || info.Mode()&permissionBits != mode || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("entry is not an exact-mode regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid || stat.Gid != gid {
		return errors.New("entry owner or group does not match")
	}
	return nil
}

func validateDirectoryInfo(info fs.FileInfo, mode fs.FileMode, uid, gid uint32) error {
	permissionBits := os.FileMode(os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	if !info.IsDir() || info.Mode()&permissionBits != mode || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("entry is not an exact-mode directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uid || stat.Gid != gid {
		return fmt.Errorf("directory owner or group does not match")
	}
	return nil
}
