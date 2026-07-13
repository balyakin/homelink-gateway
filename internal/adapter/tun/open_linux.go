//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// VerifyInterface confirms the persistent interface selected by configuration has the expected MTU.
func VerifyInterface(name string, expectedMTU int) error {
	current, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("inspect TUN interface %q: %w", name, err)
	}
	if current.Name != name || current.MTU != expectedMTU {
		return errors.New("TUN interface does not match configured name and MTU")
	}
	return nil
}

// Open attaches the existing named TUN with exact IFF_TUN|IFF_NO_PI flags.
func Open(name string) (openedFile *os.File, returnErr error) {
	fileDescriptor, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	closeDescriptor := true
	defer func() {
		if closeDescriptor {
			if closeErr := unix.Close(fileDescriptor); closeErr != nil {
				returnErr = errors.Join(returnErr, fmt.Errorf("close TUN descriptor: %w", closeErr))
			}
		}
	}()
	if err := unix.SetNonblock(fileDescriptor, true); err != nil {
		return nil, fmt.Errorf("set TUN nonblocking mode: %w", err)
	}
	request, err := unix.NewIfreq(name)
	if err != nil {
		return nil, fmt.Errorf("create ifreq for %q: %w", name, err)
	}
	request.SetUint16(uint16(unix.IFF_TUN | unix.IFF_NO_PI))
	if err := unix.IoctlIfreq(fileDescriptor, unix.TUNSETIFF, request); err != nil {
		return nil, fmt.Errorf("attach TUN %q: %w", name, err)
	}
	file := os.NewFile(uintptr(fileDescriptor), "/dev/net/tun:"+name)
	if file == nil {
		return nil, errors.New("wrap TUN file descriptor")
	}
	closeDescriptor = false
	return file, nil
}
