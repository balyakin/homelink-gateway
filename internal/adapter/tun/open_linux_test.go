//go:build linux

package tun

import (
	"net"
	"testing"
)

func TestVerifyInterfaceNameAndMTU(t *testing.T) {
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("loopback interface is unavailable")
	}
	if err := VerifyInterface(loopback.Name, loopback.MTU); err != nil {
		t.Fatalf("VerifyInterface(valid) error = %v", err)
	}
	if err := VerifyInterface(loopback.Name, loopback.MTU+1); err == nil {
		t.Fatal("wrong MTU accepted")
	}
}
