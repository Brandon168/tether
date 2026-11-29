//go:build !darwin

package main

import (
	"net/netip"
	"syscall"
)

// boundToInterface is for iOS. Elsewhere, so the tests build, a socket stays as it is.
func boundToInterface(netip.Addr) func(network, address string, c syscall.RawConn) error {
	return nil
}

// boostThreads is for iOS too.
func boostThreads() int { return 0 }
