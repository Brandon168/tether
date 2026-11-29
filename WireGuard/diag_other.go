//go:build !darwin

package main

import "os"

// processDiag is for iOS. Elsewhere, so the tests build, it counts open descriptors only.
type processDiag struct {
	FDs int `json:"fds"`
}

func readProcess() processDiag {
	fds, _ := os.ReadDir("/proc/self/fd")
	return processDiag{FDs: len(fds)}
}
