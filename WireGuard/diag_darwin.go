//go:build darwin

package main

/*
#include <TargetConditionals.h>
#include <mach/mach.h>
#include <os/proc.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread/qos.h>

// The footprint iOS ends an extension on, and its peak, in bytes. 0 when unknown.
static void footprint(uint64_t *now, uint64_t *peak) {
	task_vm_info_data_t info;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	*now = 0;
	*peak = 0;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) != KERN_SUCCESS) return;
	*now = info.phys_footprint;
	if (count >= TASK_VM_INFO_REV2_COUNT) *peak = info.ledger_phys_footprint_peak;
}

// iOS only: the macOS SDK marks os_proc_available_memory unavailable.
static uint64_t available(void) {
#if TARGET_OS_IPHONE
	if (__builtin_available(iOS 13.0, *)) return os_proc_available_memory();
#endif
	return 0;
}

// 1 when iOS has put the process in the background band, which also throttles its sockets.
static int darwinBG(void) {
	return getpriority(PRIO_DARWIN_PROCESS, getpid()) == PRIO_DARWIN_BG;
}

// The thread this runs on: its QoS class, and 1 when it's in the background band.
static unsigned int threadQoS(void) { return qos_class_self(); }
static int threadBG(void) { return getpriority(PRIO_DARWIN_THREAD, 0) == PRIO_DARWIN_BG; }

static int openFiles(int limit) {
	int n = 0;
	for (int fd = 0; fd < limit; fd++) {
		if (fcntl(fd, F_GETFD) != -1) n++;
	}
	return n;
}
*/
import "C"

import (
	"fmt"
	"syscall"
)

// processDiag is what iOS sees of the process: what it ends an extension on (memory), and what
// slows its sockets (the background band). FDs counts open descriptors, of FDLimit.
type processDiag struct {
	FootprintMB     float64 `json:"footprintMB"`
	FootprintPeakMB float64 `json:"footprintPeakMB"`
	AvailableMB     float64 `json:"availableMB"` // before iOS ends the process
	DarwinBG        bool    `json:"darwinBG"`
	// A Go thread's QoS class (0x21 user interactive ... 0x09 background) and background band.
	ThreadQoS string `json:"threadQoS"`
	ThreadBG  bool   `json:"threadBG"`
	FDs       int    `json:"fds"`
	FDLimit   int    `json:"fdLimit"`
}

func readProcess() processDiag {
	var now, peak C.uint64_t
	C.footprint(&now, &peak)
	p := processDiag{FootprintMB: mb(uint64(now)), FootprintPeakMB: mb(uint64(peak)), AvailableMB: mb(uint64(C.available())),
		DarwinBG: C.darwinBG() == 1, ThreadQoS: fmt.Sprintf("%#x", uint(C.threadQoS())), ThreadBG: C.threadBG() == 1}
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil {
		p.FDLimit = int(min(lim.Cur, 1<<14))
		p.FDs = int(C.openFiles(C.int(p.FDLimit)))
	}
	return p
}
