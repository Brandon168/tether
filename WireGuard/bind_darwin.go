//go:build darwin

package main

/*
#include <pthread.h>
#include <pthread/qos.h>

static int boostThread(void) {
	return pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
}
*/
import "C"

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// boostThreads holds a goroutine on each of a few threads at once, so each lands on its own thread,
// and raises that thread. A thread keeps its priority when it goes back to the pool.
func boostThreads() int {
	var raised atomic.Int32
	var done sync.WaitGroup
	hold := make(chan struct{})
	for range runtime.GOMAXPROCS(0)*2 + 2 {
		done.Add(1)
		go func() {
			defer done.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			if C.boostThread() == 0 {
				raised.Add(1)
			}
			<-hold
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(hold)
	done.Wait()
	return int(raised.Load())
}

// boundToInterface ties a socket to the interface that has host, before it binds.
func boundToInterface(host netip.Addr) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		index, err := interfaceWith(host)
		if err != nil {
			return err
		}
		var failed error
		if err := c.Control(func(fd uintptr) {
			failed = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, index)
		}); err != nil {
			return err
		}
		return failed
	}
}

func interfaceWith(host netip.Addr) (int, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, i := range interfaces {
		addresses, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addresses {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == host {
					return i.Index, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("no interface has %v", host)
}

// pinSocket ties the socket fd to the interface index for all it sends, see egress.control.
func pinSocket(fd int, ipv6 bool, index int) error {
	if ipv6 {
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, index)
	}
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, index)
}
