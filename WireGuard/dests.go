package main

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// destWindow is how far back Stats.Destinations looks, in minutes (patch 0032).
const destWindow = 3

// destinations remembers which remote addresses the devices opened TCP connections to or sent UDP
// to, a minute at a time, so the app can tell a house on Tether (dozens of hosts a minute) from a
// speed test or a gateway monitor (one or two hosts, however many bytes). Pings don't count.
type destinations struct {
	// last is the minute and IPv4 address saw noted last, so a stream of packets to one host
	// doesn't take the lock for each.
	last    atomic.Uint64
	mu      sync.Mutex
	minutes [destWindow]int64
	seen    [destWindow]map[netip.Addr]struct{}
}

func (d *destinations) saw(dst netip.Addr, now time.Time) {
	if !forwardable(dst) {
		return
	}
	m := now.Unix() / 60
	if dst.Is4() {
		b := dst.As4()
		key := uint64(m)<<32 | uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
		if d.last.Swap(key) == key {
			return
		}
	}
	i := int(m % destWindow)
	d.mu.Lock()
	if d.minutes[i] != m || d.seen[i] == nil {
		d.minutes[i] = m
		d.seen[i] = map[netip.Addr]struct{}{}
	}
	d.seen[i][dst] = struct{}{}
	d.mu.Unlock()
}

// count is how many distinct addresses were seen this minute and the destWindow-1 before it.
func (d *destinations) count(now time.Time) int {
	m := now.Unix() / 60
	d.mu.Lock()
	defer d.mu.Unlock()
	all := map[netip.Addr]struct{}{}
	for i, set := range d.seen {
		if m-d.minutes[i] >= destWindow || m < d.minutes[i] {
			continue
		}
		for a := range set {
			all[a] = struct{}{}
		}
	}
	return len(all)
}
