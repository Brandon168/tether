package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Wi-Fi mode: the iPhone is a client on a home network, and that network's router is the device. The
// server listens on the Wi-Fi address too (see hostBind), and everything it sends for the devices
// leaves over cellular. During an outage the Wi-Fi network's own way out is dead, and a socket left
// to iOS's routing would go back into the house, so a socket that can't be pinned to cellular fails.
// Upstream's bind-cellular branch (#61) pins to the default route's interface instead, which on
// Wi-Fi is Wi-Fi, the one place this must not go.

// cellularOnly is set by TetherWGSetCellularOnly. Read on every dial, so a change applies at once.
var cellularOnly atomic.Bool

// errNoCellular fails a dial in Wi-Fi mode when there's no cellular data interface.
var errNoCellular = errors.New("no cellular data interface, refusing to send over Wi-Fi")

// egressKeep is how long a found interface is used before it's looked up again, at the next dial.
// No timer: a dial after it looks again, so a cellular interface that comes or goes is seen within it.
const egressKeep = 2 * time.Second

// netInterface is what cellularInterface needs to know about an interface.
type netInterface struct {
	name  string
	index int
	up    bool
	addrs []netip.Addr
}

// cellularInterface picks the interface to send over in Wi-Fi mode: a cellular data interface
// (pdp_ip0, pdp_ip1, ...) that's up and has a usable address of the IP version, the lowest number
// first. iOS gives the internet to pdp_ip0. The others, when there are any, carry the carrier's
// MMS, voicemail or hotspot APNs, and only stand in when pdp_ip0 has no address.
func cellularInterface(ifs []netInterface, ipv6 bool) (netInterface, bool) {
	var found []netInterface
	for _, i := range ifs {
		if _, ok := cellularNumber(i.name); !ok || !i.up {
			continue
		}
		for _, a := range i.addrs {
			a = a.Unmap()
			if a.Is6() == ipv6 && a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() {
				found = append(found, i)
				break
			}
		}
	}
	if len(found) == 0 {
		return netInterface{}, false
	}
	sort.SliceStable(found, func(a, b int) bool {
		x, _ := cellularNumber(found[a].name)
		y, _ := cellularNumber(found[b].name)
		return x < y
	})
	return found[0], true
}

// cellularNumber is n in "pdp_ip<n>".
func cellularNumber(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, "pdp_ip")
	if !ok || rest == "" {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil && n >= 0
}

// egress finds the cellular interface for the dials, and says when it changes.
type egress struct {
	mu    sync.Mutex
	at    time.Time
	found [2]netInterface // IPv4 at 0, IPv6 at 1. An empty name for none
	// state is what Stats says: the IPv4 interface's name, or "none".
	state   atomic.Pointer[string]
	refused atomic.Uint64 // dials and UDP sockets failed for want of a cellular interface
	// list reads the interfaces. Tests set their own.
	list func() ([]netInterface, error)
}

var cellular = &egress{list: systemInterfaces}

func systemInterfaces() ([]netInterface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]netInterface, 0, len(ifs))
	for _, i := range ifs {
		if !strings.HasPrefix(i.Name, "pdp_ip") {
			continue // only these can be picked, so the others' addresses aren't read
		}
		n := netInterface{name: i.Name, index: i.Index, up: i.Flags&net.FlagUp != 0}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(p.IP); ok {
					n.addrs = append(n.addrs, ip.Unmap())
				}
			}
		}
		out = append(out, n)
	}
	return out, nil
}

// pick is the cellular interface for an IP version, looked up again after egressKeep.
func (e *egress) pick(ipv6 bool) (netInterface, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now := time.Now(); now.Sub(e.at) >= egressKeep {
		e.at = now
		ifs, err := e.list()
		if err != nil {
			ifs = nil
		}
		e.found[0], _ = cellularInterface(ifs, false)
		e.found[1], _ = cellularInterface(ifs, true)
		state := e.found[0].name
		if state == "" {
			state = "none"
		}
		if old := e.state.Swap(&state); old == nil || *old != state {
			log.Printf("tether: Wi-Fi mode traffic leaves on %s", state)
		}
	}
	v := 0
	if ipv6 {
		v = 1
	}
	return e.found[v], e.found[v].name != ""
}

// control pins a socket to the cellular interface before it connects or binds, for net.Dialer and
// net.ListenConfig. Outside Wi-Fi mode it leaves the socket alone. In it, a socket that can't be
// pinned fails, and the device gets a refused connection or a lost packet.
func (e *egress) control(network, _ string, c syscall.RawConn) error {
	if !cellularOnly.Load() {
		return nil
	}
	ipv6 := strings.HasSuffix(network, "6")
	i, ok := e.pick(ipv6)
	if !ok {
		e.refused.Add(1)
		return errNoCellular
	}
	var failed error
	if err := c.Control(func(fd uintptr) { failed = pinSocket(int(fd), ipv6, i.index) }); err != nil {
		failed = err
	}
	if failed != nil {
		e.refused.Add(1)
		return fmt.Errorf("pin to %s: %w", i.name, failed)
	}
	return nil
}

// egressState is the Stats field: empty outside Wi-Fi mode, else the interface or "none". It looks
// again after egressKeep, so the app sees cellular come and go also while nothing is dialed.
func (e *egress) egressState() string {
	if !cellularOnly.Load() {
		return ""
	}
	e.pick(false)
	return *e.state.Load()
}
