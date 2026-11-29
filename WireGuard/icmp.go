package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Ping (patch 0015): a device's echo request goes out from the iPhone as a real one, and the real
// reply comes back, so a router's gateway monitor (dpinger on OPNsense) sees whether Tether and the
// cellular link work. Adapted from upstream's icmp.go, which this tree predates.
//
// iOS lets an app ping without privileges, through a datagram ICMP socket. Darwin keeps the
// identifier the app chose and hands such a socket every echo reply, so one socket serves every
// device: each request goes out with an identifier of its own, the reply is matched by it, and the
// device gets its own identifier and sequence back. In Wi-Fi mode the socket is pinned to cellular
// like the TCP and UDP sockets, and a request is dropped while there's no cellular interface. IPv4
// only, like the UDP side. A ping to serverAddr is answered here, since nothing has that address.
//
// No timers: a request waits in the table until its reply, or until a later request finds it older
// than pingWait. The socket is opened at the first request, and again at a request after iOS
// closed it, at most once a second.

const (
	// pingWait is how long a reply is waited for. ping itself gives up on one sooner.
	pingWait = 10 * time.Second
	// maxPings caps a device's requests waiting for a reply. ping and dpinger send one a second or
	// so, so only a flood reaches it, and the device's next ones are dropped until replies come.
	maxPings = 64
	// maxEcho is the biggest echo request, header included, that goes out.
	maxEcho = 8192
	// pingWriteWait is how long a send may wait on the socket before it counts as failed.
	pingWriteWait = time.Second
	// pingFailures is how many sends in a row may fail before the socket is opened again.
	pingFailures = 3
	// pingSilence is how long a socket may send without any reply before it's opened again, when
	// at least pingUnanswered requests went out meanwhile.
	pingSilence    = 2 * pingWait
	pingUnanswered = 5
	// probeWait is how long a reachability probe may take, see probePing. dpinger counts a later
	// reply as lost anyway.
	probeWait = 5 * time.Second
	// maxProbes caps the probes running at once, for all devices.
	maxProbes = 32
)

// Probe fallback (patch 0025). In the VPN extension the ping socket gets no echo reply at all,
// measured on an iPhone: 704 requests out, 0 replies, while the same code in the app gets every
// one. The code and the socket are the same in both, and the extension's connected TCP sockets on
// the same cellular interface work, so iOS doesn't deliver ICMP to an unconnected socket of a
// packet tunnel provider. A router's gateway monitor that only pings would then mark Tether down
// for good. So while real replies don't come, each request is also answered by a TCP connection
// to the destination's port 443 over the same cellular path: a reply with the handshake's real
// latency when the host answers (a refused port answers too), nothing when it doesn't. A real
// reply, when one comes, wins: each request is answered once, by whichever is first.

// serverAddr is the server's side of the tunnel, the first address in tunnelNet. No device gets it.
var serverAddr = netip.MustParseAddr("10.7.0.1")

type echoRequest struct {
	src, dst netip.Addr
	m        header.ICMPv4
}

type waitingPing struct {
	device netip.Addr // where the request came from: a device's tunnel address or a router's client
	owner  netip.Addr // whose it is, see Server.owner
	dst    netip.Addr
	id     uint16 // the device's own identifier
	at     time.Time
}

type pinger struct {
	once  sync.Once
	queue chan echoRequest
	// conn, pinned and opened belong to sendPings. conn is nil until opened, and after iOS closed it.
	conn   *net.UDPConn
	pinned int        // the interface conn is pinned to, 0 for none
	bound  netip.Addr // the address conn is bound to, invalid for any
	opened time.Time
	// dead says the receiver of conn stopped, so sendPings opens a new one.
	dead    chan struct{}
	readers sync.WaitGroup
	// failed counts conn's sends that failed in a row. answered is when conn last got a reply, or
	// was opened, in UnixNano, and unanswered counts the requests it sent since. See sendPing.
	failed     int
	answered   atomic.Int64
	unanswered atomic.Int32
	// realAt is when any socket last got a real echo reply, 0 for never, and realMissed counts the
	// requests sent since. Unlike answered they survive a reopen. See probing.
	realAt     atomic.Int64
	realMissed atomic.Int32
	probes     chan struct{} // the running probes, at most maxProbes
	// running is sendPings, for closePings to wait for.
	running sync.WaitGroup

	mu      sync.Mutex
	next    uint16
	waiting map[uint16]waitingPing // by the identifier the request went out with
	of      map[netip.Addr]int     // requests waiting, by owner
}

// handlePing takes a device's echo request from gVisor. It runs on wireguard-go's receive
// goroutine, so it never blocks: the request waits for sendPings, or is dropped when too many do.
// gVisor doesn't answer these itself: in promiscuous mode the destination is a temporary address.
func (s *Server) handlePing(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if pkt.NetworkProtocolNumber != header.IPv4ProtocolNumber {
		return false
	}
	v := stack.PayloadSince(pkt.TransportHeader())
	defer v.Release()
	m := header.ICMPv4(v.AsSlice())
	if len(m) < header.ICMPv4MinimumSize || m.Type() != header.ICMPv4Echo {
		return false
	}
	if m.Code() != 0 || len(m) > maxEcho {
		return true
	}
	src, dst := netip.AddrFrom4(id.RemoteAddress.As4()), netip.AddrFrom4(id.LocalAddress.As4())
	if dst == serverAddr {
		s.answerPing(src, dst, m)
		return true
	}
	if !forwardable(dst) {
		return true
	}
	s.pings.once.Do(s.startPinging)
	select {
	case s.pings.queue <- echoRequest{src, dst, append(header.ICMPv4(nil), m...)}:
	default:
	}
	return true
}

// answerPing replies to an echo request for serverAddr itself. Nothing leaves the iPhone.
func (s *Server) answerPing(src, dst netip.Addr, m header.ICMPv4) {
	packets := echoReply(dst, src, m.Ident(), m.Sequence(), m.Payload(), s.nextID())
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && s.ownerLocked(src).IsValid() {
		for _, p := range packets {
			s.tun.inject(p)
		}
	}
}

func (s *Server) startPinging() {
	s.pings.queue = make(chan echoRequest, 256)
	s.pings.probes = make(chan struct{}, maxProbes)
	s.pings.waiting = map[uint16]waitingPing{}
	s.pings.of = map[netip.Addr]int{}
	s.pings.running.Add(1)
	go func() { defer s.pings.running.Done(); s.sendPings() }()
}

// closePings waits for sendPings, which ends with the server's context and closes the socket. For
// Close, once the tunnel stopped delivering, so no ping starts after it.
func (s *Server) closePings() {
	s.pings.once.Do(func() {})
	s.pings.running.Wait()
}

// sendPings sends the queued requests until Close, and owns the socket.
func (s *Server) sendPings() {
	defer func() {
		if s.pings.conn != nil {
			s.pings.conn.Close()
		}
		s.pings.readers.Wait()
	}()
	for {
		select {
		case p := <-s.pings.queue:
			s.sendPing(p)
		case <-s.pings.dead:
			s.pings.conn.Close()
			s.pings.conn, s.pings.dead = nil, nil
		case <-s.ctx.Done():
			return
		}
	}
}

func (s *Server) sendPing(p echoRequest) {
	owner := s.owner(p.src)
	if !owner.IsValid() {
		return
	}
	// Where it leaves: nothing pinned outside Wi-Fi mode, cellular in it, or not at all.
	index := 0
	var local netip.Addr
	if cellularOnly.Load() {
		i, ok := cellular.pick(false)
		if !ok {
			cellular.refused.Add(1)
			return
		}
		index = i.index
		if current.boundInterface {
			// In the extension the socket also binds to the cellular address (patch 0025), in case
			// iOS delivers replies to a bound socket where it doesn't to one on any address.
			local = firstIPv4(i.addrs)
		}
	}
	if !s.openPingsOn(local) {
		return
	}
	if s.pings.conn != nil && s.pings.bound.IsValid() && s.pings.bound != local {
		s.reopenPings("the cellular address changed")
		if !s.openPingsOn(local) {
			return
		}
	}
	if index != s.pings.pinned {
		var failed error
		if err := rawControl(s.pings.conn, func(fd int) { failed = pinSocket(fd, false, index) }); err != nil {
			failed = err
		}
		if failed != nil {
			log.Printf("tether: ping socket can't be pinned: %v", failed)
			cellular.refused.Add(1)
			s.reopenPings(fmt.Sprintf("can't pin: %v", failed))
			return
		}
		s.pings.pinned = index
	}
	id, ok := s.pings.add(waitingPing{device: p.src, owner: owner, dst: p.dst, id: p.m.Ident(), at: time.Now()}, maxPings)
	if !ok {
		return
	}
	// A send that can't go fails after pingWriteWait instead of holding every later request.
	s.pings.conn.SetWriteDeadline(time.Now().Add(pingWriteWait))
	probe := s.probing()
	s.pings.realMissed.Add(1)
	if probe {
		s.probePing(p, id)
	}
	if _, err := s.pings.conn.WriteToUDPAddrPort(echoRequestBytes(id, p.m.Sequence(), p.m.Payload()), netip.AddrPortFrom(p.dst, 0)); err != nil {
		if !probe {
			s.pings.take(id, p.dst, time.Now())
		}
		diag.pingWriteFailed.Add(1)
		note(&diag.lastPingError, err)
		if s.pings.failed++; s.pings.failed >= pingFailures {
			s.reopenPings(fmt.Sprintf("%d sends failed in a row: %v", s.pings.failed, err))
		}
		return
	}
	s.pings.failed = 0
	diag.pingSent.Add(1)
	s.count(true, len(p.m.Payload()))
	// Sends that go out but never get an answer, from any host, mean a socket iOS no longer
	// delivers for, and nothing else would ever replace it.
	if s.pings.unanswered.Add(1) >= pingUnanswered && time.Since(time.Unix(0, s.pings.answered.Load())) > pingSilence {
		s.reopenPings(fmt.Sprintf("no reply in %v to %d requests", pingSilence, s.pings.unanswered.Load()))
	}
}

// reopenPings drops the socket, so the next request opens a new one (patch 0024). The cellular
// interface can leave a long-lived socket failing every send (ENOBUFS) or answered by nothing,
// and before this the ping socket was replaced only when its read failed, so a router's gateway
// monitor saw 100% loss until sharing restarted. Runs on sendPings' goroutine, which owns conn.
func (s *Server) reopenPings(reason string) {
	if s.pings.conn == nil {
		return
	}
	log.Printf("tether: ping socket opened again: %s", reason)
	diag.pingReopened.Add(1)
	diag.lastPingReopen.Store(&event{Text: reason, At: time.Now()})
	s.pings.conn.Close() // ends its receiver, whose dead channel nobody waits for any more
	s.pings.conn, s.pings.dead = nil, nil
}

// openPingsOn opens the socket when there's none, at most once a second, bound to local or to any
// address when local is invalid. False when there's none.
func (s *Server) openPingsOn(local netip.Addr) bool {
	if s.pings.conn != nil {
		return true
	}
	if time.Since(s.pings.opened) < time.Second {
		return false
	}
	s.pings.opened = time.Now()
	conn, err := openPingSocket(local)
	if err != nil && local.IsValid() {
		log.Printf("tether: ping on %v: %v", local, err)
		local = netip.Addr{}
		conn, err = openPingSocket(local)
	}
	if err != nil {
		log.Printf("tether: ping: %v", err)
		return false
	}
	s.pings.bound = local
	dead := make(chan struct{})
	s.pings.conn, s.pings.pinned, s.pings.dead = conn, 0, dead
	s.pings.failed = 0
	s.pings.answered.Store(time.Now().UnixNano())
	s.pings.unanswered.Store(0)
	s.pings.readers.Add(1)
	go func() {
		defer s.pings.readers.Done()
		s.receivePings(conn)
		close(dead)
	}()
	return true
}

// receivePings hands each reply to the device whose request it answers, until conn fails or closes.
func (s *Server) receivePings(conn *net.UDPConn) {
	buf := datagramBuffer() // see udp.go
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		diag.pingReads.Add(1)
		m := header.ICMPv4(buf[:n])
		if len(m) < header.ICMPv4MinimumSize || m.Type() != header.ICMPv4EchoReply {
			diag.lastPingRead.Store(&event{Text: fmt.Sprintf("%d bytes from %v, not an echo reply (first byte %#x)", n, from.Addr(), buf[0]), At: time.Now()})
			continue
		}
		// A real reply, matched or not: the socket hears, so the probes can stop.
		s.pings.realAt.Store(time.Now().UnixNano())
		s.pings.realMissed.Store(0)
		w, ok := s.pings.take(m.Ident(), from.Addr().Unmap(), time.Now())
		if !ok {
			diag.lastPingRead.Store(&event{Text: fmt.Sprintf("echo reply id %d from %v, nothing waiting", m.Ident(), from.Addr()), At: time.Now()})
			continue // another app's, one that waited too long, or one a probe answered
		}
		diag.pingReplies.Add(1)
		s.pings.answered.Store(time.Now().UnixNano())
		s.pings.unanswered.Store(0)
		s.count(false, len(m.Payload()))
		s.replyToDevice(w, m.Sequence(), m.Payload())
	}
}

// replyToDevice hands the device its echo reply.
func (s *Server) replyToDevice(w waitingPing, seq uint16, payload []byte) {
	packets := echoReply(w.dst, w.device, w.id, seq, payload, s.nextID())
	s.mu.Lock()
	defer s.mu.Unlock()
	// A reply whose owner went since, a removed device or a router that lost the role, is dropped.
	if !s.closed && s.ownerLocked(w.device) == w.owner {
		for _, p := range packets {
			s.tun.inject(p)
		}
	}
}

// probing says real replies aren't coming: pingUnanswered requests went out since the last one,
// which is over pingSilence ago or never was.
func (s *Server) probing() bool {
	at := s.pings.realAt.Load()
	return s.pings.realMissed.Load() >= pingUnanswered && (at == 0 || time.Since(time.Unix(0, at)) > pingSilence)
}

// probePing answers the request that went out as id with a TCP connection to its destination,
// see the probe fallback above. The connection closes as soon as it's made.
func (s *Server) probePing(p echoRequest, id uint16) {
	select {
	case s.pings.probes <- struct{}{}:
	default:
		return // too many running: this one gets the real reply or none
	}
	diag.probeSent.Add(1)
	s.pings.running.Add(1)
	go func() {
		defer func() { <-s.pings.probes; s.pings.running.Done() }()
		ctx, cancel := context.WithTimeout(s.ctx, probeWait)
		defer cancel()
		c, err := s.dial(ctx, "tcp4", netip.AddrPortFrom(p.dst, 443).String())
		if err == nil {
			c.Close()
		} else if !errors.Is(err, syscall.ECONNREFUSED) {
			diag.probeFailed.Add(1)
			note(&diag.lastProbeError, err)
			return // unreachable, or no answer in time: no reply, like a lost ping
		}
		w, ok := s.pings.take(id, p.dst, time.Now())
		if !ok {
			return // a real reply came first, or it waited too long
		}
		diag.probeReplies.Add(1)
		s.replyToDevice(w, p.m.Sequence(), p.m.Payload())
	}()
}

func firstIPv4(addrs []netip.Addr) netip.Addr {
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() {
			return a
		}
	}
	return netip.Addr{}
}

// openPingSocket is listenPing. Tests swap it, since Linux CI can't open ICMP sockets.
var openPingSocket = listenPing

// listenPing opens a datagram ICMP socket, which needs no privileges on Darwin.
func listenPing(local netip.Addr) (*net.UDPConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		// IP_STRIPHDR: reads return the ICMP message without its IPv4 header, as on Linux.
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, 0x17, 1); err != nil {
			syscall.Close(fd)
			return nil, os.NewSyscallError("setsockopt", err)
		}
	}
	var sa syscall.SockaddrInet4
	if local.IsValid() {
		sa.Addr = local.As4()
	}
	if err := syscall.Bind(fd, &sa); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	f := os.NewFile(uintptr(fd), "ping")
	defer f.Close()
	c, err := net.FilePacketConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := c.(*net.UDPConn)
	if !ok {
		c.Close()
		return nil, os.ErrInvalid
	}
	return u, nil
}

func rawControl(c *net.UDPConn, f func(fd int)) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return raw.Control(func(fd uintptr) { f(int(fd)) })
}

// add makes a request wait for its reply, under an identifier no other waiting one has. False
// when its owner already has limit waiting. Requests older than pingWait are dropped first.
func (p *pinger) add(w waitingPing, limit int) (uint16, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, old := range p.waiting {
		if w.at.Sub(old.at) > pingWait {
			p.removeLocked(id, old)
		}
	}
	if p.of[w.owner] >= limit {
		return 0, false
	}
	for range 1 << 16 {
		p.next++
		if _, used := p.waiting[p.next]; !used {
			p.waiting[p.next] = w
			p.of[w.owner]++
			return p.next, true
		}
	}
	return 0, false
}

// take ends the wait of the request that went out as id to from. False for none, or a late one.
func (p *pinger) take(id uint16, from netip.Addr, now time.Time) (waitingPing, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w, ok := p.waiting[id]
	if !ok || w.dst != from {
		return waitingPing{}, false
	}
	p.removeLocked(id, w)
	return w, now.Sub(w.at) <= pingWait
}

func (p *pinger) removeLocked(id uint16, w waitingPing) {
	delete(p.waiting, id)
	if p.of[w.owner]--; p.of[w.owner] <= 0 {
		delete(p.of, w.owner)
	}
}

// echoRequestBytes is the echo request that goes out from the iPhone.
func echoRequestBytes(id, seq uint16, data []byte) []byte {
	m := header.ICMPv4(make([]byte, header.ICMPv4MinimumSize+len(data)))
	m.SetType(header.ICMPv4Echo)
	m.SetIdent(id)
	m.SetSequence(seq)
	copy(m.Payload(), data)
	m.SetChecksum(header.ICMPv4Checksum(m[:header.ICMPv4MinimumSize], checksum.Checksum(data, 0)))
	return m
}

// echoReply builds the IPv4 packets of an echo reply from src to the device at dst.
func echoReply(src, dst netip.Addr, id, seq uint16, data []byte, ipID uint16) [][]byte {
	m := header.ICMPv4(make([]byte, header.ICMPv4MinimumSize+len(data)))
	m.SetType(header.ICMPv4EchoReply)
	m.SetIdent(id)
	m.SetSequence(seq)
	copy(m.Payload(), data)
	m.SetChecksum(header.ICMPv4Checksum(m[:header.ICMPv4MinimumSize], checksum.Checksum(data, 0)))
	return ipv4Packets(header.ICMPv4ProtocolNumber, src, dst, m, ipID)
}
