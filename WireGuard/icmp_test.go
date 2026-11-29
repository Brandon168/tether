package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestTheEchoTableMatchesRepliesAndCapsEachDevice(t *testing.T) {
	a, b := netip.MustParseAddr("10.7.0.2"), netip.MustParseAddr("10.7.0.3")
	cloudflare, google := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.8")
	now := time.Unix(1000, 0)
	p := pinger{waiting: map[uint16]waitingPing{}, of: map[netip.Addr]int{}}

	id, ok := p.add(waitingPing{device: a, owner: a, dst: cloudflare, id: 77, at: now}, 2)
	if !ok {
		t.Fatal("the first request was refused")
	}
	if _, ok := p.take(id, google, now); ok {
		t.Fatal("a reply from another host was taken")
	}
	w, ok := p.take(id, cloudflare, now.Add(time.Second))
	if !ok || w.id != 77 || w.device != a {
		t.Fatalf("the reply got %+v %v, want the device's own identifier 77", w, ok)
	}
	if _, ok := p.take(id, cloudflare, now); ok {
		t.Fatal("one request answered twice")
	}

	// The cap is per device: a's flood leaves b room.
	p.add(waitingPing{device: a, owner: a, dst: cloudflare, at: now}, 2)
	p.add(waitingPing{device: a, owner: a, dst: cloudflare, at: now}, 2)
	if _, ok := p.add(waitingPing{device: a, owner: a, dst: cloudflare, at: now}, 2); ok {
		t.Fatal("a third request past the cap of 2")
	}
	if _, ok := p.add(waitingPing{device: b, owner: b, dst: cloudflare, at: now}, 2); !ok {
		t.Fatal("another device was refused for a's requests")
	}
	// Requests older than pingWait make room, with no timer: the next add drops them.
	late := now.Add(pingWait + time.Second)
	id, ok = p.add(waitingPing{device: a, owner: a, dst: cloudflare, at: late}, 2)
	if !ok || len(p.waiting) != 1 || p.of[a] != 1 || p.of[b] != 0 {
		t.Fatalf("stale requests stayed: %v %d waiting, of %v", ok, len(p.waiting), p.of)
	}
	if _, ok := p.take(id, cloudflare, late.Add(pingWait+time.Second)); ok {
		t.Fatal("a reply after pingWait was delivered")
	}
}
