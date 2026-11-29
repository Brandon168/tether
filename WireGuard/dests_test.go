package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestDestinationsCountDistinctRecentAddresses(t *testing.T) {
	var d destinations
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 50; i++ {
		d.saw(netip.MustParseAddr("203.0.113.220"), now)
	}
	d.saw(netip.MustParseAddr("10.7.0.1"), now) // the config page, not remote
	d.saw(netip.MustParseAddr("203.0.113.53"), now.Add(time.Minute))
	d.saw(netip.MustParseAddr("203.0.113.220"), now.Add(time.Minute))
	if n := d.count(now.Add(time.Minute)); n != 2 {
		t.Fatalf("count = %d, want 2", n)
	}
	if n := d.count(now.Add(3 * time.Minute)); n != 2 {
		t.Fatalf("a minute later count = %d, want 2", n)
	}
	if n := d.count(now.Add(4 * time.Minute)); n != 0 {
		t.Fatalf("after the window count = %d, want 0", n)
	}
}
