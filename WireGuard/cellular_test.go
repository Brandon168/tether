package main

import (
	"net/netip"
	"testing"
)

func TestWiFiModePicksTheCellularInterface(t *testing.T) {
	a := netip.MustParseAddr
	wifi := netInterface{name: "en0", index: 11, up: true, addrs: []netip.Addr{a("192.0.2.168"), a("fe80::1")}}
	hotspot := netInterface{name: "bridge100", index: 30, up: true, addrs: []netip.Addr{a("172.20.10.1")}}
	pdp0 := netInterface{name: "pdp_ip0", index: 3, up: true, addrs: []netip.Addr{a("198.51.100.9"), a("2001:db8::5"), a("fe80::2")}}
	pdp1 := netInterface{name: "pdp_ip1", index: 4, up: true, addrs: []netip.Addr{a("198.51.100.17")}}
	pdp2 := netInterface{name: "pdp_ip2", index: 5, up: true, addrs: []netip.Addr{a("203.0.113.2")}}
	noAddress := netInterface{name: "pdp_ip0", index: 3, up: true, addrs: []netip.Addr{a("fe80::2")}}
	down := pdp0
	down.up = false
	for _, c := range []struct {
		name string
		ifs  []netInterface
		ipv6 bool
		want string
	}{
		{"pdp_ip0, never Wi-Fi", []netInterface{wifi, hotspot, pdp2, pdp1, pdp0}, false, "pdp_ip0"},
		{"IPv6 on pdp_ip0 too", []netInterface{wifi, pdp0}, true, "pdp_ip0"},
		{"pdp_ip0 without an address: the next one", []netInterface{noAddress, pdp2, pdp1}, false, "pdp_ip1"},
		{"pdp_ip0 down: the next one", []netInterface{down, pdp2}, false, "pdp_ip2"},
		{"no IPv6 anywhere but link-local", []netInterface{noAddress, pdp1}, true, ""},
		{"Wi-Fi only: none, so the dial fails", []netInterface{wifi, hotspot}, false, ""},
		{"not a cellular name", []netInterface{{name: "pdp_ipx", up: true, addrs: []netip.Addr{a("192.0.2.11")}}, {name: "pdp_ip", up: true, addrs: []netip.Addr{a("192.0.2.12")}}}, false, ""},
		{"no interfaces", nil, false, ""},
	} {
		got, ok := cellularInterface(c.ifs, c.ipv6)
		if got.name != c.want || ok != (c.want != "") {
			t.Errorf("%s: got %q %v, want %q", c.name, got.name, ok, c.want)
		}
	}
}
