package main

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// hostBind is a conn.Bind that listens on the given addresses only: the hotspot's, and in Wi-Fi
// mode the Wi-Fi one too. wireguard-go's own bind listens on every interface.
type hostBind struct {
	hosts []netip.Addr
	mu    sync.Mutex
	cs    []*net.UDPConn // one per host, in the same order
}

// endpoint is a device's address, and which of the sockets heard it, so the replies go back out
// of the same one. via is -1 for an endpoint that wasn't heard, see ParseEndpoint.
type endpoint struct {
	netip.AddrPort
	via int
}

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) DstToString() string { return e.AddrPort.String() }
func (e endpoint) DstToBytes() []byte  { b, _ := e.AddrPort.MarshalBinary(); return b }
func (e endpoint) DstIP() netip.Addr   { return e.AddrPort.Addr() }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *hostBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cs != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if len(b.hosts) == 0 {
		return nil, 0, net.InvalidAddrError("no address to listen on")
	}
	// In a VPN extension a socket on the hotspot address binds without error and hears nothing,
	// unless it's also tied to the hotspot's interface. Measured on an iPhone.
	var cs []*net.UDPConn
	var receivers []conn.ReceiveFunc
	for i, host := range b.hosts {
		var listen net.ListenConfig
		if current.boundInterface {
			listen.Control = boundToInterface(host)
		}
		// Every address on the same port: the first one's, when port is 0.
		pc, err := listen.ListenPacket(context.Background(), "udp", netip.AddrPortFrom(host, port).String())
		if err != nil {
			for _, c := range cs {
				c.Close()
			}
			return nil, 0, err
		}
		c := pc.(*net.UDPConn)
		if i == 0 {
			port = uint16(c.LocalAddr().(*net.UDPAddr).Port)
		}
		cs = append(cs, c)
		receivers = append(receivers, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, from, err := c.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			sizes[0] = n
			eps[0] = endpoint{netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), i}
			return 1, nil
		})
	}
	b.cs = cs
	return receivers, port, nil
}

func (b *hostBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var err error
	for _, c := range b.cs {
		if e := c.Close(); e != nil && err == nil {
			err = e
		}
	}
	b.cs = nil
	return err
}

func (b *hostBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	cs := b.cs
	b.mu.Unlock()
	if cs == nil {
		return net.ErrClosed
	}
	e, ok := ep.(endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	c := cs[0]
	if e.via >= 0 && e.via < len(cs) {
		c = cs[e.via]
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, e.AddrPort); err != nil {
			diag.wgSendFailed.Add(1)
			note(&diag.lastWGSendError, err)
			return err
		}
	}
	return nil
}

func (b *hostBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	return endpoint{ap, -1}, err
}

func (b *hostBind) SetMark(uint32) error { return nil }
func (b *hostBind) BatchSize() int       { return 1 }
