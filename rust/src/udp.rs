//! UDP works like a full-cone NAT: each device port gets one unconnected iPhone socket, whatever it
//! talks to, and a reply from any address reaches that port, which a call or a game needs after
//! STUN. Packets skip smoltcp both ways: replies are built here and go straight to WireGuard.
//! IPv4 only: a device's tunnel address is IPv4.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Instant;

use mio::net::UdpSocket;
use mio::{Interest, Token};
use slab::Slab;

use crate::core::{CONE_BASE, Core, unmap};
use crate::net;
use crate::sys;

pub struct Cone {
    device: SocketAddrV4,
    owner: IpAddr,
    sock: UdpSocket,
    /// When the device last sent through it. Replies don't move it (RFC 4787 REQ-6), so a host
    /// that keeps sending to the port can't hold it open.
    last: Instant,
    /// Every packet so far went to port 53. Such a cone idles out sooner.
    dns_only: bool,
    /// A reply came back.
    answered: bool,
}

#[derive(Default)]
pub struct Cones {
    cones: Slab<Cone>,
    by_device: HashMap<SocketAddrV4, usize>,
    of: HashMap<IpAddr, usize>,
    /// Cones closed to make room for a new flow.
    pub evicted: u64,
}

impl Cones {
    pub fn len(&self) -> usize {
        self.cones.len()
    }
}

impl Core {
    pub fn udp_packet(&mut self, device: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) {
        if !net::forwardable(IpAddr::V4(*dst.ip())) {
            return;
        }
        let Some(owner) = self.owner(IpAddr::V4(*device.ip())) else { return };
        let id = match self.udp.by_device.get(&device) {
            Some(&id) if self.udp.cones[id].owner == owner => id,
            Some(_) => return,
            None => match self.make_cone(device, owner) {
                Some(id) => id,
                None => return,
            },
        };
        let minute = self.minute();
        self.dests.saw(IpAddr::V4(*dst.ip()), minute);
        let mut to = dst;
        if let Some(r) = self.settings.remote
            && *dst.ip() == r
        {
            to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, dst.port());
        }
        let c = &mut self.udp.cones[id];
        if dst.port() != 53 {
            c.dns_only = false;
        }
        self.up += payload.len() as u64;
        // Dropped when the socket is full, which is what a slow link does to UDP anyway.
        if c.sock.send_to(payload, SocketAddr::V4(to)).is_ok() {
            c.last = Instant::now();
        }
    }

    fn make_cone(&mut self, device: SocketAddrV4, owner: IpAddr) -> Option<usize> {
        if self.udp.of.get(&owner).copied().unwrap_or(0) >= self.settings.cones {
            // A full table makes room instead of dropping the new flow: the device's answered
            // lookups go first, then other lookups, then whichever flow sent last the longest ago.
            let victim = self
                .udp
                .cones
                .iter()
                .filter(|(_, c)| c.owner == owner)
                .min_by_key(|(_, c)| (!(c.dns_only && c.answered), !c.dns_only, c.last))
                .map(|(i, _)| i)?;
            self.remove_cone(victim);
            self.udp.evicted += 1;
        }
        use socket2::{Domain, Protocol, Socket, Type};
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
        // Wi-Fi mode pins it to cellular.
        sys::CELLULAR.control(&s, false).ok()?;
        s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into()).ok()?;
        s.set_nonblocking(true).ok()?;
        let mut sock = UdpSocket::from_std(s.into());
        let entry = self.udp.cones.vacant_entry();
        let id = entry.key();
        self.poll.registry().register(&mut sock, Token(CONE_BASE + id), Interest::READABLE).ok()?;
        entry.insert(Cone { device, owner, sock, last: Instant::now(), dns_only: true, answered: false });
        self.udp.by_device.insert(device, id);
        *self.udp.of.entry(owner).or_default() += 1;
        if IpAddr::V4(*device.ip()) != owner {
            self.routed = true; // a client's flow through the router
        }
        Some(id)
    }

    /// Hands replies from anyone to the cone's device.
    pub fn cone_readable(&mut self, id: usize) {
        let mut packets = Vec::new();
        loop {
            let Some(c) = self.udp.cones.get(id) else { return };
            let (n, from) = match c.sock.recv_from(&mut self.scratch) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => continue, // an ICMP error for an earlier send
            };
            let device = c.device;
            let IpAddr::V4(mut src) = unmap(from.ip()) else { continue };
            if let Some(r) = self.settings.remote
                && src == Ipv4Addr::LOCALHOST
            {
                src = r;
            }
            self.down += n as u64;
            self.udp.cones[id].answered = true;
            let ipid = self.next_ip_id();
            packets.clear();
            net::udp_reply(SocketAddrV4::new(src, from.port()), device, &self.scratch[..n], ipid, &mut packets);
            let p = std::mem::take(&mut packets);
            self.inject(&p);
            packets = p;
        }
    }

    pub fn cones_tick(&mut self) {
        let now = Instant::now();
        let idle: Vec<usize> = self
            .udp
            .cones
            .iter()
            .filter(|(_, c)| now.duration_since(c.last) >= Core::cone_idle(c.dns_only, c.answered))
            .map(|(i, _)| i)
            .collect();
        for id in idle {
            self.remove_cone(id);
        }
    }

    fn remove_cone(&mut self, id: usize) {
        let mut c = self.udp.cones.remove(id);
        let _ = self.poll.registry().deregister(&mut c.sock);
        self.udp.by_device.remove(&c.device);
        if let Some(v) = self.udp.of.get_mut(&c.owner) {
            *v -= 1;
            if *v == 0 {
                self.udp.of.remove(&c.owner);
            }
        }
    }

    pub fn cones_close_owner(&mut self, owner: IpAddr) {
        let ids: Vec<usize> = self.udp.cones.iter().filter(|(_, c)| c.owner == owner).map(|(i, _)| i).collect();
        for id in ids {
            self.remove_cone(id);
        }
    }

    pub fn cones_close_all(&mut self) {
        let ids: Vec<usize> = self.udp.cones.iter().map(|(i, _)| i).collect();
        for id in ids {
            self.remove_cone(id);
        }
    }
}
