//! Addresses and the IPv4 packets the server builds itself: UDP replies and echo replies.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};

/// The MTU in the client config Swift writes: 1500 on the hotspot, less WireGuard's 80 at most.
pub const MTU: usize = 1420;

/// The server's side of the tunnel, the first address in 10.7.0.0/24. No device gets it.
pub const SERVER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 1);
pub const STATUS_PORT: u16 = 80;

pub fn in_tunnel_net(a: IpAddr) -> bool {
    matches!(a, IpAddr::V4(v) if v.octets()[..3] == [10, 7, 0])
}

/// The addresses a router may send from besides its own: the private ranges a travel router gives
/// its clients, the tunnel's own left out. IPv6 private addresses too (TCP only, like all IPv6).
pub fn in_routed_nets(a: IpAddr) -> bool {
    if in_tunnel_net(a) {
        return false;
    }
    match a {
        IpAddr::V4(v) => {
            let o = v.octets();
            o[0] == 10 || (o[0] == 172 && (o[1] & 0xf0) == 16) || (o[0] == 192 && o[1] == 168)
        }
        IpAddr::V6(v) => v.octets()[0] == 0xfd,
    }
}

/// Whether a device may reach dst through the iPhone. The iPhone's own loopback, the tunnel's
/// addresses, multicast and broadcast stay inside.
pub fn forwardable(dst: IpAddr) -> bool {
    match dst {
        IpAddr::V4(v) => {
            !v.is_loopback()
                && !v.is_multicast()
                && !v.is_unspecified()
                && !v.is_link_local()
                && !v.is_broadcast()
                && !in_tunnel_net(dst)
        }
        IpAddr::V6(v) => {
            !v.is_loopback() && !v.is_multicast() && !v.is_unspecified() && (v.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// The source and destination of an IP packet.
pub fn addresses(p: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => Some((
            IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])),
            IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])),
        )),
        6 if p.len() >= 40 => {
            let s: [u8; 16] = p[8..24].try_into().ok()?;
            let d: [u8; 16] = p[24..40].try_into().ok()?;
            Some((IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d))))
        }
        _ => None,
    }
}

pub fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [b] = chunks.remainder() {
        sum += (*b as u32) << 8;
    }
    sum
}

pub fn checksum_fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A UDP reply from src to the device at dst, as IPv4 fragments when it doesn't fit the MTU.
pub fn udp_reply(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8], id: u16, out: &mut Vec<Vec<u8>>) {
    let len = 8 + payload.len();
    if len > 0xffff - 20 {
        return;
    }
    let mut d = Vec::with_capacity(len);
    d.extend_from_slice(&src.port().to_be_bytes());
    d.extend_from_slice(&dst.port().to_be_bytes());
    d.extend_from_slice(&(len as u16).to_be_bytes());
    d.extend_from_slice(&[0, 0]);
    d.extend_from_slice(payload);
    let mut sum = checksum_add(0, &src.ip().octets());
    sum = checksum_add(sum, &dst.ip().octets());
    sum += 17 + len as u32;
    let mut x = checksum_fold(checksum_add(sum, &d));
    if x == 0 {
        x = 0xffff;
    }
    d[6..8].copy_from_slice(&x.to_be_bytes());
    ipv4_packets(17, *src.ip(), *dst.ip(), &d, id, out);
}

/// An echo reply from src to the device at dst.
pub fn echo_reply(src: Ipv4Addr, dst: Ipv4Addr, ident: u16, seq: u16, data: &[u8], id: u16, out: &mut Vec<Vec<u8>>) {
    let m = echo_message(0, ident, seq, data);
    ipv4_packets(1, src, dst, &m, id, out);
}

/// An ICMP echo message: type 8 a request, 0 a reply.
pub fn echo_message(kind: u8, ident: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + data.len());
    m.extend_from_slice(&[kind, 0, 0, 0]);
    m.extend_from_slice(&ident.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(data);
    let x = checksum_fold(checksum_add(0, &m));
    m[2..4].copy_from_slice(&x.to_be_bytes());
    m
}

/// Wraps a transport message in IPv4, as fragments when it doesn't fit the MTU.
pub fn ipv4_packets(protocol: u8, src: Ipv4Addr, dst: Ipv4Addr, d: &[u8], id: u16, out: &mut Vec<Vec<u8>>) {
    if d.len() > 0xffff - 20 {
        return;
    }
    let most = (MTU - 20) & !7;
    let mut off = 0;
    while off < d.len() || (off == 0 && d.is_empty()) {
        let end = (off + most).min(d.len());
        let more = end < d.len();
        let total = 20 + end - off;
        let mut p = Vec::with_capacity(total);
        p.extend_from_slice(&[0x45, 0]);
        p.extend_from_slice(&(total as u16).to_be_bytes());
        p.extend_from_slice(&id.to_be_bytes());
        let frag = ((off / 8) as u16) | if more { 0x2000 } else { 0 };
        p.extend_from_slice(&frag.to_be_bytes());
        p.extend_from_slice(&[64, protocol, 0, 0]);
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        let x = checksum_fold(checksum_add(0, &p));
        p[10..12].copy_from_slice(&x.to_be_bytes());
        p.extend_from_slice(&d[off..end]);
        out.push(p);
        if !more {
            break;
        }
        off = end;
    }
}

/// Puts IPv4 fragments back together: a device's UDP datagram or echo request bigger than the MTU.
#[derive(Default)]
pub struct Reassembly {
    /// By source, destination, protocol and identification: the pieces so far, and when the
    /// first came.
    pending: std::collections::HashMap<([u8; 4], [u8; 4], u8, u16), Pending>,
}

struct Pending {
    header: Vec<u8>,
    data: Vec<u8>,
    /// Byte ranges received, and the datagram's length once the last fragment came.
    have: Vec<(usize, usize)>,
    end: Option<usize>,
    at: std::time::Instant,
}

const MAX_PENDING: usize = 64;
const MAX_HOLES: usize = 64;
const REASSEMBLY_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

impl Reassembly {
    /// Takes one fragment (p is its IPv4 packet, ihl its header length) and returns the whole
    /// packet once every piece is in.
    pub fn add(&mut self, p: &[u8], ihl: usize) -> Option<Vec<u8>> {
        let key = (p[12..16].try_into().ok()?, p[16..20].try_into().ok()?, p[9], u16::from_be_bytes([p[4], p[5]]));
        let frag = u16::from_be_bytes([p[6], p[7]]);
        let off = (frag & 0x1fff) as usize * 8;
        let more = frag & 0x2000 != 0;
        let piece = &p[ihl..];
        let end = off + piece.len();
        if end > 0xffff - ihl || (more && piece.len() % 8 != 0) {
            return None;
        }
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            return None;
        }
        let e = self.pending.entry(key).or_insert_with(|| Pending {
            header: p[..ihl].to_vec(),
            data: Vec::new(),
            have: Vec::new(),
            end: None,
            at: std::time::Instant::now(),
        });
        if off == 0 {
            e.header = p[..ihl].to_vec();
        }
        if e.header.len() + end > 0xffff || e.end.is_some_and(|t| e.header.len() + t > 0xffff) {
            self.pending.remove(&key);
            return None;
        }
        if e.data.len() < end {
            e.data.resize(end, 0);
        }
        e.data[off..end].copy_from_slice(piece);
        // Coalesce overlapping/adjacent ranges so duplicate fragments can't grow `have` unboundedly.
        if e.have.len() >= MAX_HOLES {
            self.pending.remove(&key);
            return None;
        }
        e.have.push((off, end));
        e.have.sort_unstable();
        let mut merged: usize = 0;
        for i in 1..e.have.len() {
            let (a, b) = e.have[i];
            if a <= e.have[merged].1 {
                e.have[merged].1 = e.have[merged].1.max(b);
            } else {
                merged += 1;
                e.have[merged] = (a, b);
            }
        }
        e.have.truncate(merged + 1);
        if !more {
            e.end = Some(end);
        }
        let total = e.end?;
        if e.have.first().is_none_or(|&(a, b)| a != 0 || b < total) {
            return None;
        }
        let e = self.pending.remove(&key)?;
        let mut whole = e.header;
        let len = whole.len() + total;
        if len > 0xffff || total > e.data.len() {
            return None;
        }
        whole[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        whole[6] = 0;
        whole[7] = 0;
        whole.extend_from_slice(&e.data[..total]);
        Some(whole)
    }

    pub fn expire(&mut self) {
        self.pending.retain(|_, p| p.at.elapsed() < REASSEMBLY_WAIT);
    }
}

/// Distinct remote addresses the devices opened TCP connections to or sent UDP to, a minute at a
/// time (patch 0032): the app's failover alert tells a house on Tether (dozens of hosts) from a
/// speed test or a gateway monitor (one or two, however many bytes). Pings don't count.
#[derive(Default)]
pub struct Dests {
    minutes: [u64; DEST_WINDOW as usize],
    seen: [std::collections::HashSet<IpAddr>; DEST_WINDOW as usize],
    /// The minute and address noted last, so a stream to one host skips the set.
    last: Option<(u64, IpAddr)>,
}

/// How far back `Dests::count` looks, in minutes.
const DEST_WINDOW: u64 = 3;

impl Dests {
    pub fn saw(&mut self, dst: IpAddr, minute: u64) {
        if self.last == Some((minute, dst)) || !forwardable(dst) {
            return;
        }
        self.last = Some((minute, dst));
        let i = (minute % DEST_WINDOW) as usize;
        if self.minutes[i] != minute {
            self.minutes[i] = minute;
            self.seen[i].clear();
        }
        self.seen[i].insert(dst);
    }

    /// Addresses seen this minute and the `DEST_WINDOW - 1` before it.
    pub fn count(&self, minute: u64) -> usize {
        let mut all = std::collections::HashSet::<IpAddr>::new();
        for (m, set) in self.minutes.iter().zip(&self.seen) {
            if *m <= minute && minute - m < DEST_WINDOW {
                all.extend(set.iter().copied());
            }
        }
        all.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_frag(ihl: usize, id: u16, off_bytes: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let total = ihl + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x40 | ((ihl / 4) as u8);
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        let frag = ((off_bytes / 8) as u16) | if more { 0x2000 } else { 0 };
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&[10, 7, 0, 2]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        p[ihl..].copy_from_slice(payload);
        p
    }

    #[test]
    fn reassembly_rejects_ihl_options_u16_overflow() {
        let mut r = Reassembly::default();
        // Second fragment has ihl=20 and ends at 65515 (fits with 20-byte header).
        let f2 = make_frag(20, 42, 65504, false, &[0xAA; 11]);
        assert!(r.add(&f2, 20).is_none());
        // First fragment has ihl=60 (IPv4 options): 60 + 65515 = 65575 > 65535.
        let f1 = make_frag(60, 42, 0, true, &vec![0xBB; 65472]);
        assert!(r.add(&f1, 60).is_none());
        assert!(r.pending.is_empty());
    }

    #[test]
    fn reassembly_coalesces_duplicate_fragments() {
        let mut r = Reassembly::default();
        let f1 = make_frag(20, 7, 0, true, &[1u8; 16]);
        for _ in 0..200 {
            assert!(r.add(&f1, 20).is_none());
        }
        let pending = r.pending.values().next().unwrap();
        assert_eq!(pending.have, vec![(0, 16)]);
        let f2 = make_frag(20, 7, 16, false, &[2u8; 8]);
        let whole = r.add(&f2, 20).expect("reassembled");
        assert_eq!(whole.len(), 20 + 24);
        assert_eq!(&whole[20..36], &[1u8; 16]);
        assert_eq!(&whole[36..44], &[2u8; 8]);
    }
}
