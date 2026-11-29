//! Ping: a device's echo request goes out from the iPhone as a real one, and the real reply comes
//! back, so a router's gateway monitor (dpinger) sees whether Tether and the cellular link work.
//! One unprivileged ICMP datagram socket serves every device: each request goes out with an
//! identifier of its own, the reply is matched by it, and the device gets its own back.
//!
//! In the VPN extension iOS delivers no echo reply to that socket (measured: 704 out, 0 back), so
//! while real replies don't come, each request is also answered by a TCP connection to the
//! destination's port 443 over the same path: a reply with the handshake's latency when the host
//! answers (a refused port answers too), nothing when it doesn't. Whichever is first wins.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use mio::net::{TcpStream, UdpSocket};
use mio::{Interest, Token};
use slab::Slab;

use crate::core::{Core, ICMP, PROBE_BASE};
use crate::diag::{DIAG, Event};
use crate::net::{self, SERVER_ADDR};
use crate::sys;

const PING_WAIT: Duration = Duration::from_secs(10);
/// A device's requests waiting for a reply.
const MAX_PINGS: usize = 64;
const MAX_ECHO: usize = 8192;
/// Sends failed in a row before the socket is opened again.
const PING_FAILURES: u32 = 3;
/// A socket that sent PING_UNANSWERED requests and heard nothing for PING_SILENCE is opened again.
const PING_SILENCE: Duration = Duration::from_secs(20);
const PING_UNANSWERED: u32 = 5;
const PROBE_WAIT: Duration = Duration::from_secs(5);
const MAX_PROBES: usize = 32;

struct Waiting {
    device: Ipv4Addr,
    owner: IpAddr,
    dst: Ipv4Addr,
    id: u16,
    at: Instant,
}

struct Probe {
    stream: TcpStream,
    ping: u16,
    seq: u16,
    payload: Vec<u8>,
    dst: Ipv4Addr,
    deadline: Instant,
}

pub struct Pinger {
    sock: Option<UdpSocket>,
    pinned: u32,
    bound: Option<Ipv4Addr>,
    opened: Option<Instant>,
    failed: u32,
    answered: Instant,
    unanswered: u32,
    real_at: Option<Instant>,
    real_missed: u32,
    next: u16,
    waiting: HashMap<u16, Waiting>,
    of: HashMap<IpAddr, usize>,
    probes: Slab<Probe>,
}

impl Default for Pinger {
    fn default() -> Self {
        Pinger {
            sock: None,
            pinned: 0,
            bound: None,
            opened: None,
            failed: 0,
            answered: Instant::now(),
            unanswered: 0,
            real_at: None,
            real_missed: 0,
            next: 0,
            waiting: HashMap::new(),
            of: HashMap::new(),
            probes: Slab::new(),
        }
    }
}

impl Pinger {
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Real replies aren't coming: PING_UNANSWERED requests went out since the last one, which is
    /// over PING_SILENCE ago or never was.
    pub fn probing(&self) -> bool {
        self.real_missed >= PING_UNANSWERED && self.real_at.is_none_or(|t| t.elapsed() > PING_SILENCE)
    }

    fn add(&mut self, w: Waiting) -> Option<u16> {
        let old: Vec<u16> = self.waiting.iter().filter(|(_, o)| w.at.duration_since(o.at) > PING_WAIT).map(|(i, _)| *i).collect();
        for id in old {
            self.remove(id);
        }
        if self.of.get(&w.owner).copied().unwrap_or(0) >= MAX_PINGS {
            return None;
        }
        for _ in 0..=u16::MAX as u32 {
            self.next = self.next.wrapping_add(1);
            if !self.waiting.contains_key(&self.next) {
                *self.of.entry(w.owner).or_default() += 1;
                self.waiting.insert(self.next, w);
                return Some(self.next);
            }
        }
        None
    }

    /// Ends the wait of the request that went out as id to from. None for none, or a late one.
    fn take(&mut self, id: u16, from: Ipv4Addr) -> Option<Waiting> {
        if self.waiting.get(&id)?.dst != from {
            return None;
        }
        let w = self.remove(id)?;
        (w.at.elapsed() <= PING_WAIT).then_some(w)
    }

    fn remove(&mut self, id: u16) -> Option<Waiting> {
        let w = self.waiting.remove(&id)?;
        if let Some(v) = self.of.get_mut(&w.owner) {
            *v -= 1;
            if *v == 0 {
                self.of.remove(&w.owner);
            }
        }
        Some(w)
    }
}

fn open_ping_socket(local: Option<Ipv4Addr>) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
    #[cfg(target_vendor = "apple")]
    {
        // IP_STRIPHDR: reads return the ICMP message without its IPv4 header, as on Linux.
        let v: libc::c_int = 1;
        let r = unsafe {
            libc::setsockopt(std::os::fd::AsRawFd::as_raw_fd(&s), libc::IPPROTO_IP, 0x17, &v as *const _ as *const libc::c_void, 4)
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    s.bind(&SocketAddr::from((local.unwrap_or(Ipv4Addr::UNSPECIFIED), 0)).into())?;
    s.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(s.into()))
}

fn note_reopen(reason: String) {
    eprintln!("tether: ping socket opened again: {reason}");
    let mut d = DIAG.lock().unwrap();
    d.ping_reopened += 1;
    d.last_ping_reopen = Some(Event::now(reason));
}

impl Core {
    /// A device's ICMP message, from src to dst.
    pub fn ping_packet(&mut self, src: Ipv4Addr, dst: Ipv4Addr, m: &[u8]) {
        if m.len() < 8 || m[0] != 8 {
            return;
        }
        if m[1] != 0 || m.len() > MAX_ECHO {
            return;
        }
        let ident = u16::from_be_bytes([m[4], m[5]]);
        let seq = u16::from_be_bytes([m[6], m[7]]);
        if dst == SERVER_ADDR {
            // answered here, since nothing has that address
            if self.owner(IpAddr::V4(src)).is_some() {
                let mut out = Vec::new();
                let id = self.next_ip_id();
                net::echo_reply(dst, src, ident, seq, &m[8..], id, &mut out);
                self.inject(&out);
            }
            return;
        }
        if !net::forwardable(IpAddr::V4(dst)) {
            return;
        }
        self.send_ping(src, dst, ident, seq, &m[8..]);
    }

    fn send_ping(&mut self, src: Ipv4Addr, dst: Ipv4Addr, ident: u16, seq: u16, payload: &[u8]) {
        let Some(owner) = self.owner(IpAddr::V4(src)) else { return };
        // Where it leaves: nothing pinned outside Wi-Fi mode, cellular in it, or not at all.
        let mut index = 0;
        let mut local = None;
        if sys::CELLULAR_ONLY.load(std::sync::atomic::Ordering::Relaxed) {
            let Some((_, i, addrs)) = sys::CELLULAR.pick(false) else {
                sys::CELLULAR.refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return;
            };
            index = i;
            if self.settings.bound_interface {
                // In the extension the socket also binds to the cellular address, in case iOS
                // delivers replies to a bound socket where it doesn't to one on any address.
                local = addrs.iter().find_map(|a| match a {
                    IpAddr::V4(v) => Some(*v),
                    _ => None,
                });
            }
        }
        if !self.open_pings_on(local) {
            return;
        }
        if self.pings.sock.is_some() && self.pings.bound.is_some() && self.pings.bound != local {
            self.reopen_pings("the cellular address changed".into());
            if !self.open_pings_on(local) {
                return;
            }
        }
        if index != self.pings.pinned {
            if let Err(e) = sys::pin(self.pings.sock.as_ref().unwrap(), false, index) {
                eprintln!("tether: ping socket can't be pinned: {e}");
                sys::CELLULAR.refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.reopen_pings(format!("can't pin: {e}"));
                return;
            }
            self.pings.pinned = index;
        }
        let Some(id) = self.pings.add(Waiting { device: src, owner, dst, id: ident, at: Instant::now() }) else { return };
        let probe = self.pings.probing();
        self.pings.real_missed += 1;
        if probe {
            self.probe_ping(id, seq, payload, dst);
        }
        let msg = net::echo_message(8, id, seq, payload);
        let sent = self.pings.sock.as_ref().unwrap().send_to(&msg, SocketAddr::from((dst, 0)));
        if let Err(e) = sent {
            if !probe {
                self.pings.take(id, dst);
            }
            {
                let mut d = DIAG.lock().unwrap();
                d.ping_write_failed += 1;
                d.last_ping_error = Some(Event::now(e.to_string()));
            }
            self.pings.failed += 1;
            if self.pings.failed >= PING_FAILURES {
                self.reopen_pings(format!("{} sends failed in a row: {e}", self.pings.failed));
            }
            return;
        }
        self.pings.failed = 0;
        DIAG.lock().unwrap().ping_sent += 1;
        self.up += payload.len() as u64;
        // Sends that go out but never get an answer, from any host, mean a socket iOS no longer
        // delivers for, and nothing else would ever replace it.
        self.pings.unanswered += 1;
        if self.pings.unanswered >= PING_UNANSWERED && self.pings.answered.elapsed() > PING_SILENCE {
            self.reopen_pings(format!("no reply in {PING_SILENCE:?} to {} requests", self.pings.unanswered));
        }
    }

    /// Drops the socket, so the next request opens a new one.
    fn reopen_pings(&mut self, reason: String) {
        if let Some(mut s) = self.pings.sock.take() {
            note_reopen(reason);
            let _ = self.poll.registry().deregister(&mut s);
        }
    }

    /// Opens the socket when there's none, at most once a second. False when there's none.
    fn open_pings_on(&mut self, local: Option<Ipv4Addr>) -> bool {
        if self.pings.sock.is_some() {
            return true;
        }
        if self.pings.opened.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return false;
        }
        self.pings.opened = Some(Instant::now());
        let mut local = local;
        let mut r = open_ping_socket(local);
        if let (Err(e), Some(l)) = (&r, local) {
            eprintln!("tether: ping on {l}: {e}");
            local = None;
            r = open_ping_socket(None);
        }
        let mut s = match r {
            Ok(s) => s,
            Err(e) => {
                eprintln!("tether: ping: {e}");
                return false;
            }
        };
        if self.poll.registry().register(&mut s, ICMP, Interest::READABLE).is_err() {
            return false;
        }
        let p = &mut self.pings;
        p.sock = Some(s);
        p.bound = local;
        p.pinned = 0;
        p.failed = 0;
        p.answered = Instant::now();
        p.unanswered = 0;
        true
    }

    pub fn ping_readable(&mut self) {
        loop {
            let Some(s) = self.pings.sock.as_ref() else { return };
            let (n, from) = match s.recv_from(&mut self.scratch) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    // iOS closed it: the next request opens a new one.
                    if let Some(mut s) = self.pings.sock.take() {
                        let _ = self.poll.registry().deregister(&mut s);
                    }
                    return;
                }
            };
            let from = match crate::core::unmap(from.ip()) {
                IpAddr::V4(v) => v,
                _ => continue,
            };
            DIAG.lock().unwrap().ping_reads += 1;
            let m = &self.scratch[..n];
            if m.len() < 8 || m[0] != 0 {
                let first = m.first().copied().unwrap_or(0);
                DIAG.lock().unwrap().last_ping_read =
                    Some(Event::now(format!("{n} bytes from {from}, not an echo reply (first byte {first:#x})")));
                continue;
            }
            // A real reply, matched or not: the socket hears, so the probes can stop.
            self.pings.real_at = Some(Instant::now());
            self.pings.real_missed = 0;
            let ident = u16::from_be_bytes([m[4], m[5]]);
            let seq = u16::from_be_bytes([m[6], m[7]]);
            let Some(w) = self.pings.take(ident, from) else {
                DIAG.lock().unwrap().last_ping_read = Some(Event::now(format!("echo reply id {ident} from {from}, nothing waiting")));
                continue;
            };
            DIAG.lock().unwrap().ping_replies += 1;
            self.pings.answered = Instant::now();
            self.pings.unanswered = 0;
            self.down += (n - 8) as u64;
            let payload = self.scratch[8..n].to_vec();
            self.reply_to_device(&w, seq, &payload);
        }
    }

    fn reply_to_device(&mut self, w: &Waiting, seq: u16, payload: &[u8]) {
        // A reply whose owner went since, a removed device or a router that lost the role, is dropped.
        if self.owner(IpAddr::V4(w.device)) != Some(w.owner) {
            return;
        }
        let mut out = Vec::new();
        let id = self.next_ip_id();
        net::echo_reply(w.dst, w.device, w.id, seq, payload, id, &mut out);
        self.inject(&out);
    }

    fn probe_ping(&mut self, ping: u16, seq: u16, payload: &[u8], dst: Ipv4Addr) {
        if self.pings.probes.len() >= MAX_PROBES {
            return; // this one gets the real reply or none
        }
        DIAG.lock().unwrap().probe_sent += 1;
        use socket2::{Domain, Protocol, Socket, Type};
        let to = SocketAddr::from((dst, 443));
        let made = (|| -> Result<TcpStream, String> {
            let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).map_err(|e| e.to_string())?;
            s.set_nonblocking(true).map_err(|e| e.to_string())?;
            #[cfg(target_vendor = "apple")]
            let _ = s.set_nosigpipe(true);
            sys::CELLULAR.control(&s, false)?;
            match s.connect(&to.into()) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
                Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => return Err("refused".into()),
                Err(e) => return Err(e.to_string()),
            }
            Ok(TcpStream::from_std(s.into()))
        })();
        let mut stream = match made {
            Ok(s) => s,
            Err(e) if e == "refused" => {
                self.probe_answered(ping, seq, payload.to_vec(), dst);
                return;
            }
            Err(e) => {
                let mut d = DIAG.lock().unwrap();
                d.probe_failed += 1;
                d.last_probe_error = Some(Event::now(e));
                return;
            }
        };
        let entry = self.pings.probes.vacant_entry();
        if self.poll.registry().register(&mut stream, Token(PROBE_BASE + entry.key()), Interest::WRITABLE).is_err() {
            return;
        }
        entry.insert(Probe { stream, ping, seq, payload: payload.to_vec(), dst, deadline: Instant::now() + PROBE_WAIT });
    }

    pub fn probe_event(&mut self, pid: usize) {
        let Some(p) = self.pings.probes.get(pid) else { return };
        let result = match p.stream.take_error() {
            Ok(Some(e)) | Err(e) => Err(e),
            Ok(None) => match p.stream.peer_addr() {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotConnected => return,
                Err(e) => Err(e),
            },
        };
        let mut p = self.pings.probes.remove(pid);
        let _ = self.poll.registry().deregister(&mut p.stream);
        match result {
            Err(e) if e.raw_os_error() != Some(libc::ECONNREFUSED) => {
                let mut d = DIAG.lock().unwrap();
                d.probe_failed += 1;
                d.last_probe_error = Some(Event::now(format!("dial tcp4 {}:443: {e}", p.dst)));
            }
            _ => self.probe_answered(p.ping, p.seq, p.payload, p.dst),
        }
    }

    fn probe_answered(&mut self, ping: u16, seq: u16, payload: Vec<u8>, dst: Ipv4Addr) {
        let Some(w) = self.pings.take(ping, dst) else { return }; // a real reply came first, or it waited too long
        DIAG.lock().unwrap().probe_replies += 1;
        self.reply_to_device(&w, seq, &payload);
    }

    pub fn pings_tick(&mut self) {
        let now = Instant::now();
        let late: Vec<usize> = self.pings.probes.iter().filter(|(_, p)| now >= p.deadline).map(|(i, _)| i).collect();
        for pid in late {
            let mut p = self.pings.probes.remove(pid);
            let _ = self.poll.registry().deregister(&mut p.stream);
            let mut d = DIAG.lock().unwrap();
            d.probe_failed += 1;
            d.last_probe_error = Some(Event::now(format!("dial tcp4 {}:443: i/o timeout", p.dst)));
        }
    }

    /// A removed device's requests stop waiting, so a device that gets its address later can't
    /// receive their replies.
    pub fn pings_forget_owner(&mut self, owner: IpAddr) {
        let ids: Vec<u16> = self.pings.waiting.iter().filter(|(_, w)| w.owner == owner).map(|(i, _)| *i).collect();
        for id in ids {
            self.pings.remove(id);
        }
    }

    pub fn pings_close(&mut self) {
        if let Some(mut s) = self.pings.sock.take() {
            let _ = self.poll.registry().deregister(&mut s);
        }
        let ids: Vec<usize> = self.pings.probes.iter().map(|(i, _)| i).collect();
        for pid in ids {
            let mut p = self.pings.probes.remove(pid);
            let _ = self.poll.registry().deregister(&mut p.stream);
        }
    }
}
