//! The server: one thread, one mio loop. WireGuard packets come in on the hotspot sockets,
//! boringtun decrypts them, and by protocol they go to smoltcp (TCP, tcp.rs), a cone (UDP,
//! udp.rs) or the pinger (ICMP, icmp.rs). Whatever goes back to a device leaves through `to_device`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token, Waker};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, Checksum, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};

use crate::diag::{self, DIAG};
use crate::net::{self, MTU};
use crate::sys;

/// Set by TetherWGUseExtensionLimits.
pub static EXTENSION: AtomicBool = AtomicBool::new(false);

const UDP_IDLE: Duration = Duration::from_secs(60);
/// A cone that has only sent DNS lookups: a lookup takes a new port every time.
const DNS_IDLE: Duration = Duration::from_secs(10);
/// A DNS-only cone that got an answer: kept a moment for a second answer or a retry.
const DNS_ANSWERED_IDLE: Duration = Duration::from_secs(2);
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// The TCP connections being dialed for all devices together.
pub const MAX_IN_FLIGHT: usize = 4096;
/// How recent a device's last handshake must be for it to count as online.
const ONLINE_WITHIN: Duration = Duration::from_secs(180);
/// A device kept from the router's role isn't looked at again for this long.
const REFUSED_FOR: Duration = Duration::from_secs(10);
/// Packets waiting for the WireGuard socket to take them. Past it smoltcp waits, and the
/// server's own replies (UDP, ping) are dropped, like on a real network card.
const QUEUE_LEN: usize = 1024;
/// WireGuard datagrams read in a row before the stack runs, so its ACKs keep up.
const READ_BATCH: usize = 64;

pub const WAKER: Token = Token(0);
const WG_BASE: usize = 1;
pub const ICMP: Token = Token(16);
pub const TCP_BASE: usize = 1 << 20;
pub const CONE_BASE: usize = 2 << 20;
pub const PROBE_BASE: usize = 3 << 20;
pub const DRAIN_BASE: usize = 4 << 20;

/// What a server may use. An app has room, a VPN extension doesn't.
#[derive(Clone)]
pub struct Settings {
    pub bound_interface: bool,
    pub cones: usize,
    /// smoltcp's buffers per connection, from the device (upload) and to it (download): each
    /// starts at its _min and grows with the connection's rate up to the most (tcp.rs, tune).
    pub tcp_rx: usize,
    pub tcp_tx: usize,
    pub tcp_rx_min: usize,
    pub tcp_tx_min: usize,
    /// Memory admission, in bytes the process may still take (sys::available_memory): under
    /// admit_floor a new connection is refused, under grow_floor buffers don't grow and idle ones
    /// shrink at once. No count caps: a router carries a whole house as one device.
    pub admit_floor: u64,
    pub grow_floor: u64,
    /// Tests: this address stands for 127.0.0.1, see rust-server.rs.
    pub remote: Option<Ipv4Addr>,
    /// Tests: packets to the devices dropped, per 10,000 (TETHER_TEST_LOSS).
    pub loss: u64,
    /// Tests: a bottleneck toward the devices, packets/s and queue length (TETHER_TEST_QUEUE=pps,len).
    pub queue: Option<(f64, f64)>,
}

impl Settings {
    pub fn current() -> Settings {
        let mut s = if EXTENSION.load(Ordering::Relaxed) {
            Settings {
                bound_interface: true,
                cones: 256,
                tcp_rx: 128 << 10,
                tcp_tx: 256 << 10,
                tcp_rx_min: 4 << 10,
                tcp_tx_min: 8 << 10,
                admit_floor: 6 << 20,
                grow_floor: 12 << 20,
                remote: None,
                loss: 0,
                queue: None,
            }
        } else {
            Settings {
                bound_interface: false,
                cones: 256,
                tcp_rx: 256 << 10,
                tcp_tx: 512 << 10,
                tcp_rx_min: 4 << 10,
                tcp_tx_min: 8 << 10,
                admit_floor: 6 << 20,
                grow_floor: 12 << 20,
                remote: None,
                loss: 0,
                queue: None,
            }
        };
        #[cfg(not(target_os = "ios"))]
        if let Ok(v) = std::env::var("TETHER_TEST_REMOTE") {
            s.remote = v.parse().ok();
        }
        #[cfg(not(target_os = "ios"))]
        if let Ok(v) = std::env::var("TETHER_TEST_QUEUE")
            && let Some((a, b)) = v.split_once(',')
        {
            s.queue = a.parse().ok().zip(b.parse().ok());
        }
        #[cfg(not(target_os = "ios"))]
        if let Some(v) = std::env::var("TETHER_TEST_LOSS").ok().and_then(|v| v.parse().ok()) {
            s.loss = v;
        }
        if let Some(v) = std::env::var("TETHER_TCP_RX").ok().and_then(|v| v.parse().ok()) {
            s.tcp_rx = v;
        }
        if let Some(v) = std::env::var("TETHER_TCP_TX").ok().and_then(|v| v.parse().ok()) {
            s.tcp_tx = v;
        }
        if let Some(v) = std::env::var("TETHER_TCP_RX_MIN").ok().and_then(|v| v.parse().ok()) {
            s.tcp_rx_min = v;
        }
        if let Some(v) = std::env::var("TETHER_TCP_TX_MIN").ok().and_then(|v| v.parse().ok()) {
            s.tcp_tx_min = v;
        }
        s.tcp_rx_min = s.tcp_rx_min.min(s.tcp_rx);
        s.tcp_tx_min = s.tcp_tx_min.min(s.tcp_tx);
        s
    }
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub key: [u8; 32],
    pub address: IpAddr,
}

enum Cmd {
    SetPeers(Vec<Peer>, SyncSender<Result<(), String>>),
    Stats(SyncSender<String>),
    Diag(SyncSender<String>),
    Boost(SyncSender<bool>),
    SpeedTestDone(String),
    Stop,
}

pub struct Server {
    tx: Sender<Cmd>,
    waker: Arc<Waker>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start(hosts: Vec<IpAddr>, port: u16, key: [u8; 32], settings: Settings) -> Result<Server, String> {
        if hosts.is_empty() {
            return Err("no address to listen on".into());
        }
        if hosts.len() > 8 {
            return Err(format!("too many listen addresses: {} (max 8)", hosts.len()));
        }
        let poll = Poll::new().map_err(|e| e.to_string())?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKER).map_err(|e| e.to_string())?);
        let mut wg = Vec::new();
        let mut port = port;
        for (i, host) in hosts.iter().enumerate() {
            let s = listen(*host, port, settings.bound_interface)?;
            if i == 0 {
                port = s.local_addr().map_err(|e| e.to_string())?.port();
            }
            let mut s = UdpSocket::from_std(s);
            poll.registry().register(&mut s, Token(WG_BASE + i), Interest::READABLE).map_err(|e| e.to_string())?;
            wg.push(s);
        }
        crate::diag::process_start();
        sys::raise_fd_limit();
        let (tx, rx) = mpsc::channel();
        let core = Core::new(poll, wg, key, settings);
        let thread = std::thread::Builder::new()
            .name("tether".into())
            .spawn(move || core.run(rx))
            .map_err(|e| e.to_string())?;
        Ok(Server { tx, waker, thread: Some(thread) })
    }

    fn ask<T>(&self, make: impl FnOnce(SyncSender<T>) -> Cmd) -> Option<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.tx.send(make(tx)).ok()?;
        self.waker.wake().ok()?;
        rx.recv().ok()
    }

    pub fn set_peers(&self, peers: Vec<Peer>) -> Result<(), String> {
        self.ask(|r| Cmd::SetPeers(peers, r)).unwrap_or_else(|| Err("the server stopped".into()))
    }
    pub fn stats(&self) -> Option<String> {
        self.ask(Cmd::Stats)
    }
    pub fn diagnostics(&self) -> Option<String> {
        self.ask(Cmd::Diag)
    }
    /// The extension's speed test result, for the device that asked (speedtest.rs).
    pub fn speedtest_done(&self, result: String) {
        let _ = self.tx.send(Cmd::SpeedTestDone(result));
        let _ = self.waker.wake();
    }
    pub fn boost(&self) -> i32 {
        self.ask(Cmd::Boost).map_or(0, |b| b as i32)
    }
    /// Once it returns, every socket the server had for the devices is closed.
    pub fn stop(mut self) {
        let _ = self.tx.send(Cmd::Stop);
        let _ = self.waker.wake();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            let _ = self.tx.send(Cmd::Stop);
            let _ = self.waker.wake();
            let _ = t.join();
        }
    }
}

/// A WireGuard socket on host. In a VPN extension a socket on the hotspot address binds without
/// error and hears nothing unless it's also tied to the hotspot's interface.
fn listen(host: IpAddr, port: u16, bound: bool) -> Result<std::net::UdpSocket, String> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(SocketAddr::new(host, port)), Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| e.to_string())?;
    if bound {
        let index = sys::interface_with(host)?;
        sys::pin(&s, host.is_ipv6(), index)?;
    }
    // Room for a burst while the one thread is busy elsewhere (iOS allows up to 8 MB; Linux caps
    // it at rmem_max). Best effort.
    let _ = s.set_recv_buffer_size(4 << 20);
    s.bind(&SocketAddr::new(host, port).into()).map_err(|e| format!("listen udp {host}:{port}: {e}"))?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok(s.into())
}

pub struct PeerState {
    pub key: [u8; 32],
    pub addr: IpAddr,
    pub tunn: Tunn,
    /// Where the device was last heard, and on which of the sockets.
    endpoint: Option<(SocketAddr, usize)>,
    pub rx: u64,
    pub tx: u64,
}

/// smoltcp's side of the tunnel: what the devices sent waits in rx, what smoltcp sends goes to tx.
pub struct VDev {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: VecDeque<Vec<u8>>,
}

pub struct VRx(Vec<u8>);
pub struct VTx<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for VRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for VTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl phy::Device for VDev {
    type RxToken<'a> = VRx;
    type TxToken<'a> = VTx<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(VRx, VTx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((VRx(p), VTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<VTx<'_>> {
        if self.tx.len() >= QUEUE_LEN {
            return None; // the WireGuard socket is behind: smoltcp sends it later
        }
        Some(VTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        // WireGuard authenticates every packet, so a checksum can't be wrong by the time it gets
        // here. Computed for what goes out, not checked on what comes in.
        let mut sum = ChecksumCapabilities::default();
        sum.ipv4 = Checksum::Tx;
        sum.tcp = Checksum::Tx;
        sum.udp = Checksum::Tx;
        c.checksum = sum;
        c
    }
}

pub struct Core {
    pub poll: Poll,
    pub settings: Settings,
    static_private: StaticSecret,
    static_public: PublicKey,
    limiter: Arc<RateLimiter>,
    wg: Vec<UdpSocket>,
    /// The WireGuard sockets that refused a send and wait for writable.
    wg_blocked: bool,
    pub peers: HashMap<u32, PeerState>,
    by_key: HashMap<[u8; 32], u32>,
    by_addr: HashMap<IpAddr, u32>,
    next_index: u32,
    /// The router's tunnel address: the device that sends for the private ranges' clients.
    pub router: Option<IpAddr>,
    /// A flow from one of the router's clients started since it got the role.
    pub routed: bool,
    refused: Option<(IpAddr, Instant)>,
    pub iface: Interface,
    pub dev: VDev,
    pub sockets: SocketSet<'static>,
    pub tcp: crate::tcp::Tcp,
    pub udp: crate::udp::Cones,
    pub pings: crate::icmp::Pinger,
    /// Remote hosts reached lately, for the stats' `destinations` (patch 0032).
    pub dests: net::Dests,
    pub up: u64,
    pub down: u64,
    ip_id: u16,
    pub started: SystemTime,
    pub epoch: Instant,
    /// Packets for devices, encrypted, waiting for a WireGuard socket to take them.
    outq: VecDeque<(Vec<u8>, SocketAddr, usize)>,
    buf: Vec<u8>,
    out: Vec<u8>,
    pub scratch: Vec<u8>,
    frags: net::Reassembly,
    #[allow(dead_code)]
    rng: u64,
    #[allow(dead_code)]
    q_at: Instant,
    #[allow(dead_code)]
    q_level: f64,
    stopping: bool,
}

impl Core {
    fn new(poll: Poll, wg: Vec<UdpSocket>, key: [u8; 32], settings: Settings) -> Core {
        let static_private = StaticSecret::from(key);
        let static_public = PublicKey::from(&static_private);
        let limiter = Arc::new(RateLimiter::new(&static_public, 10));
        let mut dev = VDev { rx: VecDeque::new(), tx: VecDeque::new() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(7, |d| d.as_nanos() as u64);
        let epoch = Instant::now();
        let mut iface = Interface::new(config, &mut dev, smoltcp::time::Instant::from_millis(0));
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 7, 0, 1)), 24));
            let _ = a.push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)), 128));
        });
        // Take packets for any address and answer as that address: a transparent proxy.
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 7, 0, 1));
        let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        Core {
            poll,
            settings,
            static_private,
            static_public,
            limiter,
            wg,
            wg_blocked: false,
            peers: HashMap::new(),
            by_key: HashMap::new(),
            by_addr: HashMap::new(),
            next_index: 1,
            router: None,
            routed: false,
            refused: None,
            iface,
            dev,
            sockets: SocketSet::new(vec![]),
            tcp: Default::default(),
            udp: Default::default(),
            pings: Default::default(),
            dests: Default::default(),
            up: 0,
            down: 0,
            ip_id: 0,
            started: SystemTime::now(),
            epoch,
            outq: VecDeque::new(),
            buf: vec![0u8; 65536],
            out: vec![0u8; 65536 + 64],
            scratch: vec![0u8; 65536],
            frags: Default::default(),
            rng: 0x2545_f491_4f6c_dd1d,
            q_at: Instant::now(),
            q_level: 0.0,
            stopping: false,
        }
    }

    pub fn now(&self) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros(self.epoch.elapsed().as_micros() as i64)
    }

    /// Minutes since the core started, for `dests`.
    pub fn minute(&self) -> u64 {
        self.epoch.elapsed().as_secs() / 60
    }

    pub fn next_ip_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }

    fn run(mut self, rx: Receiver<Cmd>) {
        let mut events = Events::with_capacity(256);
        let mut next_tick = Instant::now() + Duration::from_secs(1);
        loop {
            let now = Instant::now();
            let mut timeout = next_tick.saturating_duration_since(now);
            let t = self.now();
            if let Some(d) = self.iface.poll_delay(t, &self.sockets) {
                timeout = timeout.min(Duration::from_micros(d.total_micros()));
            }
            if let Err(e) = self.poll.poll(&mut events, Some(timeout))
                && e.kind() != io::ErrorKind::Interrupted
            {
                eprintln!("tether: poll: {e}");
                std::thread::sleep(Duration::from_millis(10));
            }
            for ev in events.iter() {
                let t = ev.token().0;
                match t {
                    0 => {
                        while let Ok(cmd) = rx.try_recv() {
                            self.command(cmd);
                        }
                    }
                    t if (WG_BASE..WG_BASE + 8).contains(&t) => {
                        if ev.is_writable() {
                            self.flush_out();
                        }
                        if ev.is_readable() {
                            self.read_wg(t - WG_BASE);
                        }
                    }
                    16 => self.ping_readable(),
                    t if (TCP_BASE..CONE_BASE).contains(&t) => self.tcp_event(t - TCP_BASE, ev.is_readable(), ev.is_writable(), ev.is_error() || ev.is_read_closed() || ev.is_write_closed()),
                    t if (CONE_BASE..PROBE_BASE).contains(&t) => self.cone_readable(t - CONE_BASE),
                    t if (PROBE_BASE..DRAIN_BASE).contains(&t) => self.probe_event(t - PROBE_BASE),
                    t if t >= DRAIN_BASE => self.drain_event(t - DRAIN_BASE),
                    _ => {}
                }
            }
            if self.stopping {
                self.close_all();
                return;
            }
            self.run_stack();
            if Instant::now() >= next_tick {
                next_tick = Instant::now() + Duration::from_secs(1);
                self.tick();
                self.run_stack();
            }
        }
    }

    fn command(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::SetPeers(peers, r) => {
                let res = self.set_peers(peers);
                let _ = r.send(res);
            }
            Cmd::Stats(r) => {
                let _ = r.send(diag::stats(self).to_string());
            }
            Cmd::Diag(r) => {
                let _ = r.send(diag::report(self));
            }
            Cmd::Boost(r) => {
                let _ = r.send(sys::boost_thread());
            }
            Cmd::SpeedTestDone(result) => self.speedtest_done(result),
            Cmd::Stop => self.stopping = true,
        }
    }

    /// Runs smoltcp until it has nothing more to do: its packets go out, and every connection
    /// moves what it can between smoltcp and its iPhone socket.
    pub fn run_stack(&mut self) {
        for _ in 0..8 {
            let t = self.now();
            self.iface.poll(t, &mut self.dev, &mut self.sockets);
            self.flush_stack();
            if !self.pump_all() {
                break;
            }
        }
    }

    /// Encrypts what smoltcp sent and hands it to the WireGuard sockets.
    fn flush_stack(&mut self) {
        while let Some(p) = self.dev.tx.pop_front() {
            self.to_device(&p);
        }
    }

    /// The peer that packets for dst go to: the device with that tunnel address, or the router for
    /// its clients.
    fn peer_for(&self, dst: IpAddr) -> Option<u32> {
        if let Some(i) = self.by_addr.get(&dst) {
            return Some(*i);
        }
        let r = self.router?;
        if net::in_routed_nets(dst) { self.by_addr.get(&r).copied() } else { None }
    }

    /// Sends an IP packet to its device.
    pub fn to_device(&mut self, p: &[u8]) {
        #[cfg(not(target_os = "ios"))]
        if self.settings.loss > 0 {
            // Tests: drop this share (per 10,000) of what goes to the devices, like a lossy Wi-Fi hop.
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            if self.rng % 10_000 < self.settings.loss {
                return;
            }
        }
        #[cfg(not(target_os = "ios"))]
        if let Some((pps, cap)) = self.settings.queue {
            // Tests: a bottleneck queue toward the devices (the phone's Wi-Fi), drained at pps
            // packets a second, holding cap; past it a send fails like ENOBUFS.
            let now = Instant::now();
            let el = now.duration_since(self.q_at).as_secs_f64();
            self.q_at = now;
            self.q_level = (self.q_level - el * pps).max(0.0);
            if self.q_level + 1.0 > cap {
                DIAG.lock().unwrap().wg_send_failed += 1;
                return;
            }
            self.q_level += 1.0;
        }
        let Some((_, dst)) = net::addresses(p) else { return };
        let Some(i) = self.peer_for(dst) else { return };
        let Some(peer) = self.peers.get_mut(&i) else { return };
        match peer.tunn.encapsulate(p, &mut self.out) {
            TunnResult::WriteToNetwork(b) => {
                if let Some((ep, via)) = peer.endpoint {
                    peer.tx += b.len() as u64;
                    let n = b.len();
                    send_wg(&self.wg, &mut self.outq, &mut self.wg_blocked, &self.poll, &self.out[..n], ep, via);
                }
            }
            TunnResult::Err(_) | TunnResult::Done => {}
            _ => {}
        }
    }

    /// Sends a packet the server built itself, unless the queue to the devices is full.
    pub fn inject(&mut self, packets: &[Vec<u8>]) {
        for p in packets {
            if self.outq.len() >= QUEUE_LEN {
                DIAG.lock().unwrap().to_device_dropped += 1;
                continue;
            }
            self.to_device(p);
        }
    }

    fn flush_out(&mut self) {
        while let Some((b, ep, via)) = self.outq.pop_front() {
            match self.wg[via].send_to(&b, ep) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.outq.push_front((b, ep, via));
                    return;
                }
                Err(e) => wg_send_failed(&e),
            }
        }
        if self.wg_blocked {
            self.wg_blocked = false;
            for (i, s) in self.wg.iter_mut().enumerate() {
                let _ = self.poll.registry().reregister(s, Token(WG_BASE + i), Interest::READABLE);
            }
        }
    }

    fn read_wg(&mut self, via: usize) {
        let mut n = 0;
        loop {
            let (len, from) = match self.wg[via].recv_from(&mut self.buf) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break, // e.g. ECONNREFUSED from an ICMP error: nothing to do
            };
            let from = SocketAddr::new(unmap(from.ip()), from.port());
            self.datagram(len, from, via);
            n += 1;
            if n % READ_BATCH == 0 {
                self.run_stack();
            }
        }
    }

    /// One datagram from a device's WireGuard.
    fn datagram(&mut self, len: usize, from: SocketAddr, via: usize) {
        let Ok(packet) = Tunn::parse_incoming_packet(&self.buf[..len]) else { return };
        let index = match packet {
            Packet::HandshakeInit(ref p) => {
                let Ok(half) = parse_handshake_anon(&self.static_private, &self.static_public, p) else { return };
                match self.by_key.get(&half.peer_static_public) {
                    Some(i) => *i,
                    None => return,
                }
            }
            Packet::HandshakeResponse(ref p) => p.receiver_idx >> 8,
            Packet::PacketCookieReply(ref p) => p.receiver_idx >> 8,
            Packet::PacketData(ref p) => p.receiver_idx >> 8,
        };
        let Some(peer) = self.peers.get_mut(&index) else { return };
        let mut first = true;
        loop {
            let datagram: &[u8] = if first { &self.buf[..len] } else { &[] };
            let r = peer.tunn.decapsulate(Some(from.ip()), datagram, &mut self.out);
            match r {
                TunnResult::WriteToNetwork(b) => {
                    // A cookie reply (type 3) answers an unauthenticated packet under load, so it
                    // doesn't move the device's endpoint.
                    if first && b.first() != Some(&3) {
                        peer.rx += len as u64;
                        peer.endpoint = Some((from, via));
                    }
                    peer.tx += b.len() as u64;
                    let n = b.len();
                    send_wg(&self.wg, &mut self.outq, &mut self.wg_blocked, &self.poll, &self.out[..n], from, via);
                    first = false;
                }
                TunnResult::WriteToTunnelV4(b, src) => {
                    let n = b.len();
                    peer.rx += len as u64;
                    peer.endpoint = Some((from, via));
                    let addr = peer.addr;
                    // The packet moves out of `out`, which the next encryption reuses.
                    let p = self.out[..n].to_vec();
                    self.from_device(addr, IpAddr::V4(src), p);
                    return;
                }
                TunnResult::WriteToTunnelV6(b, src) => {
                    let n = b.len();
                    peer.rx += len as u64;
                    peer.endpoint = Some((from, via));
                    let addr = peer.addr;
                    let p = self.out[..n].to_vec();
                    self.from_device(addr, IpAddr::V6(src), p);
                    return;
                }
                TunnResult::Done => {
                    if first {
                        peer.rx += len as u64;
                        peer.endpoint = Some((from, via));
                    }
                    return;
                }
                TunnResult::Err(_) => return,
            }
        }
    }

    /// The owner of a packet from src: the device itself, or the router for a client behind it.
    /// None when nobody may send from src.
    pub fn owner(&self, src: IpAddr) -> Option<IpAddr> {
        if self.by_addr.contains_key(&src) {
            return Some(src);
        }
        let r = self.router?;
        if net::in_routed_nets(src) { Some(r) } else { None }
    }

    /// A decrypted packet from the device at addr, sent from src.
    fn from_device(&mut self, addr: IpAddr, src: IpAddr, p: Vec<u8>) {
        if src != addr {
            if !(self.router == Some(addr) && net::in_routed_nets(src)) {
                // Only a router sends for others. IPv6 doesn't count: a laptop routes IPv6 into
                // the tunnel from its Wi-Fi address. The packet is dropped either way.
                if src.is_ipv4() && net::in_routed_nets(src) {
                    self.make_router(addr);
                }
                return;
            }
        }
        match p.first().map(|b| b >> 4) {
            Some(4) => self.ipv4(addr, p),
            Some(6) => self.ipv6(p),
            _ => {}
        }
    }

    fn ipv4(&mut self, owner: IpAddr, p: Vec<u8>) {
        if p.len() < 20 {
            return;
        }
        let ihl = ((p[0] & 0xf) as usize) * 4;
        let total = u16::from_be_bytes([p[2], p[3]]) as usize;
        if ihl < 20 || total < ihl || total > p.len() {
            return;
        }
        let frag = u16::from_be_bytes([p[6], p[7]]);
        let p = if frag & 0x3fff != 0 {
            // A datagram bigger than the MTU: UDP or ping, since TCP keeps to its MSS.
            match self.frags.add(&p[..total], ihl) {
                Some(whole) => whole,
                None => return,
            }
        } else {
            p
        };
        let total = u16::from_be_bytes([p[2], p[3]]) as usize;
        let ihl = ((p[0] & 0xf) as usize) * 4;
        if ihl < 20 || total < ihl || total > p.len() {
            return;
        }
        let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
        let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
        match p[9] {
            6 => self.tcp_packet(owner, p),
            17 => {
                if total >= ihl + 8 {
                    let sport = u16::from_be_bytes([p[ihl], p[ihl + 1]]);
                    let dport = u16::from_be_bytes([p[ihl + 2], p[ihl + 3]]);
                    let ulen = (u16::from_be_bytes([p[ihl + 4], p[ihl + 5]]) as usize).clamp(8, total - ihl);
                    self.udp_packet(
                        std::net::SocketAddrV4::new(src, sport),
                        std::net::SocketAddrV4::new(dst, dport),
                        &p[ihl + 8..ihl + ulen],
                    );
                }
            }
            1 => {
                let m = &p[ihl..total];
                self.ping_packet(src, dst, m);
            }
            _ => {}
        }
    }

    fn ipv6(&mut self, p: Vec<u8>) {
        // TCP only, like the Go server: a device's tunnel address is IPv4.
        if p.len() >= 40 && p[6] == 6 {
            let owner = match net::addresses(&p).and_then(|(s, _)| self.owner(s)) {
                Some(o) => o,
                None => return,
            };
            self.tcp_packet(owner, p);
        }
    }

    /// Gives the private ranges to the device at addr. It takes them from the router before only
    /// once that one is offline or has carried nothing for a client.
    fn make_router(&mut self, addr: IpAddr) {
        if self.router == Some(addr) || !self.by_addr.contains_key(&addr) {
            return;
        }
        if let Some((r, at)) = self.refused
            && r == addr
            && at.elapsed() < REFUSED_FOR
        {
            return;
        }
        if let Some(r) = self.router
            && self.routed
            && self.online(r)
        {
            self.refused = Some((addr, Instant::now()));
            return;
        }
        // The old router loses its clients' connections, or their UDP flows would still count as
        // its own.
        if let Some(old) = self.router.take() {
            self.close_flows(old);
        }
        self.router = Some(addr);
        self.routed = false;
    }

    fn online(&self, addr: IpAddr) -> bool {
        self.by_addr
            .get(&addr)
            .and_then(|i| self.peers.get(i))
            .and_then(|p| p.tunn.time_since_last_handshake())
            .is_some_and(|d| d < ONLINE_WITHIN)
    }

    /// The last handshake of a peer, as a time.
    pub fn handshake(p: &PeerState) -> Option<SystemTime> {
        p.tunn.time_since_last_handshake().map(|d| SystemTime::now() - d)
    }

    pub fn connected(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .peers
            .values()
            .filter(|p| p.tunn.time_since_last_handshake().is_some_and(|d| d < ONLINE_WITHIN))
            .map(|p| p.addr.to_string())
            .collect();
        v.sort();
        v
    }

    /// Makes the allowed devices exactly these. Only the ones that changed are touched. A removed
    /// device's open connections are closed, so a device that gets its address later can't
    /// receive them.
    fn set_peers(&mut self, peers: Vec<Peer>) -> Result<(), String> {
        let want: HashMap<[u8; 32], IpAddr> = peers.iter().map(|p| (p.key, p.address)).collect();
        let mut closing = Vec::new();
        let old: Vec<(u32, [u8; 32], IpAddr)> = self.peers.iter().map(|(i, p)| (*i, p.key, p.addr)).collect();
        for (i, key, addr) in old {
            if want.get(&key) != Some(&addr) {
                self.peers.remove(&i);
                self.by_key.remove(&key);
                if self.by_addr.get(&addr) == Some(&i) {
                    self.by_addr.remove(&addr);
                }
                closing.push(addr);
                if self.router == Some(addr) {
                    self.router = None;
                    self.routed = false;
                }
            }
        }
        for p in peers {
            if self.by_key.contains_key(&p.key) {
                continue;
            }
            let index = self.next_index;
            self.next_index = (self.next_index + 1) & 0x00ff_ffff;
            if self.next_index == 0 {
                self.next_index = 1;
            }
            let tunn = Tunn::new(
                self.static_private.clone(),
                PublicKey::from(p.key),
                None,
                None,
                index,
                Some(self.limiter.clone()),
            );
            self.peers.insert(index, PeerState { key: p.key, addr: p.address, tunn, endpoint: None, rx: 0, tx: 0 });
            self.by_key.insert(p.key, index);
            self.by_addr.insert(p.address, index);
        }
        for addr in closing {
            self.close_flows(addr);
        }
        self.run_stack();
        Ok(())
    }

    /// Closes every connection, cone and ping of the device at addr.
    fn close_flows(&mut self, addr: IpAddr) {
        self.tcp_close_owner(addr);
        self.cones_close_owner(addr);
        self.pings_forget_owner(addr);
    }

    /// Once a second: WireGuard's timers, the dials that took too long, idle cones, old pings.
    fn tick(&mut self) {
        self.limiter.reset_count();
        self.frags.expire();
        let indexes: Vec<u32> = self.peers.keys().copied().collect();
        for i in indexes {
            let Some(peer) = self.peers.get_mut(&i) else { continue };
            if let TunnResult::WriteToNetwork(b) = peer.tunn.update_timers(&mut self.out)
                && let Some((ep, via)) = peer.endpoint
            {
                peer.tx += b.len() as u64;
                let n = b.len();
                send_wg(&self.wg, &mut self.outq, &mut self.wg_blocked, &self.poll, &self.out[..n], ep, via);
            }
        }
        self.tcp_tick();
        self.cones_tick();
        self.pings_tick();
    }

    /// How long a cone lasts without the device sending. A DNS-only cone that got its answer is
    /// done: a lookup takes a new port every time.
    pub fn cone_idle(dns_only: bool, answered: bool) -> Duration {
        match (dns_only, answered) {
            (true, true) => DNS_ANSWERED_IDLE,
            (true, false) => DNS_IDLE,
            _ => UDP_IDLE,
        }
    }

    fn close_all(&mut self) {
        let owners: Vec<IpAddr> = self.by_addr.keys().copied().collect();
        for a in owners {
            self.close_flows(a);
        }
        self.tcp_close_all();
        self.cones_close_all();
        self.pings_close();
    }
}

fn send_wg(
    wg: &[UdpSocket],
    outq: &mut VecDeque<(Vec<u8>, SocketAddr, usize)>,
    blocked: &mut bool,
    poll: &Poll,
    b: &[u8],
    ep: SocketAddr,
    via: usize,
) {
    if !outq.is_empty() {
        if outq.len() < QUEUE_LEN {
            outq.push_back((b.to_vec(), ep, via));
        } else {
            DIAG.lock().unwrap().to_device_dropped += 1;
        }
        return;
    }
    match wg[via].send_to(b, ep) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            outq.push_back((b.to_vec(), ep, via));
            if !*blocked {
                *blocked = true;
                for (i, s) in wg.iter().enumerate() {
                    // mio's sockets need &mut to reregister; the fd is the same either way.
                    let mut fd = mio::unix::SourceFd(&std::os::fd::AsRawFd::as_raw_fd(s));
                    let _ = poll.registry().reregister(&mut fd, Token(WG_BASE + i), Interest::READABLE | Interest::WRITABLE);
                }
            }
        }
        Err(e) => wg_send_failed(&e),
    }
}

fn wg_send_failed(e: &io::Error) {
    let mut d = DIAG.lock().unwrap();
    d.wg_send_failed += 1;
    d.last_wg_send_error = Some(diag::Event::now(e.to_string()));
}

pub fn unmap(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(IpAddr::V6(v), IpAddr::V4),
        v => v,
    }
}
