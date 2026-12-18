//! TCP: smoltcp ends each device connection, and an iPhone socket makes it again. A SYN's dial
//! starts at once; smoltcp holds the SYN-ACK until the dial is made, and a refused dial is a reset,
//! so the device sees what it would from the host.
//!
//! No count caps: a router carries a whole house as one device. A SYN is refused only when the
//! extension is close to its memory limit (Settings::admit_floor). Each connection's buffers start
//! small and grow with its rate (tune), and shrink again when it slows or goes idle (tcp_tick), so
//! memory follows the bytes in flight, not the number of connections.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use mio::net::TcpStream;
use mio::{Interest, Token};
use slab::Slab;
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{self, State};
use smoltcp::wire::{IpAddress, IpEndpoint};

use crate::core::{Core, DIAL_TIMEOUT, DRAIN_BASE, MAX_IN_FLIGHT, Settings, TCP_BASE};
use crate::diag::{DIAG, Event};
use crate::net::{self, SERVER_ADDR, STATUS_PORT};
use crate::sys;

enum Phase {
    /// The iPhone-side connect is under way. The SYN-ACK waits for it.
    Dialing(Instant),
    Open,
    /// A connection to 10.7.0.1:80: the request's head so far, and where its answer is. GET
    /// /speedtest runs the extension's speed test and answers with its result (speedtest.rs);
    /// anything else gets the diagnostics (status.json).
    Status(Instant, Vec<u8>, Reply),
}

#[derive(PartialEq)]
enum Reply {
    Reading,
    /// Waits for the speed test's result from Swift (speedtest_done).
    Waiting,
    Sent,
}

pub struct Conn {
    handle: SocketHandle,
    owner: IpAddr,
    stream: Option<TcpStream>,
    phase: Phase,
    /// What the edge-triggered poll last said of the iPhone socket.
    readable: bool,
    writable: bool,
    remote_eof: bool,
    shut_wr: bool,
    /// When the remote last sent, or the device closed its side, whichever is later.
    heard: Instant,
    /// Aborted: removed once smoltcp has sent its reset.
    dead: bool,
    tuple: (SocketAddr, SocketAddr),
    /// Bytes moved up (device to remote) and down since `window` began (growing), and since the
    /// last tick and the one before (shrinking).
    window: Instant,
    win: [usize; 2],
    tick: [usize; 2],
    prev: [usize; 2],
    /// The most each buffer may grow to: the settings', or less when smoltcp refused a size
    /// (a device that didn't ask for window scaling can't be offered more than 64 KB).
    max: [usize; 2],
    /// Quiet for a second with nothing in flight: smoltcp's polls skip it (SocketSet::park) until
    /// a packet, an iPhone socket event or the next tick wakes it.
    parked: bool,
    /// Where its id is in Tcp::awake while it isn't parked.
    awake_at: usize,
}

/// A connection smoltcp is done with whose upload the iPhone socket hasn't taken yet.
struct Drain {
    owner: IpAddr,
    stream: TcpStream,
    pending: Vec<u8>,
    off: usize,
    until: Instant,
}

/// How long a connection the device has closed may wait for the remote's next byte.
const HALF_OPEN_WAIT: Duration = Duration::from_secs(60);

/// How long a closed connection's last upload may take to leave.
const DRAIN_WAIT: Duration = Duration::from_secs(120);

/// A buffer that moves half its size within this doubles: it holds at least 200 ms at the
/// connection's rate, so a device up to 200 ms away is never held back by the window.
const GROW_WINDOW: Duration = Duration::from_millis(100);

#[derive(Default)]
pub struct Tcp {
    conns: Slab<Conn>,
    drains: Slab<Drain>,
    by_tuple: HashMap<(SocketAddr, SocketAddr), usize>,
    /// Each device's connections being dialed, and all its connections, dialing or open.
    pub dials: HashMap<IpAddr, usize>,
    pub open: HashMap<IpAddr, usize>,
    dialing: usize,
    /// The connections that aren't parked, the ones pump_all looks at.
    awake: Vec<usize>,
    /// Reusable copy of `awake` for `pump_all` so it doesn't allocate per poll iteration.
    awake_scratch: Vec<usize>,
    /// Buffer bytes added since the last tick: what the footprint may not show yet, since a
    /// buffer's pages count once they're written.
    pending: usize,
    /// The speed test under way: the connection that asked for it, and when.
    speedtest: Option<(usize, Instant)>,
}

fn release(m: &mut HashMap<IpAddr, usize>, k: IpAddr) {
    if let Some(v) = m.get_mut(&k) {
        *v -= 1;
        if *v == 0 {
            m.remove(&k);
        }
    }
}

/// Counts what a connection moved, and doubles a buffer that moved half its size within
/// GROW_WINDOW, up to the most and while memory allows. True when a buffer grew.
fn tune(c: &mut Conn, sock: &mut tcp::Socket, s: &Settings, pending: &mut usize, moved: [usize; 2], now: Instant) -> bool {
    if now.duration_since(c.window) >= GROW_WINDOW {
        c.window = now;
        c.win = [0; 2];
    }
    let mut grew = false;
    for (i, &m) in moved.iter().enumerate() {
        c.win[i] += m;
        c.tick[i] += m;
        let cap = if i == 0 { sock.recv_capacity() } else { sock.send_capacity() };
        if c.win[i] * 2 < cap || cap >= c.max[i] {
            continue;
        }
        let new = (cap * 2).min(c.max[i]);
        if !room(s, *pending, new) {
            continue;
        }
        if if i == 0 { sock.resize_recv(new) } else { sock.resize_send(new) } {
            c.win[i] = 0;
            *pending += new - cap;
            grew = true;
        } else {
            c.max[i] = cap;
        }
    }
    grew
}

fn endpoint(a: SocketAddr) -> IpEndpoint {
    let addr = match a.ip() {
        IpAddr::V4(v) => IpAddress::Ipv4(v),
        IpAddr::V6(v) => IpAddress::Ipv6(v),
    };
    IpEndpoint::new(addr, a.port())
}

fn note_dial_error(e: String) {
    let mut d = DIAG.lock().unwrap();
    d.dial_failed += 1;
    d.last_dial_error = Some(Event::now(e));
}

/// Whether the process can take `extra` more bytes of buffer, besides the `pending` ones, and
/// stay above the grow floor.
fn room(s: &Settings, pending: usize, extra: usize) -> bool {
    sys::available_memory().is_none_or(|a| a.saturating_sub(pending as u64) >= s.grow_floor + extra as u64)
}

/// A buffer size for `need` bytes: twice it, a power of two, within min..=max.
fn sized(need: usize, min: usize, max: usize) -> usize {
    (need.saturating_mul(2)).next_power_of_two().clamp(min, max)
}

impl Core {
    /// The connections by smoltcp state, and the ones still draining an upload, for the diagnostics.
    pub fn tcp_states(&self) -> std::collections::BTreeMap<String, usize> {
        let mut m = std::collections::BTreeMap::new();
        for (_, c) in self.tcp.conns.iter() {
            let st = self.sockets.get::<tcp::Socket>(c.handle).state();
            let mut k = format!("{st}");
            if c.shut_wr && !c.remote_eof {
                k += " (device closed, waiting on remote)";
            }
            *m.entry(k).or_default() += 1;
        }
        if !self.tcp.drains.is_empty() {
            m.insert("draining".into(), self.tcp.drains.len());
        }
        m
    }

    pub fn tcp_count(&self) -> (usize, usize) {
        (self.tcp.open.values().sum(), self.tcp.dials.values().sum())
    }

    /// Connections smoltcp's polls skip for now (parked).
    pub fn tcp_parked(&self) -> usize {
        self.tcp.conns.iter().filter(|(_, c)| c.parked).count()
    }

    /// smoltcp's buffers across connections, receive and transmit, in bytes.
    pub fn tcp_buffers(&self) -> usize {
        self.tcp.conns.iter().map(|(_, c)| {
            let s = self.sockets.get::<tcp::Socket>(c.handle);
            s.recv_capacity() + s.send_capacity()
        }).sum()
    }

    /// A TCP packet from a device, owned by owner.
    pub fn tcp_packet(&mut self, owner: IpAddr, p: Vec<u8>) {
        let Some((src, dst)) = net::addresses(&p) else { return };
        let off = if p[0] >> 4 == 4 { ((p[0] & 0xf) as usize) * 4 } else { 40 };
        if p.len() < off + 14 {
            return;
        }
        let sport = u16::from_be_bytes([p[off], p[off + 1]]);
        let dport = u16::from_be_bytes([p[off + 2], p[off + 3]]);
        let flags = p[off + 13];
        let (syn, ack) = (flags & 0x02 != 0, flags & 0x10 != 0);
        let tuple = (SocketAddr::new(src, sport), SocketAddr::new(dst, dport));
        if let Some(&id) = self.tcp.by_tuple.get(&tuple) {
            if syn && matches!(self.tcp.conns[id].phase, Phase::Dialing(_)) {
                return; // sent again while the dial is under way
            }
            self.wake(id); // a parked socket would answer with a reset
            self.dev.rx.push_back(p);
            return;
        }
        if !syn || ack {
            self.dev.rx.push_back(p); // nothing has it: smoltcp answers with a reset
            return;
        }
        if self.tcp.dialing >= MAX_IN_FLIGHT {
            let mut d = DIAG.lock().unwrap();
            d.syn_dropped += 1;
            d.last_syn_dropped = Some(Event::now(format!("tcp {} -> {}: {} dials in flight", tuple.0, tuple.1, self.tcp.dialing)));
            return; // dropped, and the device sends it again
        }
        let minute = self.minute();
        self.dests.saw(dst, minute);
        let status = dst == IpAddr::V4(SERVER_ADDR) && dport == STATUS_PORT;
        if !status && !net::forwardable(dst) {
            self.dev.rx.push_back(p); // a reset
            return;
        }
        // Admission: memory, not counts. The diagnostics always get in.
        if !status
            && let Some(a) = sys::available_memory().map(|a| a.saturating_sub(self.tcp.pending as u64))
            && a < self.settings.admit_floor
        {
            let mut d = DIAG.lock().unwrap();
            d.tcp_refused += 1;
            d.last_tcp_refused = Some(Event::now(format!(
                "tcp {} -> {}: {:.1} MB available, under {:.1} MB, {} connections",
                tuple.0,
                tuple.1,
                a as f64 / 1048576.0,
                self.settings.admit_floor as f64 / 1048576.0,
                self.tcp.conns.len()
            )));
            drop(d);
            self.dev.rx.push_back(p); // a reset
            return;
        }
        let mut stream = None;
        if !status {
            match self.dial(tuple.1) {
                Ok(st) => stream = Some(st),
                Err(e) => {
                    note_dial_error(e);
                    self.dev.rx.push_back(p);
                    return;
                }
            }
        }
        // What came before goes through smoltcp first, so this SYN is the only one a listening
        // socket can take.
        let t = self.now();
        self.iface.poll(t, &mut self.dev, &mut self.sockets);
        // The diagnostics answer in one write, so their buffer is the whole size.
        let (rx, tx) = (self.settings.tcp_rx_min, if status { self.settings.tcp_tx } else { self.settings.tcp_tx_min });
        let mut sock = tcp::Socket::new(tcp::SocketBuffer::new(vec![0u8; rx]), tcp::SocketBuffer::new(vec![0u8; tx]));
        // The window scale of the largest receive buffer, so it can grow past 64 KB.
        sock.set_window_scale_capacity(self.settings.tcp_rx);
        sock.set_nagle_enabled(false);
        sock.set_congestion_control(tcp::CongestionControl::Cubic);
        // A device that leaves the hotspot never closes its connections. Keepalive finds them.
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(60)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
        sock.pause_synack(!status);
        if sock.listen(endpoint(tuple.1)).is_err() {
            return;
        }
        let handle = self.sockets.add(sock);
        self.tcp.pending += rx + tx;
        let phase = if status { Phase::Status(Instant::now() + Duration::from_secs(5), vec![], Reply::Reading) } else { Phase::Dialing(Instant::now() + DIAL_TIMEOUT) };
        let entry = self.tcp.conns.vacant_entry();
        let id = entry.key();
        if let Some(st) = stream.as_mut()
            && self.poll.registry().register(st, Token(TCP_BASE + id), Interest::READABLE | Interest::WRITABLE).is_err()
        {
            self.sockets.remove(handle);
            return;
        }
        entry.insert(Conn {
            handle,
            owner,
            stream,
            phase,
            readable: false,
            writable: false,
            remote_eof: false,
            shut_wr: false,
            heard: Instant::now(),
            dead: false,
            tuple,
            window: Instant::now(),
            win: [0; 2],
            tick: [0; 2],
            prev: [0; 2],
            max: [self.settings.tcp_rx, self.settings.tcp_tx],
            parked: false,
            awake_at: self.tcp.awake.len(),
        });
        self.tcp.awake.push(id);
        self.tcp.by_tuple.insert(tuple, id);
        *self.tcp.open.entry(owner).or_default() += 1;
        if !status {
            *self.tcp.dials.entry(owner).or_default() += 1;
            self.tcp.dialing += 1;
        }
        if src != owner {
            self.routed = true; // a client's connection through the router
        }
        self.dev.rx.push_back(p);
        let t = self.now();
        self.iface.poll(t, &mut self.dev, &mut self.sockets);
    }

    /// Starts the iPhone-side connection to dst.
    fn dial(&self, dst: SocketAddr) -> Result<TcpStream, String> {
        use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
        let mut to = dst;
        if let (Some(r), IpAddr::V4(v)) = (self.settings.remote, dst.ip())
            && v == r
        {
            to = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), dst.port());
        }
        let s = Socket::new(Domain::for_address(to), Type::STREAM, Some(Protocol::TCP)).map_err(|e| e.to_string())?;
        s.set_nonblocking(true).map_err(|e| e.to_string())?;
        let _ = s.set_tcp_nodelay(true);
        // A write to a socket the remote reset would raise SIGPIPE, which ends the extension: Go's
        // runtime ignores it, a Rust library has to ask per socket.
        #[cfg(target_vendor = "apple")]
        let _ = s.set_nosigpipe(true);
        // Keepalive that doesn't keep the radio awake: when the device closes first, the half-closed
        // connection waits for the remote, and a remote that silently went away would hold it forever.
        let _ = s.set_tcp_keepalive(
            &TcpKeepalive::new().with_time(Duration::from_secs(600)).with_interval(Duration::from_secs(30)).with_retries(4),
        );
        sys::CELLULAR.control(&s, to.is_ipv6())?;
        #[cfg(not(target_os = "ios"))]
        if let Some(n) = std::env::var("TETHER_TEST_SNDBUF").ok().and_then(|v| v.parse().ok()) {
            let _ = s.set_send_buffer_size(n); // tests: a remote path that takes little at a time
        }
        match s.connect(&to.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(format!("dial tcp {dst}: {e}")),
        }
        Ok(TcpStream::from_std(s.into()))
    }

    pub fn tcp_event(&mut self, id: usize, readable: bool, writable: bool, error: bool) {
        self.wake(id);
        let Some(c) = self.tcp.conns.get_mut(id) else { return };
        if c.dead {
            return;
        }
        if let Phase::Dialing(_) = c.phase {
            if !(writable || error) {
                return;
            }
            let st = c.stream.as_ref().unwrap();
            let failed = match st.take_error() {
                Ok(Some(e)) | Err(e) => Some(e.to_string()),
                Ok(None) => match st.peer_addr() {
                    Ok(_) => None,
                    Err(e) if e.kind() == io::ErrorKind::NotConnected => {
                        if error { Some("connection failed".into()) } else { return }
                    }
                    Err(e) => Some(e.to_string()),
                },
            };
            match failed {
                Some(e) => {
                    note_dial_error(format!("dial tcp {}: {e}", c.tuple.1));
                    self.kill(id);
                }
                None => {
                    DIAG.lock().unwrap().dial_ok += 1;
                    c.phase = Phase::Open;
                    c.readable = true;
                    c.writable = true;
                    let (owner, handle) = (c.owner, c.handle);
                    release(&mut self.tcp.dials, owner);
                    self.tcp.dialing -= 1;
                    self.sockets.get_mut::<tcp::Socket>(handle).pause_synack(false);
                }
            }
            return;
        }
        if readable || error {
            c.readable = true;
        }
        if writable || error {
            c.writable = true;
        }
    }

    /// Lets smoltcp's polls and pump_all see a parked connection again.
    fn wake(&mut self, id: usize) {
        if let Some(c) = self.tcp.conns.get_mut(id)
            && c.parked
        {
            c.parked = false;
            c.awake_at = self.tcp.awake.len();
            self.tcp.awake.push(id);
            self.sockets.park(c.handle, false);
        }
    }

    /// Takes a quiet connection out of smoltcp's polls and pump_all, see Conn::parked.
    fn park(&mut self, id: usize) {
        let c = &mut self.tcp.conns[id];
        if !c.parked {
            c.parked = true;
            self.sockets.park(c.handle, true);
            let at = c.awake_at;
            self.unlist(at);
        }
    }

    /// Takes the entry at `at` out of the awake list; the last one moves into its place.
    fn unlist(&mut self, at: usize) {
        self.tcp.awake.swap_remove(at);
        if let Some(&moved) = self.tcp.awake.get(at) {
            self.tcp.conns[moved].awake_at = at;
        }
    }

    /// Takes a connection out of the tables (its smoltcp socket stays to the caller).
    fn take(&mut self, id: usize) -> Conn {
        let c = self.tcp.conns.remove(id);
        if !c.parked {
            self.unlist(c.awake_at);
        }
        self.tcp.by_tuple.remove(&c.tuple);
        c
    }

    /// Aborts a connection: a reset to the device, the iPhone socket closed.
    fn kill(&mut self, id: usize) {
        self.wake(id);
        let Some(c) = self.tcp.conns.get_mut(id) else { return };
        if c.dead {
            return;
        }
        c.dead = true;
        if let Phase::Dialing(_) = c.phase {
            release(&mut self.tcp.dials, c.owner);
            self.tcp.dialing -= 1;
        }
        c.phase = Phase::Open;
        if let Some(mut st) = c.stream.take() {
            let _ = self.poll.registry().deregister(&mut st);
        }
        self.sockets.get_mut::<tcp::Socket>(c.handle).abort();
    }

    fn remove(&mut self, id: usize) {
        if self.tcp.conns.get(id).is_none() {
            return;
        }
        if !self.tcp.conns[id].dead {
            self.kill(id);
        }
        let c = self.take(id);
        release(&mut self.tcp.open, c.owner);
        self.sockets.remove(c.handle);
    }

    /// Moves what each connection can between smoltcp and its iPhone socket. True when smoltcp has
    /// something new to send.
    pub fn pump_all(&mut self) -> bool {
        let mut changed = false;
        let now = Instant::now();
        let mut ids = std::mem::take(&mut self.tcp.awake_scratch);
        ids.clear();
        ids.extend_from_slice(&self.tcp.awake);
        for &id in &ids {
            if self.tcp.conns.contains(id) {
                changed |= self.pump(id, now);
            }
        }
        self.tcp.awake_scratch = ids;
        changed
    }

    fn pump(&mut self, id: usize, now: Instant) -> bool {
        let c = &mut self.tcp.conns[id];
        let sock = self.sockets.get_mut::<tcp::Socket>(c.handle);
        if c.dead {
            if sock.state() == State::Closed {
                self.remove(id);
            }
            return false;
        }
        if let Phase::Status(..) = c.phase {
            return self.pump_status(id);
        }
        if let Phase::Dialing(_) = c.phase {
            // A reset from the device sends smoltcp's socket back to listening, or closes it.
            if matches!(sock.state(), State::Closed | State::Listen) {
                // the device gave up (a reset)
                self.kill(id);
                self.remove(id);
            }
            return false;
        }
        let mut changed = false;
        let mut failed = false;
        let mut moved = [0usize; 2];
        let st = c.stream.as_mut().unwrap();
        // device -> remote
        while c.writable && sock.can_recv() {
            match sock.recv(|b| match st.write(b) {
                Ok(n) => (n, Ok(n)),
                Err(e) => (0, Err(e)),
            }) {
                Ok(Ok(0)) => {
                    failed = true;
                    break;
                }
                Ok(Ok(n)) => {
                    self.up += n as u64;
                    moved[0] += n;
                    changed = true;
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => c.writable = false,
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(_)) => {
                    failed = true;
                    break;
                }
                Err(_) => break,
            }
        }
        // The device closed its side: pass it on as a half close.
        if !c.shut_wr && !failed && sock.recv_queue() == 0 && matches!(sock.state(), State::CloseWait | State::LastAck | State::Closing | State::TimeWait) {
            c.shut_wr = true;
            c.heard = Instant::now();
            let _ = st.shutdown(std::net::Shutdown::Write);
        }
        // remote -> device
        while !failed && c.readable && !c.remote_eof && sock.can_send() {
            match sock.send(|b| match st.read(b) {
                Ok(n) => (n, Ok(n)),
                Err(e) => (0, Err(e)),
            }) {
                Ok(Ok(0)) => {
                    c.remote_eof = true;
                    sock.close();
                    changed = true;
                }
                Ok(Ok(n)) => {
                    self.down += n as u64;
                    moved[1] += n;
                    c.heard = now;
                    changed = true;
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => c.readable = false,
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(_)) => failed = true,
                Err(_) => break,
            }
        }
        if moved != [0, 0] && tune(c, sock, &self.settings, &mut self.tcp.pending, moved, now) {
            changed = true; // more room: the window opens, or the remote's next bytes fit
        }
        let state = sock.state();
        if failed {
            self.kill(id);
            return true;
        }
        if matches!(state, State::Closed | State::TimeWait | State::Listen) {
            // A reset from the device, or both sides closed. What smoltcp acknowledged to the device
            // and the iPhone socket hasn't taken yet moves out of smoltcp now, before a timer of
            // its (TIME-WAIT's end) can drop it, and goes on to the socket from there.
            let mut pending = Vec::new();
            while sock.can_recv() {
                if sock.recv(|b| {
                    pending.extend_from_slice(b);
                    (b.len(), ())
                })
                .is_err()
                {
                    break;
                }
            }
            let c = &mut self.tcp.conns[id];
            c.dead = true;
            let stream = c.stream.take();
            let owner = c.owner;
            match stream {
                Some(st) if !pending.is_empty() => {
                    let c = self.take(id);
                    self.sockets.remove(c.handle);
                    self.start_drain(owner, st, pending); // counted as the device's until it's done
                }
                Some(mut st) => {
                    let _ = self.poll.registry().deregister(&mut st);
                    self.remove_quiet(id);
                }
                None => self.remove_quiet(id),
            }
        }
        changed
    }

    fn start_drain(&mut self, owner: IpAddr, mut stream: TcpStream, pending: Vec<u8>) {
        let entry = self.tcp.drains.vacant_entry();
        let did = entry.key();
        if self.poll.registry().reregister(&mut stream, Token(DRAIN_BASE + did), Interest::WRITABLE).is_err() {
            release(&mut self.tcp.open, owner);
            return;
        }
        entry.insert(Drain { owner, stream, pending, off: 0, until: Instant::now() + DRAIN_WAIT });
        self.drain_event(did);
    }

    /// Writes what's left of a closed connection's upload to its iPhone socket, then closes it.
    pub fn drain_event(&mut self, did: usize) {
        let Some(d) = self.tcp.drains.get_mut(did) else { return };
        let mut done = false;
        while d.off < d.pending.len() {
            match d.stream.write(&d.pending[d.off..]) {
                Ok(0) => {
                    done = true;
                    break;
                }
                Ok(n) => {
                    d.off += n;
                    self.up += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    done = true;
                    break;
                }
            }
        }
        if d.off >= d.pending.len() {
            let _ = d.stream.shutdown(std::net::Shutdown::Write);
            done = true;
        }
        if done {
            self.end_drain(did);
        }
    }

    fn end_drain(&mut self, did: usize) {
        let mut d = self.tcp.drains.remove(did);
        let _ = self.poll.registry().deregister(&mut d.stream);
        release(&mut self.tcp.open, d.owner);
    }

    /// Removes a connection smoltcp has finished with, without a reset.
    fn remove_quiet(&mut self, id: usize) {
        let c = self.take(id);
        release(&mut self.tcp.open, c.owner);
        self.sockets.remove(c.handle);
    }

    fn pump_status(&mut self, id: usize) -> bool {
        let handle = self.tcp.conns[id].handle;
        let sock = self.sockets.get_mut::<tcp::Socket>(handle);
        if sock.state() == State::Closed || sock.state() == State::TimeWait {
            self.tcp.conns[id].dead = true;
            self.remove_quiet(id);
            return false;
        }
        let Phase::Status(_, ref mut head, ref reply) = self.tcp.conns[id].phase else { return false };
        if *reply != Reply::Reading {
            return false;
        }
        while sock.can_recv() {
            let _ = sock.recv(|b| {
                let n = b.len().min(4096 - head.len().min(4096));
                head.extend_from_slice(&b[..n]);
                (b.len(), ())
            });
        }
        let done = head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() >= 4096 || !sock.may_recv();
        if !done || !sock.may_send() {
            return false;
        }
        let (code, body) = match crate::speedtest::query(head) {
            Some(q) => match self.speedtest_start(id, &q) {
                Some(answer) => answer,
                None => return false, // answered once Swift has the result
            },
            None => (200, crate::diag::report(self)),
        };
        self.answer_status(id, code, &body);
        true
    }

    /// Starts the extension's speed test for a GET /speedtest, or the error to answer with.
    fn speedtest_start(&mut self, id: usize, query: &str) -> Option<(u16, String)> {
        use crate::speedtest::{WAIT, error};
        let c = &self.tcp.conns[id];
        // A device's own address only, not a client behind the router.
        if c.tuple.0.ip() != c.owner {
            return Some(error(403, "devices only, not the clients behind them"));
        }
        let Some(streams) = crate::speedtest::streams(query) else {
            return Some(error(400, "streams: 1 to 16"));
        };
        if let Some((_, at)) = self.tcp.speedtest
            && at.elapsed() < WAIT
        {
            return Some(error(409, "a speed test is running"));
        }
        let Some(run) = crate::speedtest::handler() else {
            return Some(error(503, "no speed test in this process"));
        };
        let now = Instant::now();
        self.tcp.speedtest = Some((id, now));
        self.tcp.conns[id].phase = Phase::Status(now + WAIT, vec![], Reply::Waiting);
        run(streams as std::ffi::c_int);
        None
    }

    /// Swift's result for the speed test under way, the answer to the connection that asked.
    pub fn speedtest_done(&mut self, result: String) {
        let Some((id, _)) = self.tcp.speedtest.take() else { return };
        if self.tcp.conns.get(id).is_some_and(|c| !c.dead && matches!(c.phase, Phase::Status(_, _, Reply::Waiting))) {
            self.answer_status(id, 200, &(result + "\n"));
        }
    }

    fn answer_status(&mut self, id: usize, code: u16, body: &str) {
        let c = &mut self.tcp.conns[id];
        if let Phase::Status(_, _, ref mut reply) = c.phase {
            *reply = Reply::Sent;
        }
        let reason = match code {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            409 => "Conflict",
            _ => "Service Unavailable",
        };
        let msg = format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let sock = self.sockets.get_mut::<tcp::Socket>(c.handle);
        let _ = sock.send_slice(msg.as_bytes());
        sock.close();
    }

    pub fn tcp_tick(&mut self) {
        let now = Instant::now();
        let late: Vec<(usize, bool)> = self
            .tcp
            .conns
            .iter()
            .filter_map(|(i, c)| match c.phase {
                Phase::Dialing(at) if now >= at => Some((i, true)),
                Phase::Status(at, ..) if now >= at => Some((i, false)),
                // The device closed its side and the remote has said nothing since: a request it
                // never answered (a throttled download). Go keeps these until keepalive gives up
                // on the remote, ten minutes on; this frees the device's slot after HALF_OPEN_WAIT.
                Phase::Open if !c.dead && c.shut_wr && !c.remote_eof && now.duration_since(c.heard) >= HALF_OPEN_WAIT => Some((i, false)),
                _ => None,
            })
            .collect();
        for (id, dial) in late {
            if dial {
                note_dial_error(format!("dial tcp {}: i/o timeout", self.tcp.conns[id].tuple.1));
            }
            self.kill(id);
        }
        let late: Vec<usize> = self.tcp.drains.iter().filter(|(_, d)| now >= d.until).map(|(i, _)| i).collect();
        for did in late {
            self.end_drain(did);
        }
        // Parked connections wake for one round, so smoltcp's timers (keep-alive, timeout) run
        // and a connection they closed is removed.
        let parked: Vec<usize> = self.tcp.conns.iter().filter(|(_, c)| c.parked).map(|(i, _)| i).collect();
        for id in parked {
            self.wake(id);
        }
        self.run_stack();
        self.tcp_shrink();
    }

    /// Once a second: a buffer four times what the last two seconds' rate needs (200 ms of it)
    /// goes back down to twice that, and one that moved nothing for two seconds to the smallest;
    /// its pages go back to the system. Under the grow floor any buffer bigger than its need
    /// shrinks.
    /// A connection that moved nothing this second and has nothing in flight is parked.
    fn tcp_shrink(&mut self) {
        let s = &self.settings;
        self.tcp.pending = 0; // a second on, the footprint shows what was written
        let pressed = sys::available_memory().is_some_and(|a| a < s.grow_floor);
        let mut quiet_ids = Vec::new();
        for (id, c) in self.tcp.conns.iter_mut() {
            let need = [(c.tick[0] + c.prev[0]) / 10, (c.tick[1] + c.prev[1]) / 10];
            let quiet = c.tick == [0, 0];
            c.prev = c.tick;
            c.tick = [0; 2];
            if c.dead || !matches!(c.phase, Phase::Open) {
                continue;
            }
            let sock = self.sockets.get_mut::<tcp::Socket>(c.handle);
            if quiet
                && sock.send_queue() == 0
                && sock.recv_queue() == 0
                && matches!(sock.state(), State::Established | State::CloseWait | State::FinWait2)
            {
                quiet_ids.push(id);
            }
            // need 0: nothing moved for two ticks
            let (cap, queued) = (sock.recv_capacity(), sock.recv_queue());
            let want = sized(need[0].max(queued), s.tcp_rx_min, s.tcp_rx);
            if want < cap && (pressed || need[0] == 0 || want <= cap / 4) {
                sock.resize_recv(want);
            }
            let (cap, queued) = (sock.send_capacity(), sock.send_queue());
            let want = sized(need[1].max(queued), s.tcp_tx_min, s.tcp_tx);
            if want < cap && (pressed || need[1] == 0 || want <= cap / 4) {
                sock.resize_send(want);
            }
        }
        for id in quiet_ids {
            self.park(id);
        }
    }

    pub fn tcp_close_owner(&mut self, owner: IpAddr) {
        let ids: Vec<usize> = self.tcp.conns.iter().filter(|(_, c)| c.owner == owner).map(|(i, _)| i).collect();
        for id in ids {
            self.kill(id);
        }
        let ids: Vec<usize> = self.tcp.drains.iter().filter(|(_, d)| d.owner == owner).map(|(i, _)| i).collect();
        for did in ids {
            self.end_drain(did);
        }
    }

    pub fn tcp_close_all(&mut self) {
        let ids: Vec<usize> = self.tcp.conns.iter().map(|(i, _)| i).collect();
        for id in ids {
            self.remove(id);
        }
        let ids: Vec<usize> = self.tcp.drains.iter().map(|(i, _)| i).collect();
        for did in ids {
            self.end_drain(did);
        }
    }
}

#[cfg(test)]
mod tests {
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr};
    use std::collections::VecDeque;

    use crate::core::VDev;

    fn make_tcp_ipv4(src: Ipv4Address, sport: u16, dst: Ipv4Address, dport: u16, seq: u32, ack: Option<u32>, control: TcpControl, payload: &[u8]) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port: sport,
            dst_port: dport,
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack.map(|a| smoltcp::wire::TcpSeqNumber(a as i32)),
            window_len: 65535,
            window_scale: Some(2),
            max_seg_size: Some(1380),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip_repr = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
        ip_repr.emit(&mut ip_pkt, &smoltcp::phy::ChecksumCapabilities::default());
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(&mut tcp_pkt, &IpAddress::Ipv4(src), &IpAddress::Ipv4(dst), &smoltcp::phy::ChecksumCapabilities::default());
        buf
    }

    /// Reproduces the release-mode panic in smoltcp::storage::RingBuffer::enqueue_unallocated
    /// when a connection's rx_buffer grows (advertising a larger window), shrinks back to 4 KB
    /// after going idle, and the peer sends a burst larger than 4 KB within the previously
    /// advertised window.
    #[test]
    fn resize_recv_shrink_does_not_panic_on_in_flight_burst() {
        let mut dev = VDev { rx: VecDeque::new(), tx: VecDeque::new() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 42;
        let mut iface = Interface::new(config, &mut dev, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 7, 0, 1)), 24));
        });
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 7, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 8192]),
        );
        sock.set_window_scale_capacity(128 << 10);
        let local = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(198, 51, 100, 1)), 443);
        let remote_ip = Ipv4Address::new(10, 7, 0, 3);
        let local_ip = Ipv4Address::new(198, 51, 100, 1);
        sock.listen(local).unwrap();
        let h = sockets.add(sock);

        // 1. Handshake: SYN -> SYN-ACK -> ACK
        dev.rx.push_back(make_tcp_ipv4(remote_ip, 50000, local_ip, 443, 1000, None, TcpControl::Syn, &[]));
        iface.poll(SmolInstant::from_millis(1), &mut dev, &mut sockets);
        let synack_raw = dev.tx.pop_front().expect("SYN-ACK");
        let ip_pkt = Ipv4Packet::new_checked(&synack_raw).unwrap();
        let tcp_pkt = TcpPacket::new_checked(ip_pkt.payload()).unwrap();
        let server_seq = tcp_pkt.seq_number().0 as u32;

        dev.rx.push_back(make_tcp_ipv4(remote_ip, 50000, local_ip, 443, 1001, Some(server_seq + 1), TcpControl::None, &[]));
        iface.poll(SmolInstant::from_millis(2), &mut dev, &mut sockets);
        assert_eq!(sockets.get::<tcp::Socket>(h).state(), tcp::State::Established);

        // 2. Grow rx_buffer to 16 KB and let smoltcp advertise the 16 KB window.
        assert!(sockets.get_mut::<tcp::Socket>(h).resize_recv(16384));
        iface.poll(SmolInstant::from_millis(3), &mut dev, &mut sockets);
        dev.tx.clear();

        // 3. Shrink rx_buffer back to 4 KB (as tcp_shrink does after 2s idle).
        assert!(sockets.get_mut::<tcp::Socket>(h).resize_recv(4096));

        // 4. Peer sends 5 x 1300 bytes = 6500 bytes (within the previously advertised 16 KB window,
        //    but exceeding the shrunk 4096-byte rx_buffer) before pump_all drains rx_buffer.
        let payload = vec![0xAB; 1300];
        for i in 0..5u32 {
            dev.rx.push_back(make_tcp_ipv4(
                remote_ip,
                50000,
                local_ip,
                443,
                1001 + i * 1300,
                Some(server_seq + 1),
                TcpControl::None,
                &payload,
            ));
        }
        // Before the fix, this panics in RingBuffer::enqueue_unallocated (assert!(count <= self.window())).
        iface.poll(SmolInstant::from_millis(4), &mut dev, &mut sockets);
        assert!(sockets.get::<tcp::Socket>(h).recv_queue() <= 4096);
    }

    #[test]
    fn truncated_fin_after_recv_shrink_waits_for_tail() {
        let mut dev = VDev { rx: VecDeque::new(), tx: VecDeque::new() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 43;
        let mut iface = Interface::new(config, &mut dev, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 7, 0, 1)), 24));
        });
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 7, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 8192]),
        );
        sock.set_window_scale_capacity(128 << 10);
        let local = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(198, 51, 100, 1)), 443);
        let remote_ip = Ipv4Address::new(10, 7, 0, 3);
        let local_ip = Ipv4Address::new(198, 51, 100, 1);
        sock.listen(local).unwrap();
        let h = sockets.add(sock);

        dev.rx.push_back(make_tcp_ipv4(remote_ip, 50001, local_ip, 443, 2000, None, TcpControl::Syn, &[]));
        iface.poll(SmolInstant::from_millis(1), &mut dev, &mut sockets);
        let synack_raw = dev.tx.pop_front().expect("SYN-ACK");
        let ip_pkt = Ipv4Packet::new_checked(&synack_raw).unwrap();
        let tcp_pkt = TcpPacket::new_checked(ip_pkt.payload()).unwrap();
        let server_seq = tcp_pkt.seq_number().0 as u32;

        dev.rx.push_back(make_tcp_ipv4(remote_ip, 50001, local_ip, 443, 2001, Some(server_seq + 1), TcpControl::None, &[]));
        iface.poll(SmolInstant::from_millis(2), &mut dev, &mut sockets);

        assert!(sockets.get_mut::<tcp::Socket>(h).resize_recv(16384));
        iface.poll(SmolInstant::from_millis(3), &mut dev, &mut sockets);
        dev.tx.clear();
        assert!(sockets.get_mut::<tcp::Socket>(h).resize_recv(4096));

        // 3 * 1300 = 3900 bytes fill most of the 4096-byte buffer; the 4th segment carries 1300 bytes + FIN,
        // so only 196 bytes fit and FIN lies past window_end.
        let payload = vec![0xCD; 1300];
        for i in 0..3u32 {
            dev.rx.push_back(make_tcp_ipv4(
                remote_ip, 50001, local_ip, 443, 2001 + i * 1300, Some(server_seq + 1), TcpControl::None, &payload,
            ));
        }
        dev.rx.push_back(make_tcp_ipv4(
            remote_ip, 50001, local_ip, 443, 2001 + 3 * 1300, Some(server_seq + 1), TcpControl::Fin, &payload,
        ));
        iface.poll(SmolInstant::from_millis(4), &mut dev, &mut sockets);
        let sock = sockets.get_mut::<tcp::Socket>(h);
        assert_eq!(sock.recv_queue(), 4096);
        assert_eq!(sock.state(), tcp::State::Established);

        // Drain the buffer and let smoltcp emit its window update ACK (as pump_all -> run_stack does),
        // then deliver the retransmitted tail + FIN; now FIN should be accepted.
        let mut drained = vec![0u8; 4096];
        assert_eq!(sock.recv_slice(&mut drained).unwrap(), 4096);
        iface.poll(SmolInstant::from_millis(5), &mut dev, &mut sockets);
        let tail = vec![0xCD; 5200 - 4096];
        dev.rx.push_back(make_tcp_ipv4(
            remote_ip, 50001, local_ip, 443, 2001 + 4096, Some(server_seq + 1), TcpControl::Fin, &tail,
        ));
        iface.poll(SmolInstant::from_millis(6), &mut dev, &mut sockets);
        let sock = sockets.get::<tcp::Socket>(h);
        assert_eq!(sock.recv_queue(), tail.len());
        assert_eq!(sock.state(), tcp::State::CloseWait);
    }
}
