//! What the server sends on its WireGuard sockets. A wakeup's packets go out together, one
//! sendmmsg (Linux) or sendmsg_x (Apple) per socket rather than one sendto each: the per-packet
//! syscall was the largest share of the server's CPU per MB (docs/FINDINGS.md). A socket that
//! refuses (EWOULDBLOCK) gets the rest queued until it's writable again.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use mio::net::UdpSocket;
use mio::{Interest, Poll, Token};

use crate::core::WG_BASE;
use crate::diag::{self, DIAG};

/// Packets in one send call.
pub const BATCH: usize = 64;
/// Packets waiting for a socket that refused, at most.
const QUEUE_LEN: usize = 1024;

#[derive(Default)]
pub struct WgOut {
    /// This wakeup's packets back to back, and each one's (end in arena, to, socket).
    arena: Vec<u8>,
    msgs: Vec<(usize, SocketAddr, usize)>,
    /// Waiting for a socket that refused a send.
    pub queue: VecDeque<(Vec<u8>, SocketAddr, usize)>,
    /// The sockets are registered for writable.
    blocked: bool,
}

impl WgOut {
    /// Adds a packet to this wakeup's batch, sending the batch once it's full.
    pub fn send(&mut self, wg: &[UdpSocket], poll: &Poll, b: &[u8], to: SocketAddr, via: usize) {
        if !self.queue.is_empty() {
            self.enqueue(b.to_vec(), to, via);
            return;
        }
        self.arena.extend_from_slice(b);
        self.msgs.push((self.arena.len(), to, via));
        if self.msgs.len() >= BATCH {
            self.flush(wg, poll);
        }
    }

    fn enqueue(&mut self, b: Vec<u8>, to: SocketAddr, via: usize) {
        if self.queue.len() < QUEUE_LEN {
            self.queue.push_back((b, to, via));
        } else {
            DIAG.lock().unwrap().to_device_dropped += 1;
        }
    }

    pub fn queue_full(&self) -> bool {
        self.queue.len() >= QUEUE_LEN
    }

    /// Sends the batch: each run of packets for the same socket in one call.
    pub fn flush(&mut self, wg: &[UdpSocket], poll: &Poll) {
        let msgs = std::mem::take(&mut self.msgs);
        let arena = std::mem::take(&mut self.arena);
        let mut i = 0;
        while i < msgs.len() {
            let via = msgs[i].2;
            let mut j = i;
            while j < msgs.len() && msgs[j].2 == via && j - i < BATCH {
                j += 1;
            }
            let start = |k: usize| if k == 0 { 0 } else { msgs[k - 1].0 };
            let run: Vec<(&[u8], SocketAddr)> = (i..j).map(|k| (&arena[start(k)..msgs[k].0], msgs[k].1)).collect();
            let mut k = 0;
            while k < run.len() {
                match send_batch(&wg[via], &run[k..]) {
                    Ok(n) => k += n.max(1),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // The rest, and every later packet, wait for writable, in order.
                        for m in i + k..msgs.len() {
                            self.enqueue(arena[start(m)..msgs[m].0].to_vec(), msgs[m].1, msgs[m].2);
                        }
                        self.block(wg, poll);
                        self.reuse(msgs, arena);
                        return;
                    }
                    Err(e) => {
                        failed(&e);
                        k += 1;
                    }
                }
            }
            i = j;
        }
        self.reuse(msgs, arena);
    }

    /// Keeps the batch's allocations for the next wakeup.
    fn reuse(&mut self, mut msgs: Vec<(usize, SocketAddr, usize)>, mut arena: Vec<u8>) {
        msgs.clear();
        arena.clear();
        self.msgs = msgs;
        self.arena = arena;
    }

    fn block(&mut self, wg: &[UdpSocket], poll: &Poll) {
        if self.blocked {
            return;
        }
        self.blocked = true;
        for (i, s) in wg.iter().enumerate() {
            // mio's sockets need &mut to reregister; the fd is the same either way.
            let mut fd = mio::unix::SourceFd(&s.as_raw_fd());
            let _ = poll.registry().reregister(&mut fd, Token(WG_BASE + i), Interest::READABLE | Interest::WRITABLE);
        }
    }

    /// A socket is writable again: what waited goes out, in order.
    pub fn drain(&mut self, wg: &mut [UdpSocket], poll: &Poll) {
        while let Some((b, to, via)) = self.queue.pop_front() {
            match wg[via].send_to(&b, to) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.queue.push_front((b, to, via));
                    return;
                }
                Err(e) => failed(&e),
            }
        }
        if self.blocked {
            self.blocked = false;
            for (i, s) in wg.iter_mut().enumerate() {
                let _ = poll.registry().reregister(s, Token(WG_BASE + i), Interest::READABLE);
            }
        }
    }
}

fn failed(e: &io::Error) {
    let mut d = DIAG.lock().unwrap();
    d.wg_send_failed += 1;
    d.last_wg_send_error = Some(diag::Event::now(e.to_string()));
}

/// Sends packets on one socket in one call. How many went, or the first one's error.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
fn send_batch(s: &UdpSocket, msgs: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
    let n = msgs.len().min(BATCH);
    if n == 1 {
        return s.send_to(msgs[0].0, msgs[0].1).map(|_| 1);
    }
    let names: Vec<socket2::SockAddr> = msgs[..n].iter().map(|m| socket2::SockAddr::from(m.1)).collect();
    let mut iovs: Vec<libc::iovec> =
        msgs[..n].iter().map(|m| libc::iovec { iov_base: m.0.as_ptr() as *mut libc::c_void, iov_len: m.0.len() }).collect();
    #[cfg(target_os = "linux")]
    let r = unsafe {
        let mut hdrs: Vec<libc::mmsghdr> = (0..n)
            .map(|i| {
                let mut h: libc::mmsghdr = std::mem::zeroed();
                h.msg_hdr.msg_name = names[i].as_ptr() as *mut libc::c_void;
                h.msg_hdr.msg_namelen = names[i].len();
                h.msg_hdr.msg_iov = &mut iovs[i];
                h.msg_hdr.msg_iovlen = 1;
                h
            })
            .collect();
        libc::sendmmsg(s.as_raw_fd(), hdrs.as_mut_ptr(), n as libc::c_uint, 0) as isize
    };
    #[cfg(target_vendor = "apple")]
    let r = unsafe {
        let hdrs: Vec<apple::msghdr_x> = (0..n)
            .map(|i| apple::msghdr_x {
                msg_name: names[i].as_ptr() as *mut libc::c_void,
                msg_namelen: names[i].len(),
                msg_iov: &mut iovs[i],
                msg_iovlen: 1,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
                msg_datalen: msgs[i].0.len(),
            })
            .collect();
        apple::sendmsg_x(s.as_raw_fd(), hdrs.as_ptr(), n as libc::c_uint, 0)
    };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
fn send_batch(s: &UdpSocket, msgs: &[(&[u8], SocketAddr)]) -> io::Result<usize> {
    s.send_to(msgs[0].0, msgs[0].1).map(|_| 1)
}

/// XNU's batch send (bsd/sys/socket_private.h), in libsystem_kernel; quinn-udp's Apple fast path
/// uses the same.
#[cfg(target_vendor = "apple")]
mod apple {
    #[repr(C)]
    #[allow(non_camel_case_types)]
    pub struct msghdr_x {
        pub msg_name: *mut libc::c_void,
        pub msg_namelen: libc::socklen_t,
        pub msg_iov: *mut libc::iovec,
        pub msg_iovlen: libc::c_int,
        pub msg_control: *mut libc::c_void,
        pub msg_controllen: libc::socklen_t,
        pub msg_flags: libc::c_int,
        pub msg_datalen: usize,
    }

    unsafe extern "C" {
        pub fn sendmsg_x(s: libc::c_int, msgp: *const msghdr_x, cnt: libc::c_uint, flags: libc::c_int) -> isize;
    }
}
