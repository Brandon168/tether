//! What the server needs of the OS: interfaces, pinning sockets to one, the process's memory and
//! CPU, thread priority.

use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Wi-Fi mode (TetherWGSetCellularOnly): everything sent for the devices leaves over cellular, or
/// fails. Read at every socket made, so a change applies at once.
pub static CELLULAR_ONLY: AtomicBool = AtomicBool::new(false);

pub struct Iface {
    pub name: String,
    pub index: u32,
    pub up: bool,
    pub addrs: Vec<IpAddr>,
}

/// The interfaces and their addresses. Only those `keep` says yes to by name.
pub fn interfaces(keep: impl Fn(&str) -> bool) -> Vec<Iface> {
    let mut out: Vec<Iface> = Vec::new();
    unsafe {
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut p = head;
        while !p.is_null() {
            let ifa = &*p;
            p = ifa.ifa_next;
            let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
            if !keep(&name) {
                continue;
            }
            let addr = sockaddr_ip(ifa.ifa_addr);
            let i = match out.iter().position(|i| i.name == name) {
                Some(i) => i,
                None => {
                    let index = libc::if_nametoindex(ifa.ifa_name);
                    out.push(Iface { name, index, up: ifa.ifa_flags & libc::IFF_UP as u32 != 0, addrs: vec![] });
                    out.len() - 1
                }
            };
            if let Some(a) = addr {
                out[i].addrs.push(a);
            }
        }
        libc::freeifaddrs(head);
    }
    out
}

unsafe fn sockaddr_ip(sa: *const libc::sockaddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    unsafe {
        match (*sa).sa_family as i32 {
            libc::AF_INET => {
                let s = &*(sa as *const libc::sockaddr_in);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(s.sin_addr.s_addr))))
            }
            libc::AF_INET6 => {
                let s = &*(sa as *const libc::sockaddr_in6);
                Some(IpAddr::V6(Ipv6Addr::from(s.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}

/// The interface that has host.
pub fn interface_with(host: IpAddr) -> Result<u32, String> {
    interfaces(|_| true)
        .into_iter()
        .find(|i| i.addrs.contains(&host))
        .map(|i| i.index)
        .ok_or_else(|| format!("no interface has {host}"))
}

/// Ties a socket to an interface for all it sends (IP_BOUND_IF). iOS only; elsewhere, so the
/// tests run, a socket stays as it is.
#[allow(unused_variables)]
pub fn pin(fd: &impl AsRawFd, ipv6: bool, index: u32) -> Result<(), String> {
    #[cfg(target_vendor = "apple")]
    {
        let (level, opt) =
            if ipv6 { (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF) } else { (libc::IPPROTO_IP, libc::IP_BOUND_IF) };
        let v = index as libc::c_int;
        let r = unsafe {
            libc::setsockopt(fd.as_raw_fd(), level, opt, &v as *const _ as *const libc::c_void, size_of::<libc::c_int>() as u32)
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    Ok(())
}

/// Wi-Fi mode's way out: a cellular data interface (pdp_ip0, pdp_ip1, ...) that's up and has a
/// usable address of the IP version, the lowest number first. Looked up again after `KEEP`.
pub struct Egress {
    inner: Mutex<EgressState>,
    /// Dials and sockets failed for want of a cellular interface.
    pub refused: AtomicU64,
}

struct EgressState {
    at: Option<Instant>,
    found: [Option<(String, u32, Vec<IpAddr>)>; 2],
    state: String,
}

const KEEP: Duration = Duration::from_secs(2);

pub static CELLULAR: Egress = Egress {
    inner: Mutex::new(EgressState { at: None, found: [None, None], state: String::new() }),
    refused: AtomicU64::new(0),
};

fn cellular_number(name: &str) -> Option<u32> {
    name.strip_prefix("pdp_ip").filter(|r| !r.is_empty()).and_then(|r| r.parse().ok())
}

fn usable(a: &IpAddr, ipv6: bool) -> bool {
    match a {
        IpAddr::V4(v) => !ipv6 && !v.is_loopback() && !v.is_link_local() && !v.is_unspecified() && !v.is_multicast(),
        IpAddr::V6(v) => {
            ipv6 && !v.is_loopback() && !v.is_unspecified() && !v.is_multicast() && (v.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

impl Egress {
    /// The cellular interface for an IP version: name, index, addresses.
    pub fn pick(&self, ipv6: bool) -> Option<(String, u32, Vec<IpAddr>)> {
        let mut st = self.inner.lock().unwrap();
        if st.at.is_none_or(|at| at.elapsed() >= KEEP) {
            st.at = Some(Instant::now());
            let ifs = interfaces(|n| n.starts_with("pdp_ip"));
            for (v, slot) in [false, true].into_iter().zip(0..2) {
                let mut best: Option<&Iface> = None;
                for i in &ifs {
                    let Some(n) = cellular_number(&i.name) else { continue };
                    if !i.up || !i.addrs.iter().any(|a| usable(a, v)) {
                        continue;
                    }
                    if best.is_none_or(|b| n < cellular_number(&b.name).unwrap_or(u32::MAX)) {
                        best = Some(i);
                    }
                }
                st.found[slot] = best.map(|i| (i.name.clone(), i.index, i.addrs.clone()));
            }
            let state = st.found[0].as_ref().map_or("none".to_string(), |f| f.0.clone());
            if st.state != state {
                eprintln!("tether: Wi-Fi mode traffic leaves on {state}");
                st.state = state;
            }
        }
        st.found[ipv6 as usize].clone()
    }

    /// Pins a socket to cellular before it connects or binds, in Wi-Fi mode. Outside it the socket
    /// stays as it is. In it, a socket that can't be pinned fails.
    pub fn control(&self, fd: &impl AsRawFd, ipv6: bool) -> Result<(), String> {
        if !CELLULAR_ONLY.load(Ordering::Relaxed) {
            return Ok(());
        }
        let Some((name, index, _)) = self.pick(ipv6) else {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return Err("no cellular data interface, refusing to send over Wi-Fi".into());
        };
        pin(fd, ipv6, index).map_err(|e| {
            self.refused.fetch_add(1, Ordering::Relaxed);
            format!("pin to {name}: {e}")
        })
    }

    /// For Stats: empty outside Wi-Fi mode, else the interface or "none".
    pub fn state(&self) -> String {
        if !CELLULAR_ONLY.load(Ordering::Relaxed) {
            return String::new();
        }
        self.pick(false);
        self.inner.lock().unwrap().state.clone()
    }
}

/// The process's CPU time, user and system.
pub fn cpu_time() -> Duration {
    let mut u: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) } != 0 {
        return Duration::ZERO;
    }
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    tv(u.ru_utime) + tv(u.ru_stime)
}

/// Gives freed memory back to the OS, on a memory warning.
pub fn free_memory() {
    #[cfg(target_vendor = "apple")]
    unsafe {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut libc::c_void, goal: usize) -> usize;
        }
        malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Raises the calling thread to user-interactive QoS. True when it took.
pub fn boost_thread() -> bool {
    #[cfg(target_vendor = "apple")]
    unsafe {
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(class: u32, relative: libc::c_int) -> libc::c_int;
        }
        return pthread_set_qos_class_self_np(0x21, 0) == 0;
    }
    #[allow(unreachable_code)]
    false
}

/// What iOS sees of the process: what it ends an extension on (memory), and what slows its
/// sockets (the background band).
pub struct Process {
    pub footprint: u64,
    pub footprint_peak: u64,
    pub available: u64,
    pub darwin_bg: bool,
    pub thread_qos: u32,
    pub thread_bg: bool,
    pub fds: usize,
    pub fd_limit: usize,
    pub threads: usize,
}

#[cfg(target_vendor = "apple")]
#[repr(C, packed(4))]
struct TaskVmInfo {
    virtual_size: u64,
    region_count: i32,
    page_size: i32,
    resident_size: u64,
    resident_size_peak: u64,
    _rest: [u64; 14],
    phys_footprint: u64,
    min_address: u64,
    max_address: u64,
    ledger_phys_footprint_peak: i64,
    _more: [u64; 64],
}

pub fn process() -> Process {
    let mut p = Process {
        footprint: 0,
        footprint_peak: 0,
        available: 0,
        darwin_bg: false,
        thread_qos: 0,
        thread_bg: false,
        fds: 0,
        fd_limit: 0,
        threads: 0,
    };
    #[cfg(target_vendor = "apple")]
    unsafe {
        unsafe extern "C" {
            fn task_info(task: u32, flavor: i32, info: *mut i32, count: *mut u32) -> i32;
            static mach_task_self_: u32;
            // iOS only: macOS marks it unavailable.
            #[cfg(target_os = "ios")]
            fn os_proc_available_memory() -> usize;
            fn qos_class_self() -> u32;
        }
        let mut info: TaskVmInfo = std::mem::zeroed();
        let mut count = (size_of::<TaskVmInfo>() / 4) as u32;
        if task_info(mach_task_self_, 22, &mut info as *mut _ as *mut i32, &mut count) == 0 {
            p.footprint = info.phys_footprint;
            // rev3 and later, after min and max address
            if count as usize * 4 >= std::mem::offset_of!(TaskVmInfo, ledger_phys_footprint_peak) + 8 {
                p.footprint_peak = info.ledger_phys_footprint_peak.max(0) as u64;
            }
        }
        #[cfg(target_os = "ios")]
        {
            p.available = os_proc_available_memory() as u64;
        }
        p.darwin_bg = libc::getpriority(libc::PRIO_DARWIN_PROCESS, libc::getpid() as u32) == libc::PRIO_DARWIN_BG;
        p.thread_qos = qos_class_self();
        p.thread_bg = libc::getpriority(libc::PRIO_DARWIN_THREAD, 0) == libc::PRIO_DARWIN_BG;
    }
    #[cfg(target_os = "linux")]
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for l in s.lines() {
            let kb = |l: &str| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1024;
            if l.starts_with("VmRSS:") {
                p.footprint = kb(l);
            } else if l.starts_with("VmHWM:") {
                p.footprint_peak = kb(l);
            } else if l.starts_with("Threads:") {
                p.threads = kb(l) as usize / 1024;
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        p.available = available_memory().unwrap_or(0); // tests: under TETHER_TEST_MEMORY_MB
    }
    let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0 {
        p.fd_limit = (lim.rlim_cur as u64).min(1 << 14) as usize;
        p.fds = (0..p.fd_limit as i32).filter(|&fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1).count();
    }
    p
}

/// How much more memory the process may take before iOS ends it (os_proc_available_memory), or
/// under TETHER_TEST_MEMORY_MB less the RSS on Linux (tests). None where there's no such limit, or
/// when iOS doesn't say (it answers 0 for a process without one).
pub fn available_memory() -> Option<u64> {
    #[cfg(target_os = "ios")]
    {
        unsafe extern "C" {
            fn os_proc_available_memory() -> usize;
        }
        let a = unsafe { os_proc_available_memory() } as u64;
        return (a > 0).then_some(a);
    }
    #[cfg(target_os = "linux")]
    {
        use std::sync::OnceLock;
        static LIMIT: OnceLock<Option<u64>> = OnceLock::new();
        let limit = (*LIMIT.get_or_init(|| std::env::var("TETHER_TEST_MEMORY_MB").ok()?.parse::<u64>().ok().map(|m| m << 20)))?;
        // statm's second field: resident pages
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        let rss = pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        return Some(limit.saturating_sub(rss));
    }
    #[allow(unreachable_code)]
    None
}

/// Raises the open-file limit to what the process may have, as Go's runtime does at start: each
/// connection and cone is a descriptor, and iOS starts a process at a soft limit of 256.
pub fn raise_fd_limit() {
    let mut lim: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return;
    }
    // Darwin refuses a soft limit above OPEN_MAX (10240) even when the hard one is unlimited.
    let want = lim.rlim_max.min(10240);
    if lim.rlim_cur < want {
        lim.rlim_cur = want;
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) };
    }
}
