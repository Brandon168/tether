//! Stats for the app (TetherWGStats) and the diagnostics (TetherWGDiagnostics, and
//! http://10.7.0.1/status.json): the Go server's field names, so the app's Extension line and
//! the router's load test read them the same. Counters only: no keys, no addresses but the tunnel's.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::core::Core;
use crate::sys;

/// The last time something went wrong, and what.
#[derive(Clone)]
pub struct Event {
    text: String,
    at: SystemTime,
}

impl Event {
    pub fn now(text: String) -> Event {
        Event { text, at: SystemTime::now() }
    }
    fn json(e: &Option<Event>) -> Value {
        e.as_ref().map_or(Value::Null, |e| json!({"text": e.text, "at": rfc3339(e.at)}))
    }
}

/// Counts across servers, since the process started.
#[derive(Default)]
pub struct Counters {
    pub dial_ok: u64,
    pub dial_failed: u64,
    pub last_dial_error: Option<Event>,
    pub ping_sent: u64,
    pub ping_replies: u64,
    pub ping_write_failed: u64,
    pub ping_reopened: u64,
    pub last_ping_error: Option<Event>,
    pub last_ping_reopen: Option<Event>,
    pub ping_reads: u64,
    pub last_ping_read: Option<Event>,
    pub probe_sent: u64,
    pub probe_replies: u64,
    pub probe_failed: u64,
    pub last_probe_error: Option<Event>,
    /// Packets for a device dropped because the queue to the WireGuard socket was full.
    pub to_device_dropped: u64,
    pub wg_send_failed: u64,
    pub last_wg_send_error: Option<Event>,
    /// SYNs answered with a reset because the extension was close to its memory limit.
    pub tcp_refused: u64,
    pub last_tcp_refused: Option<Event>,
    /// SYNs dropped because MAX_IN_FLIGHT dials were under way (the device sends them again).
    pub syn_dropped: u64,
    pub last_syn_dropped: Option<Event>,
}

pub static DIAG: Mutex<Counters> = Mutex::new(Counters {
    dial_ok: 0,
    dial_failed: 0,
    last_dial_error: None,
    ping_sent: 0,
    ping_replies: 0,
    ping_write_failed: 0,
    ping_reopened: 0,
    last_ping_error: None,
    last_ping_reopen: None,
    ping_reads: 0,
    last_ping_read: None,
    probe_sent: 0,
    probe_replies: 0,
    probe_failed: 0,
    last_probe_error: None,
    to_device_dropped: 0,
    wg_send_failed: 0,
    last_wg_send_error: None,
    tcp_refused: 0,
    last_tcp_refused: None,
    syn_dropped: 0,
    last_syn_dropped: None,
});

/// What Swift says about the process, see TetherWGSetInfo.
pub static INFO: Mutex<Option<Value>> = Mutex::new(None);

struct Cpu {
    process_start: Option<(Instant, SystemTime)>,
    /// The CPU time at the last report, for the percent since then.
    last: Option<(Instant, Duration)>,
    /// A sample at most once a minute for the last hour, taken by Stats, which Swift reads every
    /// 30 s, so the idle cost shows without a timer of its own.
    history: Vec<(Instant, Duration)>,
}

static CPU: Mutex<Cpu> = Mutex::new(Cpu { process_start: None, last: None, history: Vec::new() });

/// Called when the library is first used: the process started about then.
pub fn process_start() -> (Instant, SystemTime) {
    *CPU.lock().unwrap().process_start.get_or_insert_with(|| (Instant::now(), SystemTime::now()))
}

fn note_cpu() {
    let now = Instant::now();
    let mut c = CPU.lock().unwrap();
    if c.history.last().is_some_and(|(at, _)| now.duration_since(*at) < Duration::from_secs(60)) {
        return;
    }
    c.history.push((now, sys::cpu_time()));
    if c.history.len() > 61 {
        c.history.remove(0);
    }
}

/// CPU percent over about the last `window`, from the oldest sample inside it, or -1 without one
/// at least half the window old.
fn cpu_over(window: Duration, used: Duration, now: Instant) -> f64 {
    let c = CPU.lock().unwrap();
    for (at, u) in &c.history {
        let age = now.duration_since(*at);
        if age <= window + Duration::from_secs(30) {
            if age < window / 2 {
                return -1.0;
            }
            return round1((used - *u).as_secs_f64() / age.as_secs_f64() * 100.0);
        }
    }
    -1.0
}

fn round1(f: f64) -> f64 {
    (f * 10.0 + 0.5).floor() / 10.0
}

fn mb(b: u64) -> f64 {
    round1(b as f64 / (1u64 << 20) as f64)
}

/// RFC 3339 in UTC, like Go's time.Time in JSON.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // civil from days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + (month <= 2) as i64;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60,
        d.subsec_millis()
    )
}

/// TetherWGStats: the traffic totals and the devices with a recent handshake.
pub fn stats(c: &Core) -> Value {
    note_cpu();
    let egress = sys::CELLULAR.state();
    let peers: Vec<Value> = c
        .peers
        .values()
        .map(|p| {
            let mut v = json!({"address": p.addr.to_string(), "rx": p.rx, "tx": p.tx});
            if let Some(at) = Core::handshake(p) {
                v["handshake"] = json!(at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()));
            }
            v
        })
        .collect();
    let mut v = json!({
        "up": c.up,
        "down": c.down,
        "connected": c.connected(),
        "peers": peers,
        "destinations": c.dests.count(c.minute())
    });
    if !egress.is_empty() {
        v["egress"] = json!(egress);
        v["refused"] = json!(sys::CELLULAR.refused.load(std::sync::atomic::Ordering::Relaxed));
    }
    v
}

#[cfg(target_vendor = "apple")]
fn heap_in_use() -> u64 {
    #[repr(C)]
    struct MallocStatistics {
        blocks_in_use: u32,
        size_in_use: usize,
        max_size_in_use: usize,
        size_allocated: usize,
    }
    unsafe extern "C" {
        fn malloc_zone_statistics(zone: *mut libc::c_void, stats: *mut MallocStatistics);
    }
    let mut s = MallocStatistics { blocks_in_use: 0, size_in_use: 0, max_size_in_use: 0, size_allocated: 0 };
    unsafe { malloc_zone_statistics(std::ptr::null_mut(), &mut s) };
    s.size_in_use as u64
}

#[cfg(not(target_vendor = "apple"))]
fn heap_in_use() -> u64 {
    0
}

/// The diagnostics as JSON.
pub fn report(c: &mut Core) -> String {
    let now = SystemTime::now();
    let st = stats(c);
    let (conns, dials) = c.tcp_count();
    let (start_i, start_t) = process_start();
    let used = sys::cpu_time();
    let inow = Instant::now();
    let percent = {
        let mut cpu = CPU.lock().unwrap();
        let p = match cpu.last {
            Some((at, u)) if inow.duration_since(at) > Duration::from_millis(100) => {
                round1((used - u).as_secs_f64() / inow.duration_since(at).as_secs_f64() * 100.0)
            }
            _ => -1.0,
        };
        cpu.last = Some((inow, used));
        p
    };
    let up_for = inow.duration_since(start_i);
    let p = sys::process();
    let d = DIAG.lock().unwrap();
    let s = &c.settings;
    let mut r = json!({
        "now": rfc3339(now),
        "processStarted": rfc3339(start_t),
        "serverStarted": rfc3339(c.started),
        "refused": sys::CELLULAR.refused.load(std::sync::atomic::Ordering::Relaxed),
        "conns": conns,
        "dials": dials,
        "cones": c.udp.len(),
        "conesEvicted": c.udp.evicted,
        "tcpStates": c.tcp_states(),
        "limits": {"cones": s.cones, "tcpRx": [s.tcp_rx_min, s.tcp_rx], "tcpTx": [s.tcp_tx_min, s.tcp_tx],
                   "admitFloorMB": mb(s.admit_floor), "growFloorMB": mb(s.grow_floor)},
        "tcpBuffersKB": c.tcp_buffers() / 1024,
        "tcpRefused": d.tcp_refused,
        "synDropped": d.syn_dropped,
        "dialOK": d.dial_ok,
        "dialFailed": d.dial_failed,
        "ping": {
            "sent": d.ping_sent, "replies": d.ping_replies, "writeFailed": d.ping_write_failed,
            "reopened": d.ping_reopened, "waiting": c.pings.waiting(), "reads": d.ping_reads,
            "probing": c.pings.probing(), "probeSent": d.probe_sent, "probeReplies": d.probe_replies,
            "probeFailed": d.probe_failed,
        },
        "toDeviceDropped": d.to_device_dropped,
        "wgSendFailed": d.wg_send_failed,
        "up": st["up"],
        "down": st["down"],
        "cpuSeconds": round1(used.as_secs_f64()),
        "cpuPercent": percent,
        "cpu10mPercent": cpu_over(Duration::from_secs(600), used, inow),
        "cpu60mPercent": cpu_over(Duration::from_secs(3600), used, inow),
        "cpuAvgPercent": if up_for.is_zero() { 0.0 } else { round1(used.as_secs_f64() / up_for.as_secs_f64() * 100.0) },
        "uptimeHours": (up_for.as_secs_f64() / 3600.0 * 100.0).floor() / 100.0,
        "core": "rust",
        "rust": {"heapMB": mb(heap_in_use()), "sockets": c.sockets.iter().count(), "parked": c.tcp_parked(), "peers": c.peers.len(), "threads": p.threads},
        "process": {
            "footprintMB": mb(p.footprint), "footprintPeakMB": mb(p.footprint_peak), "availableMB": mb(p.available),
            "darwinBG": p.darwin_bg, "threadQoS": format!("{:#x}", p.thread_qos), "threadBG": p.thread_bg,
            "fds": p.fds, "fdLimit": p.fd_limit,
        },
    });
    if let Some(e) = st.get("egress") {
        r["egress"] = e.clone();
    }
    for (k, e) in [
        ("lastDialError", &d.last_dial_error),
        ("lastWGSendError", &d.last_wg_send_error),
        ("lastTcpRefused", &d.last_tcp_refused),
        ("lastSynDropped", &d.last_syn_dropped),
    ] {
        if e.is_some() {
            r[k] = Event::json(e);
        }
    }
    for (k, e) in [
        ("lastError", &d.last_ping_error),
        ("lastReopen", &d.last_ping_reopen),
        ("lastRead", &d.last_ping_read),
        ("lastProbeError", &d.last_probe_error),
    ] {
        if e.is_some() {
            r["ping"][k] = Event::json(e);
        }
    }
    drop(d);
    if let Some(info) = INFO.lock().unwrap().clone() {
        r["info"] = info;
    }
    let mut out = serde_json::to_string_pretty(&r).unwrap_or_default();
    out.push('\n');
    out
}
