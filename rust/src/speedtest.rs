//! GET http://10.7.0.1/speedtest?streams=N from a device: the extension runs its own speed test
//! (Swift's SpeedTest, patch 0029) with N streams, and the answer is its result, the same cell as
//! info.speedtest.Extension in status.json. So the router can compare the iPhone's own cellular
//! speed and CPU with what goes through Tether, back to back (tether-loadtest.sh). Swift registers
//! the run with TetherWGSetSpeedTestHandler and reports with TetherWGSpeedTestDone.

use std::ffi::c_int;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::json;

/// How long a run may take before its connection gives up and another may start: 15 s of
/// downloads, plus connecting.
pub const WAIT: Duration = Duration::from_secs(45);

pub type Handler = extern "C" fn(streams: c_int);

pub static HANDLER: Mutex<Option<Handler>> = Mutex::new(None);

pub fn handler() -> Option<Handler> {
    *HANDLER.lock().unwrap()
}

/// The query of a GET /speedtest request ("" without one), None for any other request.
pub fn query(head: &[u8]) -> Option<String> {
    let line = head.split(|&b| b == b'\r' || b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let target = parts.next()?;
    let (path, q) = target.split_once('?').unwrap_or((target, ""));
    (path == "/speedtest").then(|| q.to_string())
}

/// streams=N, 1 to 16; 1 when the query doesn't say.
pub fn streams(query: &str) -> Option<u32> {
    let Some(v) = query.split('&').find_map(|kv| kv.strip_prefix("streams=")) else {
        return Some(1);
    };
    v.parse().ok().filter(|n| (1..=16).contains(n))
}

pub fn error(code: u16, text: &str) -> (u16, String) {
    (code, format!("{}\n", json!({ "error": text })))
}
