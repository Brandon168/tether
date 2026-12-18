//! Tether's WireGuard server for the VPN extension: boringtun decrypts what the devices send,
//! smoltcp ends their TCP connections, and UDP and ping are answered by hand. Each connection is
//! made again with the iPhone's own sockets, so to the carrier it is all iPhone traffic. The same
//! C API as the Go server (WireGuard/exports.go upstream), so the Swift side doesn't change.
//!
//! One thread runs it all (core.rs): a mio loop over the WireGuard sockets, the iPhone-side
//! sockets and smoltcp's timers. The C functions talk to it through a channel and its waker.

mod core;
mod diag;
mod icmp;
mod net;
mod speedtest;
mod sys;
mod tcp;
mod udp;

pub use crate::core::{Peer, Server, Settings};

use std::ffi::{CStr, CString, c_char, c_int};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

static SERVER: Mutex<Option<Server>> = Mutex::new(None);

fn cstring(s: String) -> *mut c_char {
    CString::new(s).map(|c| c.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn cerr(r: Result<(), String>) -> *mut c_char {
    match r {
        Ok(()) => std::ptr::null_mut(),
        Err(e) => cstring(e),
    }
}

/// For a server in a VPN extension. Call it before TetherWGStart.
#[unsafe(no_mangle)]
pub extern "C" fn TetherWGUseExtensionLimits() {
    core::EXTENSION.store(true, Ordering::Relaxed);
}

/// Raises the server thread's priority. Returns how many threads it raised.
#[unsafe(no_mangle)]
pub extern "C" fn TetherWGBoostThreads() -> c_int {
    SERVER.lock().unwrap().as_ref().map_or(0, |s| s.boost())
}

/// Wi-Fi mode: everything the server sends for the devices leaves over cellular, or fails.
#[unsafe(no_mangle)]
pub extern "C" fn TetherWGSetCellularOnly(on: c_int) {
    sys::CELLULAR_ONLY.store(on != 0, Ordering::Relaxed);
}

/// Listens on host:port, host a comma-separated list of addresses. Nil, or an error message.
///
/// # Safety
/// host is a C string, private_key points at 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TetherWGStart(host: *const c_char, port: c_int, private_key: *const u8) -> *mut c_char {
    if host.is_null() || private_key.is_null() {
        return cstring("no address or key".into());
    }
    let Ok(port) = u16::try_from(port) else {
        return cstring(format!("invalid port: {port}"));
    };
    let host = unsafe { CStr::from_ptr(host) }.to_string_lossy().into_owned();
    let mut key = [0u8; 32];
    key.copy_from_slice(unsafe { std::slice::from_raw_parts(private_key, 32) });
    let mut guard = SERVER.lock().unwrap();
    if let Some(s) = guard.take() {
        s.stop();
    }
    let mut hosts = Vec::new();
    for h in host.split(',') {
        match h.trim().parse::<IpAddr>() {
            Ok(a) => hosts.push(a),
            Err(e) => return cstring(format!("ParseAddr({:?}): {e}", h.trim())),
        }
    }
    match Server::start(hosts, port, key, Settings::current()) {
        Ok(s) => {
            *guard = Some(s);
            std::ptr::null_mut()
        }
        Err(e) => cstring(e),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn TetherWGStop() {
    if let Some(s) = SERVER.lock().unwrap().take() {
        s.stop();
    }
}

/// Replaces the devices: count 32-byte keys back to back, and their addresses separated by
/// newlines, in the same order.
///
/// # Safety
/// keys points at count*32 bytes, addresses is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TetherWGSetPeers(keys: *const u8, addresses: *const c_char, count: c_int) -> *mut c_char {
    if count < 0 {
        return cstring(format!("invalid peer count: {count}"));
    }
    if count > 0 && (keys.is_null() || addresses.is_null()) {
        return cstring("no keys or addresses".into());
    }
    let guard = SERVER.lock().unwrap();
    let Some(s) = guard.as_ref() else { return std::ptr::null_mut() };
    let raw = if count > 0 { unsafe { std::slice::from_raw_parts(keys, count as usize * 32) } } else { &[] };
    let addrs = if addresses.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(addresses) }.to_string_lossy().into_owned()
    };
    match parse_peers(raw, &addrs) {
        Ok(peers) => cerr(s.set_peers(peers)),
        Err(e) => cstring(e),
    }
}

/// Pairs 32-byte keys with newline-separated addresses. A count that doesn't match is an error.
pub fn parse_peers(keys: &[u8], addresses: &str) -> Result<Vec<Peer>, String> {
    let lines: Vec<&str> = if addresses.is_empty() { vec![] } else { addresses.split('\n').collect() };
    if keys.len() != 32 * lines.len() {
        return Err(format!("{} keys but {} addresses", keys.len() / 32, lines.len()));
    }
    let mut peers: Vec<Peer> = Vec::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        let address: IpAddr = line.parse().map_err(|e| format!("ParseAddr({line:?}): {e}"))?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&keys[i * 32..i * 32 + 32]);
        if peers.iter().any(|p| p.key == key || p.address == address) {
            return Err(format!("device {} repeats a key or address", i + 1));
        }
        peers.push(Peer { key, address });
    }
    Ok(peers)
}

/// Gives freed memory back to iOS, on a memory warning.
#[unsafe(no_mangle)]
pub extern "C" fn TetherWGFreeMemory() {
    sys::free_memory();
}

/// The counters as JSON, or nil when the server isn't running.
#[unsafe(no_mangle)]
pub extern "C" fn TetherWGStats() -> *mut c_char {
    let guard = SERVER.lock().unwrap();
    match guard.as_ref().and_then(|s| s.stats()) {
        Some(j) => cstring(j),
        None => std::ptr::null_mut(),
    }
}

/// The diagnostics as JSON, or nil when the server isn't running. Devices read the same at
/// http://10.7.0.1/status.json.
#[unsafe(no_mangle)]
pub extern "C" fn TetherWGDiagnostics() -> *mut c_char {
    let guard = SERVER.lock().unwrap();
    match guard.as_ref().and_then(|s| s.diagnostics()) {
        Some(j) => cstring(j),
        None => std::ptr::null_mut(),
    }
}

/// A JSON object of Swift's about the process, for the diagnostics. Anything else is ignored.
///
/// # Safety
/// info is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TetherWGSetInfo(info: *const c_char) {
    if info.is_null() {
        return;
    }
    let text = unsafe { CStr::from_ptr(info) }.to_string_lossy();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
        *diag::INFO.lock().unwrap() = Some(v);
    }
}

/// Who runs the extension's speed test for GET http://10.7.0.1/speedtest?streams=N. Called on the
/// server's thread with N, so it only starts the run; the result goes to TetherWGSpeedTestDone.
#[unsafe(no_mangle)]
pub extern "C" fn TetherWGSetSpeedTestHandler(handler: Option<speedtest::Handler>) {
    *speedtest::HANDLER.lock().unwrap() = handler;
}

/// The speed test's result, a JSON object: the answer to the request that started it.
///
/// # Safety
/// result is a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TetherWGSpeedTestDone(result: *const c_char) {
    if result.is_null() {
        return;
    }
    let text = unsafe { CStr::from_ptr(result) }.to_string_lossy().into_owned();
    if let Some(s) = SERVER.lock().unwrap().as_ref() {
        s.speedtest_done(text);
    }
}

/// # Safety
/// p came from one of the functions above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn TetherWGFree(p: *mut c_char) {
    if !p.is_null() {
        drop(unsafe { CString::from_raw(p) });
    }
}

/// For the test server: TetherWGUseExtensionLimits without the C ABI.
pub fn core_extension_limits() {
    TetherWGUseExtensionLimits();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_rejects_invalid_port_and_negative_peer_count() {
        let host = CString::new("127.0.0.1").unwrap();
        let key = [1u8; 32];
        for bad_port in [-1, 65536] {
            let err = unsafe { TetherWGStart(host.as_ptr(), bad_port, key.as_ptr()) };
            assert!(!err.is_null());
            unsafe { TetherWGFree(err) };
        }
        let empty = CString::new("").unwrap();
        let err = unsafe { TetherWGSetPeers(std::ptr::null(), empty.as_ptr(), -1) };
        assert!(!err.is_null());
        unsafe { TetherWGFree(err) };
    }
}
