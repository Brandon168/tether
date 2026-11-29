//! The Rust server alone, for the A/B harness (ab/ab_test.go): extension limits, the
//! server key from sha256("server"), devices dev0..dev2 at 10.7.0.2-4, like TestABServer.
//!   TETHER_TEST_REMOTE=198.51.100.7 rust-server 127.0.0.1 51999
//! AB_SPEEDTEST=1: GET /speedtest answers after a second with a made-up result.

use sha2::{Digest, Sha256};

fn derive(seed: &str) -> ([u8; 32], [u8; 32]) {
    let mut k: [u8; 32] = Sha256::digest(seed.as_bytes()).into();
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    let secret = boringtun::x25519::StaticSecret::from(k);
    (k, boringtun::x25519::PublicKey::from(&secret).to_bytes())
}

static SERVER: std::sync::OnceLock<tether_core::Server> = std::sync::OnceLock::new();

extern "C" fn fake_speedtest(streams: std::ffi::c_int) {
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(1));
        if let Some(s) = SERVER.get() {
            s.speedtest_done(format!("{{\"streams\":{streams},\"mb\":1.5,\"fake\":true}}"));
        }
    });
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host = args.get(1).map_or("127.0.0.1", |s| s.as_str());
    let port: u16 = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(51999);
    tether_core::core_extension_limits();
    let (key, _) = derive("server");
    let s = tether_core::Server::start(vec![host.parse().unwrap()], port, key, tether_core::Settings::current()).unwrap();
    let peers = (0..3)
        .map(|i| tether_core::Peer { key: derive(&format!("dev{i}")).1, address: format!("10.7.0.{}", 2 + i).parse().unwrap() })
        .collect();
    s.set_peers(peers).unwrap();
    let s = SERVER.get_or_init(|| s);
    if std::env::var("AB_SPEEDTEST").is_ok() {
        tether_core::TetherWGSetSpeedTestHandler(Some(fake_speedtest));
    }
    if std::env::var("AB_STATUS").is_ok() {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            eprintln!("{}", s.stats().unwrap_or_default());
        }
    }
    loop {
        std::thread::park();
    }
}
