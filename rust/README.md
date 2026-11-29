# Rust core (tether-core)

The VPN extension's WireGuard server: [boringtun](https://github.com/cloudflare/boringtun) for
WireGuard and a vendored [smoltcp](https://github.com/smoltcp-rs/smoltcp) 0.14.0 for TCP/IP
(vendor/smoltcp, 0BSD, two TCP changes marked `TETHER`: Linux's 200 ms minimum RTO and NewReno
partial-ACK retransmits), on mio sockets. It exposes the same C API as the Go server in
WireGuard/ (TetherWG.h), so WireGuardServer.swift builds against either: the app keeps the Go
server for App mode, the extension links this one (`RUST_CORE`, module `TetherWGRust`), so there is
no Go runtime in the extension. See docs/FINDINGS.md for how the two compare.

Build: `scripts/build-rust-core.sh` makes rust/build/TetherWGRust.xcframework (xcodegen runs it).

Checks (Linux or macOS):

    cargo test
    cargo clippy --all-targets
    cargo fmt --check

ab/ holds the A/B harness that measures this server against the Go one.
