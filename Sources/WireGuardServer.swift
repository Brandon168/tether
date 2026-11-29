import Foundation
// The same C API from either server: the Go one (TetherWG) in the app, the Rust one (rust/,
// TetherWGRust) in the VPN extension, whose target sets RUST_CORE.
#if RUST_CORE
import TetherWGRust
#else
import TetherWG
#endif

/// Runs the WireGuard server from WireGuard/ (Go, linked as TetherWG.xcframework). Only the main actor calls it. The Go side is thread-safe and quick, so nothing here waits.
@MainActor
final class WireGuardServer {
    private(set) var running = false
    private var carried = CarriedTotals()

    /// Listens on the hotspot address only.
    /// `port` is for the tests, which can't count on 51820 being free.
    func start(host: String, setup: WireGuardSetup, port: UInt16 = WireGuardSetup.port) throws {
        stop()
        // Go reads exactly 32 bytes behind each key pointer.
        guard setup.serverPrivateKey.count == 32 else { throw Failure(message: "the server key isn't 32 bytes") }
        let error = setup.serverPrivateKey.withUnsafeBytes { key in
            host.withCString { h in
                TetherWGStart(UnsafeMutablePointer(mutating: h), Int32(port),
                              UnsafeMutablePointer(mutating: key.bindMemory(to: UInt8.self).baseAddress))
            }
        }
        if let message = take(error) { throw Failure(message: message) }
        running = true
        starts += 1
        do {
            try setPeers(setup)
        } catch {
            // Not left half started: HotspotSession's watcher round retries a server that isn't running.
            TetherWGStop()
            running = false
            throw error
        }
    }

    func stop() {
        guard running else { return }
        carried.absorb(currentRun())
        TetherWGStop()
        running = false
        connectedAddresses = []
        peerCounters = []
    }

    /// Lets in exactly the devices in `setup`. A removed device's open connections finish on their own.
    func setPeers(_ setup: WireGuardSetup) throws {
        guard running else { return }
        let peers = setup.serverPeers
        guard peers.allSatisfy({ $0.publicKey.count == 32 }) else { throw Failure(message: "a device key isn't 32 bytes") }
        var keys = Data()
        for p in peers { keys.append(p.publicKey) }
        // No router mark: the server finds a router by its clients' traffic, see noticeRouter in server.go.
        let addresses = peers.map(\.address).joined(separator: "\n")
        let error = keys.withUnsafeBytes { k in
            addresses.withCString { a in
                TetherWGSetPeers(UnsafeMutablePointer(mutating: k.bindMemory(to: UInt8.self).baseAddress),
                                 UnsafeMutablePointer(mutating: a), Int32(peers.count))
            }
        }
        if let message = take(error) { throw Failure(message: message) }
    }

    /// Wi-Fi mode: everything the server sends for the devices leaves over cellular, or fails.
    /// Applies from the next connection, running or not.
    static func setCellularOnly(_ on: Bool) {
        TetherWGSetCellularOnly(on ? 1 : 0)
    }

    /// Where Wi-Fi mode sends, from the last `snapshot()`: the cellular interface, or "none" while
    /// it refuses everything. Nil outside Wi-Fi mode.
    private(set) var egress: String?
    /// How many connections Wi-Fi mode refused for want of cellular, from the last `snapshot()`.
    private(set) var refused: UInt64 = 0
    /// Distinct remote hosts the devices reached in the last few minutes, from the last `snapshot()`;
    /// nil from a core that doesn't count them. See `FailoverWatch.minDestinations`.
    private(set) var destinations: Int?

    /// The server's diagnostics as JSON (patch 0024), nil while it isn't running.
    static func diagnostics() -> String? {
        take(TetherWGDiagnostics())
    }

    /// Gives memory Go's GC has freed back to iOS, on a memory warning.
    func freeMemory() {
        if running { TetherWGFreeMemory() }
    }

    /// Counters that only grow, across restarts.
    func snapshot() -> TrafficTotals {
        carried.apply(to: running ? currentRun() : TrafficTotals())
    }

    /// The tunnel addresses of the devices with a recent handshake: set up and working, also
    /// before they sent anything. From the last `snapshot()`, so both describe the same moment.
    private(set) var connectedAddresses: Set<String> = []
    /// Each device's byte counter and last handshake, from the last `snapshot()`, see `DataMeter`.
    private(set) var peerCounters: [PeerCounter] = []
    /// How many times it started. A new start counts from zero again.
    private(set) var starts = 0

    private func currentRun() -> TrafficTotals {
        guard let json = take(TetherWGStats()), let data = json.data(using: .utf8),
              let stats = try? JSONDecoder().decode(GoStats.self, from: data) else {
            connectedAddresses = []
            peerCounters = []
            egress = nil
            destinations = nil
            return TrafficTotals()
        }
        connectedAddresses = Set(stats.connected)
        peerCounters = (stats.peers ?? []).map {
            PeerCounter(address: $0.address, bytes: $0.rx + $0.tx,
                        handshake: $0.handshake.flatMap { $0 > 0 ? Date(timeIntervalSince1970: TimeInterval($0)) : nil })
        }
        egress = stats.egress.flatMap { $0.isEmpty ? nil : $0 }
        refused = stats.refused ?? 0
        destinations = stats.destinations
        return TrafficTotals(bytesUp: stats.up, bytesDown: stats.down)
    }

    struct Failure: Error, CustomStringConvertible {
        let message: String
        var description: String { message }
    }

    /// The parts of TetherWGStats' JSON the app uses, see Stats in server.go.
    private struct GoStats: Decodable {
        let up: UInt64
        let down: UInt64
        let connected: [String]
        let egress: String?
        let refused: UInt64?
        let peers: [GoPeer]?
        let destinations: Int?
    }

    private struct GoPeer: Decodable {
        let address: String
        let rx: UInt64
        let tx: UInt64
        let handshake: Int64?
    }
}

/// Reads and frees a string Go returned.
private func take(_ p: UnsafeMutablePointer<CChar>?) -> String? {
    guard let p else { return nil }
    defer { TetherWGFree(p) }
    return String(cString: p)
}
