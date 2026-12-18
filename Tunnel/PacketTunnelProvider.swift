import Foundation
import Network
import NetworkExtension
import TetherWGRust // the Rust core, rust/

/// Keeps the WireGuard server running without the app: iOS keeps a VPN extension alive and starts
/// it again after a crash or a restart. It routes nothing, its one route is a test address, so the
/// iPhone's own traffic never enters it, and its sockets go out like the iPhone's. It has no fast
/// timer: a test extension with a 5 s one woke the iPhone all day.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let monitor = NWPathMonitor()
    private var timer: DispatchSourceTimer?
    private var server: WireGuardServer?
    private var boundHost: String?
    private var loaded: WireGuardSetup?
    private var problem: String?
    private var published = ExtensionChannel.Status()
    /// Since when the iPhone has had neither Wi-Fi nor a hotspot, for `leaveWithoutWiFi`.
    private var noWiFiSince: Date?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "192.0.2.1")
        let v4 = NEIPv4Settings(addresses: ["192.0.2.2"], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [NEIPv4Route(destinationAddress: "192.0.2.0", subnetMask: "255.255.255.252")]
        settings.ipv4Settings = v4
        settings.mtu = 1400
        setTunnelNetworkSettings(settings) { error in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    if error == nil { self.begin() }
                }
            }
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                RunRecord.stopped(reason: reason.rawValue)
                TetherWGSetSpeedTestHandler(nil)
                Self.current = nil
                self.server?.stop()
                self.timer?.cancel()
                self.monitor.cancel()
            }
            completionHandler()
        }
    }

    /// The speed test from Settings > Debug (patch 0029), run here to compare with the app's.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        // status.json shows the new result now rather than at the next 30 s tick (patch 0030).
        let reply: (Data?) -> Void = { [weak self] data in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.setInfo() } }
            completionHandler?(data)
        }
        if !SpeedTest.handle(messageData, reply: reply) { completionHandler?(nil) }
    }

    /// The running provider, for a speed test the core starts.
    nonisolated(unsafe) private static weak var current: PacketTunnelProvider?

    /// GET http://10.7.0.1/speedtest?streams=N from a device (patch 0034): the same run as the
    /// Debug screen's, its result the answer the core sends back. Called on the core's thread.
    private static func remoteSpeedTest(streams: Int) {
        Task.detached {
            let result = await SpeedTest.run(streams: streams, source: "Extension")
            let data = (try? JSONSerialization.data(withJSONObject: result.summary, options: [.sortedKeys])) ?? Data("{}".utf8)
            String(decoding: data, as: UTF8.self).withCString { TetherWGSpeedTestDone(UnsafeMutablePointer(mutating: $0)) }
            DispatchQueue.main.async { MainActor.assumeIsolated { current?.setInfo() } }
        }
    }

    @MainActor
    private func begin() {
        TetherWGUseExtensionLimits()
        Self.current = self
        TetherWGSetSpeedTestHandler { streams in PacketTunnelProvider.remoteSpeedTest(streams: Int(streams)) }
        noteStart()
        server = WireGuardServer()
        drop()
        ExtensionChannel.observe(ExtensionChannel.reload) { MainActor.assumeIsolated { self.sync() } }
        ExtensionChannel.observe(ExtensionChannel.sample) { MainActor.assumeIsolated { self.publish(always: true) } }
        monitor.pathUpdateHandler = { _ in
            DispatchQueue.main.async { MainActor.assumeIsolated { self.sync() } }
        }
        monitor.start(queue: .global(qos: .utility))
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + 30, repeating: 30, leeway: .seconds(15))
        timer.setEventHandler { [weak self] in
            MainActor.assumeIsolated {
                self?.sync()
                self?.watchFailover()
                self?.setInfo()
            }
        }
        timer.resume()
        self.timer = timer
        sync()
    }

    /// A few stray packets reach the tunnel when the network changes. Nothing is meant to.
    private func drop() {
        packetFlow.readPackets { [weak self] _, _ in self?.drop() }
    }

    /// Runs the server on the hotspot and nowhere else, with the setup the app last saved.
    @MainActor
    private func sync() {
        guard let server else { return }
        // Wi-Fi mode: the Wi-Fi address too, and sending over cellular, see WiFiMode.
        let wifiMode = WiFiMode.on
        WireGuardServer.setCellularOnly(wifiMode)
        let interfaces = Interfaces.ipv4()
        let hotspot = Interfaces.listenHosts(in: interfaces, wifiMode: wifiMode)
        leaveWithoutWiFi(interfaces)
        if server.running, hotspot != boundHost {
            server.stop()
            boundHost = nil
            loaded = nil
        }
        if let hotspot {
            var setup: WireGuardSetup?
            do {
                setup = try ExtensionChannel.loadSetup()
            } catch {
                fail("the saved setup can't be read: \(error)")
            }
            if let setup, !server.running {
                do {
                    try server.start(host: hotspot, setup: setup)
                    boundHost = hotspot
                    loaded = setup
                    problem = nil
                    _ = TetherWGBoostThreads()
                } catch {
                    fail("\(error)")
                }
            } else if let setup, setup != loaded {
                do {
                    if setup.serverPrivateKey != loaded?.serverPrivateKey, let boundHost {
                        // A restored backup brings its own server key, which only a new start takes.
                        try server.start(host: boundHost, setup: setup)
                    } else {
                        try server.setPeers(setup)
                    }
                    loaded = setup
                } catch {
                    fail("\(error)")
                }
            }
        }
        publish(always: false)
    }

    /// With home-only rules (patch 0033) cellular doesn't disconnect on-demand, so that a home
    /// Wi-Fi without internet keeps the VPN. Away from home it stops here instead: a minute with no
    /// Wi-Fi and no hotspot address, so a roam between access points doesn't end it. On-demand
    /// connects it again on home Wi-Fi.
    @MainActor
    private func leaveWithoutWiFi(_ interfaces: [String]) {
        let homeOnly = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["homeOnly"] as? Bool ?? false
        guard homeOnly, Interfaces.wifiAddress(in: interfaces) == nil, Interfaces.hotspotAddress(in: interfaces) == nil else {
            noWiFiSince = nil
            return
        }
        let now = Date()
        guard let since = noWiFiSince else { noWiFiSince = now; return }
        if now.timeIntervalSince(since) >= 60 {
            noWiFiSince = nil
            cancelTunnelWithError(nil)
        }
    }

    /// Counts this start and says how the run before it ended, for the diagnostics (patch 0024). A
    /// run that ended without stopTunnel was ended by iOS: over its memory limit, CPU, or a crash.
    @MainActor
    private func noteStart() {
        previousEnd = RunRecord.started()
        setInfo()
    }

    private var previousEnd = ""
    private var diag: String?
    private var diagAt = Date.distantPast

    /// The house moving onto Tether, noticed here too (patch 0026): in VPN mode the app is usually
    /// suspended, and its own watch sees nothing of the extension's traffic. The same rules and
    /// notifications as the app's, every 30 s from the timer.
    private var failover = FailoverWatch()
    private var lastCounters: [String: UInt64] = [:]

    @MainActor
    private func watchFailover(now: Date = Date()) {
        guard let server, server.running else {
            lastCounters = [:]
            return
        }
        _ = server.snapshot()
        var added: [String: UInt64] = [:]
        var counters: [String: UInt64] = [:]
        for peer in server.peerCounters {
            counters[peer.address] = peer.bytes
            let before = lastCounters[peer.address] ?? peer.bytes
            added[peer.address] = peer.bytes >= before ? peer.bytes - before : peer.bytes // a drop is a new start
        }
        lastCounters = counters
        let names = Dictionary((loaded?.serverPeers ?? []).map { ($0.address, $0.name) }, uniquingKeysWith: { a, _ in a })
        for event in failover.record(added, destinations: server.destinations, at: now) {
            let text = FailoverNotice.text(event, device: { names[$0] ?? $0 }, period: nil, now: now)
            Notifier.post(text.title, text.body, id: "failover")
        }
    }
    private let startedAt = Date()

    /// What only Swift knows, for TetherWGDiagnostics and http://10.7.0.1/status.json.
    @MainActor
    private func setInfo() {
        let thermal = ["nominal", "fair", "serious", "critical"]
        let state = ProcessInfo.processInfo.thermalState.rawValue
        let info: [String: Any] = [
            "process": "extension", "build": BuildNumber.text, "starts": RunRecord.starts,
            "startedAt": ISO8601DateFormatter().string(from: startedAt), "previousEnd": previousEnd,
            "thermalState": state < thermal.count ? thermal[state] : "\(state)",
            "lowPowerMode": ProcessInfo.processInfo.isLowPowerModeEnabled,
            "wifiMode": WiFiMode.on, "listening": boundHost ?? "", "problem": problem ?? "",
            "failoverSince": failover.since.map { ISO8601DateFormatter().string(from: $0) } ?? "",
            "speedtest": SpeedTest.latest,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: info, options: [.sortedKeys]),
              let text = String(data: data, encoding: .utf8) else { return }
        text.withCString { TetherWGSetInfo(UnsafeMutablePointer(mutating: $0)) }
    }

    @MainActor
    private func fail(_ message: String) {
        problem = message
    }

    /// The app asks every second while it's on screen. Otherwise this writes only a change.
    @MainActor
    private func publish(always: Bool) {
        var status = ExtensionChannel.Status(problem: problem)
        if let server, server.running {
            let totals = server.snapshot()
            status.up = totals.bytesUp
            status.down = totals.bytesDown
            status.connected = server.connectedAddresses.sorted()
            // At most every 10 s: the app samples every second while on screen, and a report reads
            // every file descriptor and stops Go's world for its memory figures (patch 0026).
            if always {
                if Date().timeIntervalSince(diagAt) >= 10 { diag = WireGuardServer.diagnostics(); diagAt = Date() }
                status.diag = diag
            }
        }
        if always || status.connected != published.connected || status.problem != published.problem {
            ExtensionChannel.write(status)
        }
        status.diag = nil // only the app's samples carry it, so it never counts as a change
        published = status
    }
}

/// The extension's starts and how each run ended, across launches (patch 0024).
enum RunRecord {
    private static let defaults = UserDefaults.standard

    static var starts: Int { defaults.integer(forKey: "runStarts") }

    /// Counts a start and returns how the run before it ended.
    static func started() -> String {
        let count = starts + 1
        defaults.set(count, forKey: "runStarts")
        defer {
            defaults.set(true, forKey: "runOpen")
            defaults.removeObject(forKey: "runEnd")
        }
        if count == 1 { return "none, first start" }
        if let end = defaults.string(forKey: "runEnd") { return end }
        return defaults.bool(forKey: "runOpen") ? "ended by iOS without a stop (memory or CPU limit, or a crash)" : "unknown"
    }

    static func stopped(reason: Int) {
        defaults.set("stopped, reason \(reason), at \(ISO8601DateFormatter().string(from: Date()))", forKey: "runEnd")
        defaults.set(false, forKey: "runOpen")
    }
}

enum BuildNumber {
    static var text: String { "\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] ?? "?")" }
}
