import Foundation
import NetworkExtension

/// The WireGuard server in the VPN extension, as `HotspotSession` uses it. The extension watches the
/// hotspot and runs the server by itself, so this hands it the setup and reads its status.
@MainActor
final class ExtensionServer: WireGuardServing {
    private(set) var running = false
    private(set) var connectedAddresses: Set<String> = []
    private var problem: String?
    private let log: @MainActor (String) -> Void

    init(log: @escaping @MainActor (String) -> Void) {
        self.log = log
    }

    static var available: Bool {
        (try? FileManager.default.contentsOfDirectory(atPath: Bundle.main.builtInPlugInsPath ?? ""))?.isEmpty == false
    }

    func start(host: String, setup: WireGuardSetup, port: UInt16) throws {
        // Saved first: the extension can start and wait for this whatever goes wrong here.
        try ExtensionChannel.save(setup)
        if let problem {
            self.problem = nil
            throw WireGuardServer.Failure(message: problem)
        }
        running = true
        ExtensionChannel.post(ExtensionChannel.reload)
        Task { await turnOn() }
    }

    /// The extension stops its server itself when the hotspot goes.
    func stop() {
        running = false
        connectedAddresses = []
    }

    func setPeers(_ setup: WireGuardSetup) throws {
        guard running else { return }
        try ExtensionChannel.save(setup)
        ExtensionChannel.post(ExtensionChannel.reload)
    }

    func snapshot() -> TrafficTotals {
        ExtensionChannel.post(ExtensionChannel.sample)
        guard let status = ExtensionChannel.readStatus(within: 15) else {
            connectedAddresses = []
            return TrafficTotals()
        }
        connectedAddresses = Set(status.connected)
        if running, let failure = status.problem {
            problem = failure
            running = false
        }
        return TrafficTotals(bytesUp: status.up, bytesDown: status.down)
    }

    func freeMemory() {}

    /// Saves the configuration only when it's missing or off: iOS stops a running tunnel on a save.
    /// An app update stops the extension too, so this runs at launch, and the first start after an
    /// update can fail with an internal error, so a failed start gets one more try.
    func turnOn() async {
        do {
            let manager = try await NETunnelProviderManager.loadAllFromPreferences().first ?? NETunnelProviderManager()
            if manager.protocolConfiguration == nil || !manager.isEnabled || !manager.isOnDemandEnabled {
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
                proto.serverAddress = "Tether"
                manager.protocolConfiguration = proto
                manager.localizedDescription = "Tether"
                manager.isEnabled = true
                let always = NEOnDemandRuleConnect()
                always.interfaceTypeMatch = .any
                manager.onDemandRules = [always]
                manager.isOnDemandEnabled = true
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
            }
            for attempt in 1...2 {
                switch manager.connection.status {
                case .connected, .connecting, .reasserting: return
                default: break
                }
                do {
                    try manager.connection.startVPNTunnel()
                } catch where attempt == 1 {
                    log("VPN mode: first start failed: \(error)")
                }
                try? await Task.sleep(for: .seconds(2))
            }
        } catch {
            log("VPN mode: \(error)")
            problem = "Keep running with a VPN: \(error.localizedDescription)"
            running = false
        }
    }

    /// Off for good: without on-demand off first, iOS would start it again.
    func turnOff() async {
        guard let manager = try? await NETunnelProviderManager.loadAllFromPreferences().first else { return }
        manager.isOnDemandEnabled = false
        try? await manager.saveToPreferences()
        manager.connection.stopVPNTunnel()
    }
}

/// The app's own server or the extension's, by the VPN mode setting.
@MainActor
final class ServerSwitch: WireGuardServing {
    let app: WireGuardServer
    let vpn: ExtensionServer
    var useVPN: Bool
    private var server: WireGuardServing { useVPN ? vpn : app }

    init(app: WireGuardServer, vpn: ExtensionServer, useVPN: Bool) {
        self.app = app
        self.vpn = vpn
        self.useVPN = useVPN
    }

    var running: Bool { server.running }
    var connectedAddresses: Set<String> { server.connectedAddresses }
    var peerCounters: [PeerCounter] { server.peerCounters }
    func start(host: String, setup: WireGuardSetup, port: UInt16) throws { try server.start(host: host, setup: setup, port: port) }
    func stop() { server.stop() }
    func setPeers(_ setup: WireGuardSetup) throws { try server.setPeers(setup) }
    func snapshot() -> TrafficTotals { server.snapshot() }
    func freeMemory() { server.freeMemory() }
}

/// The silent sound, which VPN mode doesn't need.
@MainActor
final class SoundSwitch: KeepAliveSound {
    let sound: KeepAliveSound
    var off: Bool

    init(sound: KeepAliveSound, off: Bool) {
        self.sound = sound
        self.off = off
    }

    var playing: Bool { !off && sound.playing }
    var sounding: Bool { off || sound.sounding }
    func start() { if off { sound.stop() } else { sound.start() } }
    func stop() { sound.stop() }
}
