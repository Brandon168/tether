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
        Task {
            // Sharing away from home (a hotspot on the road) is a start by hand: on until Stop.
            if !plan.manual, !plan.homeNetworks.isEmpty, let ssid = await HomeNetwork.current(), !plan.homeNetworks.contains(ssid) {
                startedByHand()
            } else if !plan.manual, !plan.homeNetworks.isEmpty, host.contains("172.20.10."), await HomeNetwork.current() == nil {
                startedByHand() // the hotspot, and no Wi-Fi at all
            }
            await turnOn()
        }
    }

    /// Model saves it, and sets `plan.manual`.
    var startedByHand: () -> Void = {}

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

    /// When iOS runs the extension by itself (patch 0026). `homeNetworks` empty: everywhere, as before
    /// a home network is known. Otherwise only on those Wi-Fi networks, and off elsewhere, so it's
    /// armed at home for the router's failover and never left running by accident on the road.
    /// `manual`: Start was tapped away from home, for a hotspot there, so everywhere until Stop.
    struct Plan: Equatable {
        var homeNetworks: [String] = []
        var manual = false

        var rules: [NEOnDemandRule] {
            if manual || homeNetworks.isEmpty {
                let always = NEOnDemandRuleConnect()
                always.interfaceTypeMatch = .any
                return [always]
            }
            let home = NEOnDemandRuleConnect()
            home.interfaceTypeMatch = .wiFi
            home.ssidMatch = homeNetworks
            // Cellular primary leaves it as it is (patch 0033): when home Wi-Fi loses its internet,
            // iOS makes cellular primary while the iPhone stays on that Wi-Fi, which is exactly when
            // the router fails over to Tether. A Disconnect here stopped the VPN then. Leaving home
            // for cellular, the extension stops itself once Wi-Fi is gone (`homeOnly`).
            let cellular = NEOnDemandRuleIgnore()
            cellular.interfaceTypeMatch = .cellular
            let elsewhere = NEOnDemandRuleDisconnect()
            elsewhere.interfaceTypeMatch = .any
            return [home, cellular, elsewhere]
        }

        /// Runs only at home: the extension leaves by itself when the iPhone has no Wi-Fi or hotspot.
        var homeOnly: Bool { !manual && !homeNetworks.isEmpty }

        /// What's saved with the configuration, to tell whether it needs saving again.
        var signature: String { homeOnly ? "home2:" + homeNetworks.sorted().joined(separator: "\n") : "everywhere" }
    }

    var plan = Plan()

    /// Saves the configuration only when it's missing, off or has other rules: iOS stops a running
    /// tunnel on a save. An app update stops the extension too, so this runs at launch, and the
    /// first start after an update can fail with an internal error, so a failed start gets one more
    /// try. With home networks and no manual start, it connects now only on one of them: on-demand
    /// decides the rest.
    func turnOn() async {
        // One at a time (patch 0033): Start, a plan change and launch each call this, and two
        // saves from the same load make the second fail with "configuration is stale".
        let previous = turning
        let task = Task { @MainActor in
            await previous?.value
            await self.turnOnNow()
        }
        turning = task
        await task.value
    }

    private var turning: Task<Void, Never>?

    private func turnOnNow(retry: Bool = true) async {
        let plan = self.plan
        do {
            let manager = try await NETunnelProviderManager.loadAllFromPreferences().first ?? NETunnelProviderManager()
            let saved = UserDefaults.standard.string(forKey: "vpnRules")
            if manager.protocolConfiguration == nil || !manager.isEnabled || !manager.isOnDemandEnabled || saved != plan.signature {
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
                proto.serverAddress = "Tether"
                proto.providerConfiguration = ["homeOnly": plan.homeOnly]
                manager.protocolConfiguration = proto
                manager.localizedDescription = "Tether"
                manager.isEnabled = true
                manager.onDemandRules = plan.rules
                manager.isOnDemandEnabled = true
                try await manager.saveToPreferences()
                try await manager.loadFromPreferences()
                UserDefaults.standard.set(plan.signature, forKey: "vpnRules")
                log("VPN mode: on-demand \(plan.manual ? "everywhere until Stop" : plan.homeNetworks.isEmpty ? "everywhere (no home network yet)" : "on \(plan.homeNetworks.count) home network(s)")")
            }
            if !plan.manual, !plan.homeNetworks.isEmpty {
                guard let ssid = await HomeNetwork.current(), plan.homeNetworks.contains(ssid) else { return }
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
        } catch NEVPNError.configurationStale where retry {
            // Saved elsewhere (Settings, another call) since the load: load it again once.
            log("VPN mode: configuration was stale, loading it again")
            await turnOnNow(retry: false)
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
        UserDefaults.standard.removeObject(forKey: "vpnRules") // the next turnOn saves its rules again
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

/// The Wi-Fi network this iPhone is on (patch 0026), for VPN mode's home networks. Needs the Access
/// Wi-Fi Information entitlement, and an enabled VPN configuration of this app, which VPN mode has.
enum HomeNetwork {
    static func current() async -> String? {
        await withCheckedContinuation { done in
            NEHotspotNetwork.fetchCurrent { done.resume(returning: $0?.ssid) }
        }
    }
}
