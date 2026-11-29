import Foundation
import Network
import NetworkExtension
import TetherWG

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
                self.server?.stop()
                self.timer?.cancel()
                self.monitor.cancel()
            }
            completionHandler()
        }
    }

    @MainActor
    private func begin() {
        TetherWGUseExtensionLimits()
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
        let hotspot = Interfaces.listenHosts(wifiMode: wifiMode)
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
        }
        if always || status.connected != published.connected || status.problem != published.problem {
            ExtensionChannel.write(status)
        }
        published = status
    }
}

enum BuildNumber {
    static var text: String { "\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] ?? "?")" }
}
