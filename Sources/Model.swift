// File map (all in Sources/):
//   TetherApp.swift     the @main App only
//   Model.swift         Model: what the screen and the Shortcuts actions see, and the timers
//   HotspotSession.swift  the hotspot lifecycle Model runs, and Interfaces, Foundation only
//   Traffic.swift       the server's byte counters, Foundation only
//   Format.swift        bytes and speeds as text
//   MainView.swift      MainView (the main screen), StatusCard, and the speeds
//   DevicesView.swift   the QR code for the next device, and a device's own screen
//   ConfigPage.swift    the page on the hotspot that hands out the next device's config, Foundation only
//   ConfigPageServer.swift  serves that page on the hotspot address
//   AppExpiry.swift     when a sideloaded build stops opening, and the warning before it
//   DemoMode.swift      fake app state for the UI tests, Debug builds only
//   Shortcuts.swift     the Shortcuts actions; ShortcutReply.swift has what they say, Foundation only
//   WireGuardSetup.swift  the hotspot address, WireGuard keys, devices and client configs, Foundation only
//   WireGuardServer.swift  runs the WireGuard server (WireGuard/, Go)
//   KeepAlive.swift, KeepAlivePolicy.swift  the silent sound that keeps Tether running

import OSLog
import SwiftUI
import UIKit

extension KeepAlive: KeepAliveSound {}

/// What SwiftUI observes. The decisions are in `HotspotSession`. This runs it on the watcher and the
/// sampler, tells it when the app comes on screen or leaves, and shows what it has.
@MainActor
final class Model: ObservableObject {
    /// The screen and the Shortcuts actions share it. An action can launch Tether in the
    /// background, with no screen, and this is all that runs then.
    static let shared = Model()

    // These forward to the session, which announces each change through `objectWillChange`.
    var running: Bool {
        get { session.running }
        set { session.running = newValue }
    }
    var downSpeed: Double {
        get { session.downSpeed }
        set { session.downSpeed = newValue }
    }
    var upSpeed: Double {
        get { session.upSpeed }
        set { session.upSpeed = newValue }
    }
    var wireGuardConnected: Set<String> {
        get { session.wireGuardConnected }
        set { session.wireGuardConnected = newValue }
    }
    var configPageURL: String? {
        get { session.configPageURL }
        set { session.configPageURL = newValue }
    }
    var wireGuardPeers: [WireGuardSetup.Peer] { session.wireGuardPeers }
    var wireGuardReady: WireGuardSetup.Ready? { session.wireGuardReady }
    var wireGuardReadyProblem: String? { session.wireGuardReadyProblem }
    var wireGuardDeviceProblem: HotspotSession.DeviceProblem? { session.wireGuardDeviceProblem }
    var wireGuardProblem: String? { session.wireGuardProblem }
    var sharing: Bool { session.sharing }
    var wireGuardNeedsReset: Bool { session.wireGuardNeedsReset }
    var wireGuardEndpoint: String { session.wireGuardEndpoint }

    /// Shares with the router on the Wi-Fi network this iPhone has joined, over cellular, see `WiFiMode`.
    @Published private(set) var wifiMode = WiFiMode.on
    /// Where Wi-Fi mode sends: the cellular interface, or "none". Nil outside it, or before it's known.
    @Published private(set) var egress: String?

    /// The next watcher round, run now, listens on the Wi-Fi address too, or no longer.
    func setWiFiMode(_ on: Bool) {
        guard on != wifiMode else { return }
        WiFiMode.on = on
        WireGuardServer.setCellularOnly(on)
        wifiMode = on
        ExtensionChannel.post(ExtensionChannel.reload)
        syncWithHotspot()
        noteEgress()
    }

    /// Logs where Wi-Fi mode's traffic leaves when that changes, and shows it.
    private func noteEgress() {
        var now: String?
        if wifiMode, !vpnMode, servers.app.running {
            _ = servers.app.snapshot() // reads egress fresh, off screen too where the sampler doesn't run
            now = servers.app.egress
        }
        guard now != egress else { return }
        if let now {
            Self.append(now == "none"
                ? "Wi-Fi mode: no cellular interface, refusing connections (\(servers.app.refused) so far)"
                : "Wi-Fi mode: traffic leaves on \(now)")
        }
        egress = now
    }

    /// When this build stops opening, from its provisioning profile. Nil without one.
    var expires: Date? = AppExpiry.installed { didSet { refreshExpiryWarning() } }
    /// "Tether stops opening in 2 days ...", in the last three days before `expires`. Refreshed by
    /// the 1 s sampler, so it appears on time even on a screen where nothing else changes.
    @Published private(set) var expiryWarning: String?

    private let session: HotspotSession
    private let servers: ServerSwitch
    private let sound: SoundSwitch
    /// Keeps running through the VPN extension instead of the silent sound.
    @Published private(set) var vpnMode: Bool
    var vpnAvailable: Bool { ExtensionServer.available }

    /// Stops the server that's running. The next watcher round starts the other one.
    func setVPNMode(_ on: Bool) {
        guard on != vpnMode else { return }
        servers.stop()
        servers.useVPN = on
        sound.off = on
        vpnMode = on
        UserDefaults.standard.set(on, forKey: "vpnMode")
        if on { try? ExtensionChannel.save(session.setup) }
        let vpn = servers.vpn
        Task {
            if on { await vpn.turnOn() } else { await vpn.turnOff() }
            self.syncWithHotspot()
        }
    }

    private static let logger = Logger(subsystem: "com.vsvirskyi.phoneshare", category: "tether")

    #if DEBUG
    /// Set in a demo launch (`-TetherDemo`, see DemoMode.swift). Nothing real runs then.
    private var demo: DemoState?
    #endif

    init() {
        #if DEBUG
        let demo = DemoState.fromLaunchArguments()
        let secrets: SecretStore = demo?.secrets() ?? KeychainSecrets()
        #else
        let secrets: SecretStore = KeychainSecrets()
        #endif
        let vpn = UserDefaults.standard.bool(forKey: "vpnMode") && ExtensionServer.available
        WireGuardServer.setCellularOnly(WiFiMode.on)
        vpnMode = vpn
        servers = ServerSwitch(app: WireGuardServer(), vpn: ExtensionServer(log: Self.append), useVPN: vpn)
        sound = SoundSwitch(sound: KeepAlive(log: Self.append), off: vpn)
        session = HotspotSession(devices: WireGuardDevices(secrets: secrets), server: servers,
                                 keepAlive: sound, page: ConfigPageServer(),
                                 sceneActive: UIApplication.shared.applicationState != .background,
                                 hotspotAddress: { Interfaces.listenHosts(wifiMode: WiFiMode.on) }, log: Self.append)
        session.willChange = { [weak self] in self?.objectWillChange.send() }
        #if DEBUG
        if let demo {
            self.demo = demo
            demo.apply(to: self)
            return // no server, keep-alive audio, watcher, sampler or scene observers
        }
        #endif
        refreshExpiryWarning()
        observeScene()
        if vpnMode {
            try? ExtensionChannel.save(session.setup)
            Task { await servers.vpn.turnOn() }
        }
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                self?.session.watch()
                self?.noteEgress()
                // The slack lets iOS wake the app for this together with other timers.
                let interval = KeepAlivePolicy.watchInterval(sceneActive: self?.session.sceneActive ?? false)
                try? await Task.sleep(for: interval.every, tolerance: interval.tolerance)
            }
        }
        if session.sceneActive { startSampler() }
    }

    /// Every second while the app is on screen. In the background nothing on screen needs it, so it stops.
    private func startSampler() {
        sampler?.cancel()
        sampler = Task { [weak self] in
            while !Task.isCancelled {
                self?.sampleTraffic()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    /// Publishes only when the text changes, so the sampler doesn't redraw the screen every second.
    func refreshExpiryWarning(now: Date = Date()) {
        var now = now
        #if DEBUG
        if demo != nil { now = DemoScenario.now }
        #endif
        let warning = expires.flatMap { AppExpiry.warning(expires: $0, now: now) }
        if warning != expiryWarning { expiryWarning = warning }
    }

    private var watcher: Task<Void, Never>?
    private var sampler: Task<Void, Never>?

    /// See `HotspotSession.syncWithHotspot`.
    func syncWithHotspot() {
        session.syncWithHotspot()
    }

    /// See `HotspotSession.wake`.
    @discardableResult
    func wake() -> Bool {
        #if DEBUG
        if demo != nil { return true }
        #endif
        return session.wake()
    }

    func shortcutState() -> ShortcutReply.State {
        session.shortcutState()
    }

    func resetWireGuard() {
        session.resetWireGuard()
    }

    func renameWireGuardDevice(_ id: WireGuardSetup.Peer.ID, to name: String) {
        session.renameWireGuardDevice(id, to: name)
    }

    /// See `HotspotSession.removeWireGuardDevice`.
    @discardableResult
    func removeWireGuardDevice(_ id: WireGuardSetup.Peer.ID) -> Bool {
        session.removeWireGuardDevice(id)
    }

    func wireGuardConfig(for ready: WireGuardSetup.Ready) -> String {
        session.wireGuardConfig(for: ready)
    }

    /// The expiry warning and the session's sample, see `HotspotSession.sampleTraffic`.
    func sampleTraffic() {
        refreshExpiryWarning()
        session.sampleTraffic()
    }

    private func observeScene() {
        let center = NotificationCenter.default
        func observe(_ name: Notification.Name, _ action: @escaping @MainActor (Model) -> Void) {
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { if let self { action(self) } }
            }
        }
        observe(UIApplication.didBecomeActiveNotification) { model in
            model.session.cameOnScreen()
            model.startSampler() // samples at once, then every second again
        }
        observe(UIApplication.willResignActiveNotification) { model in
            model.session.leftScreen()
            model.sampler?.cancel()
        }
        observe(UIApplication.didReceiveMemoryWarningNotification) { $0.session.freeMemory() }
    }

    /// Internal log, read in Console.app. Nothing in the app shows it.
    private static func append(_ s: String) {
        logger.info("\(s, privacy: .public)")
    }
}
