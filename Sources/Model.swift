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
//   DataMeter.swift     bytes per device per day, and the plan's allotment, Foundation only
//   Notifier.swift      local notifications
//   BatteryGuard.swift  stops sharing on a low battery, Foundation only
//   FailoverWatch.swift  notices the house moving onto Tether and back, Foundation only
//   SetupBackup.swift   the encrypted backup file of the setup and settings; BackupView.swift its screens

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

    /// Bytes per device per day, saved across launches, see `DataMeter`.
    @Published private(set) var meter = Model.loadMeter()
    private var meterStarts = 0
    private var meterSaved = Date.distantPast
    /// Counted since the last save.
    private var meterDirty = false

    /// Reads the devices' counters into the meter, on every watcher round, and warns at 80% and 95%
    /// of the allotment. Returns what each device added since the last round.
    @discardableResult
    private func meterTick(now: Date = Date()) -> [String: UInt64] {
        var m = meter
        var added: [String: UInt64] = [:]
        if !vpnMode, servers.app.running {
            if servers.app.starts != meterStarts {
                meterStarts = servers.app.starts
                m.restart()
            }
            added = m.record(servers.app.peerCounters, at: now)
            if !added.isEmpty { meterDirty = true }
        }
        if let percent = m.warning(now: now) {
            let used = Format.bytes(m.periodTotal(now: now))
            Self.append("data meter: \(percent)% of the allotment, \(used)")
            Notifier.post("Tether: \(percent)% of your data", "Devices used \(used) of \(Format.bytes(m.allotment)) through Tether this period.",
                          id: "meter.\(percent)")
            meterSaved = .distantPast // the warning is saved at once, so it never comes twice
            meterDirty = true
        }
        if m != meter { meter = m }
        if meterDirty, now.timeIntervalSince(meterSaved) >= 30 { saveMeter(now: now) }
        return added
    }

    /// The house on Tether: real traffic after a quiet spell, see `FailoverWatch`.
    private var failover = FailoverWatch()
    /// Since when real traffic goes through Tether, nil while only keepalives and pings do.
    var failoverSince: Date? { failover.since }

    /// Notifies when the house moves onto Tether, every 30 minutes while it stays, and when it's back.
    private func noteFailover(_ added: [String: UInt64], now: Date = Date()) {
        for event in failover.record(added, destinations: vpnMode ? nil : servers.app.destinations, at: now) {
            switch event {
            case let .started(device, _): Self.append("failover: real traffic through Tether, mostly \(deviceName(device))")
            case let .ended(bytes, _): Self.append("failover over: \(Format.bytes(bytes))")
            case .update: break
            }
            let period = "\(Format.bytes(meter.periodTotal(now: now))) of \(Format.bytes(meter.allotment))"
            let text = FailoverNotice.text(event, device: deviceName, period: period, now: now)
            Notifier.post(text.title, text.body, id: "failover")
        }
    }

    /// Stops sharing on a low battery that isn't charging, see `BatteryGuard`. Saved.
    @Published private(set) var batteryGuard = Model.loadGuard()

    struct Battery: Equatable {
        /// 0 to 1, nil while iOS doesn't know.
        var level: Double?
        var charging: Bool
        var lowPower: Bool
    }

    var battery: Battery {
        let device = UIDevice.current
        return Battery(level: device.batteryLevel < 0 ? nil : Double(device.batteryLevel),
                       charging: device.batteryState == .charging || device.batteryState == .full,
                       lowPower: ProcessInfo.processInfo.isLowPowerModeEnabled)
    }

    func setBatteryGuard(enabled: Bool? = nil, threshold: Int? = nil) {
        if let enabled { batteryGuard.enabled = enabled }
        if let threshold { batteryGuard.threshold = threshold }
        if let data = try? JSONEncoder().encode(batteryGuard) { UserDefaults.standard.set(data, forKey: "batteryGuard") }
        syncWithHotspot()
    }

    private static func loadGuard() -> BatteryGuard {
        UserDefaults.standard.data(forKey: "batteryGuard").flatMap { try? JSONDecoder().decode(BatteryGuard.self, from: $0) } ?? BatteryGuard()
    }

    /// Before every look at the hotspot: the guard decides whether Tether may share.
    private func checkBattery() {
        #if DEBUG
        if demo != nil { return }
        #endif
        let now = battery
        var g = batteryGuard
        let changed = g.update(level: now.level, charging: now.charging)
        if g != batteryGuard { batteryGuard = g }
        session.held = g.holding || stopped
        guard changed else { return }
        // The battery guard holds the VPN extension too (patch 0026), which runs without the app.
        if vpnMode, !stopped {
            let vpn = servers.vpn
            Task { if g.holding { await vpn.turnOff() } else { await vpn.turnOn() } }
        }
        let percent = now.level.map { "\(Int(($0 * 100).rounded()))%" } ?? "unknown"
        if g.holding {
            Self.append("battery guard: \(percent), not charging, stopping")
            Notifier.post("Tether stopped: battery \(percent)",
                          "Under \(g.threshold)% and not charging, so Tether stopped sharing and its keep-alive sound. It starts again on the charger (with the Start Tether automation) or at \(g.threshold + BatteryGuard.margin)%.",
                          id: "battery")
        } else {
            Self.append("battery guard: \(percent), charging \(now.charging), sharing again")
            if g.enabled {
                Notifier.post("Tether is sharing again", now.charging ? "The iPhone is charging." : "The battery is back at \(percent).", id: "battery")
            }
        }
    }

    private let launched = Date()

    /// GET /status.json on the config page's addresses, and on the hotspot's in Wi-Fi mode (patch
    /// 0019), for a monitor on the router. Only state: no keys, no config, nothing to connect with.
    func statusJSON(now: Date = Date()) -> Data {
        if !vpnMode, servers.app.running { _ = servers.snapshot() } // fresh off screen too
        let counters = Dictionary(servers.peerCounters.map { ($0.address, $0) }, uniquingKeysWith: { a, _ in a })
        let hosts = session.listeningOn
        let wifi = hosts.contains { !$0.hasPrefix("172.20.10.") }
        let hotspot = hosts.contains { $0.hasPrefix("172.20.10.") }
        let battery = self.battery
        let total = meter.periodTotal(now: now)
        let status = StatusReport(
            version: BuildInfo.text, uptimeSeconds: Int(now.timeIntervalSince(launched)), generated: now,
            battery: .init(percent: battery.level.map { Int(($0 * 100).rounded()) }, charging: battery.charging, lowPowerMode: battery.lowPower),
            // iOS doesn't say whether a hotspot device is on Wi-Fi, USB or Bluetooth.
            mode: wifi && hotspot ? "wifi+hotspot" : wifi ? "wifi" : hotspot ? "hotspot" : "off",
            vpnMode: vpnMode, serving: sharing, listening: hosts, failoverSince: failoverSince,
            devices: wireGuardPeers.map { peer in
                .init(name: peer.name, address: peer.address, connected: wireGuardConnectedNow.contains(peer.address),
                      lastHandshake: counters[peer.address]?.handshake,
                      todayBytes: meter.today(peer.address, now: now), periodBytes: meter.period(peer.address, now: now))
            },
            data: .init(periodStart: meter.periodStart(now: now), usedBytes: total, allotmentBytes: meter.allotment,
                        percent: meter.allotment > 0 ? Double(total * 1000 / meter.allotment) / 10 : 0),
            batteryGuard: .init(enabled: batteryGuard.enabled, thresholdPercent: batteryGuard.threshold, holding: batteryGuard.holding))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let body = (try? encoder.encode(status)) ?? Data("{}".utf8)
        return withDiagnostics(body) + Data("\n".utf8)
    }

    /// The WireGuard server's diagnostics under "diagnostics" (patch 0024): the app's own server's,
    /// or in VPN mode the extension's last sample, which carries its own "now". A suspended app
    /// serves nothing, so http://10.7.0.1/status.json over the tunnel has the extension's at once.
    private func withDiagnostics(_ body: Data) -> Data {
        var text: String?
        if vpnMode {
            ExtensionChannel.post(ExtensionChannel.sample) // for the next request
            text = ExtensionChannel.readStatus(within: 120)?.diag
        } else if servers.app.running {
            text = WireGuardServer.diagnostics()
        }
        guard let text, let diag = try? JSONSerialization.jsonObject(with: Data(text.utf8)),
              var object = try? JSONSerialization.jsonObject(with: body) as? [String: Any] else { return body }
        object["diagnostics"] = diag
        return (try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])) ?? body
    }

    /// The connected devices from the last snapshot, also off screen where the sampler doesn't publish them.
    private var wireGuardConnectedNow: Set<String> { sharing ? servers.connectedAddresses : [] }

    /// The allotment in GB, the way the plan says it.
    func setAllotment(gigabytes: Int) {
        meter.allotment = UInt64(max(gigabytes, 1)) * 1_000_000_000
        saveMeter()
    }

    func setResetDay(_ day: Int) {
        meter.resetDay = day
        saveMeter()
    }

    /// A device's name for the meter, or its tunnel address once it's removed.
    func deviceName(_ address: String) -> String {
        wireGuardPeers.first { $0.address == address }?.name ?? address
    }

    private func saveMeter(now: Date = Date()) {
        meterSaved = now
        meterDirty = false
        if let data = try? JSONEncoder().encode(meter) { UserDefaults.standard.set(data, forKey: "dataMeter") }
    }

    private static func loadMeter() -> DataMeter {
        UserDefaults.standard.data(forKey: "dataMeter").flatMap { try? JSONDecoder().decode(DataMeter.self, from: $0) } ?? DataMeter()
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
        let stopped = stopped
        Task {
            if on { await self.learnHomeNetwork() }
            if on, !stopped { await vpn.turnOn() } else { await vpn.turnOff() }
            self.syncWithHotspot()
        }
    }

    // MARK: Stop and Start (patch 0026)

    /// Stop on the main screen or in Shortcuts: nothing runs until Start. Saved.
    @Published private(set) var stopped = UserDefaults.standard.bool(forKey: "userStopped")

    /// Everything off: the server and the config pages, the VPN extension with its on-demand rules
    /// (or iOS would start it again), and the keep-alive sound (so iOS suspends Tether).
    func stopAll(reason: String) {
        guard !stopped else { return }
        stopped = true
        UserDefaults.standard.set(true, forKey: "userStopped")
        Self.append("stopped from \(reason)")
        session.held = true
        syncWithHotspot()
        setManual(false)
        if vpnMode {
            let vpn = servers.vpn
            Task { await vpn.turnOff() }
        }
    }

    /// Start: shares again as before the Stop. Away from home in VPN mode, that's a start by hand,
    /// which keeps the extension running everywhere until the next Stop.
    func startAll() {
        if stopped {
            stopped = false
            UserDefaults.standard.set(false, forKey: "userStopped")
            Self.append("started from the app")
        }
        checkBattery()
        if vpnMode {
            let vpn = servers.vpn
            Task {
                if !self.homeNetworks.isEmpty, !self.homeNetworks.contains(await HomeNetwork.current() ?? "") { self.setManual(true) }
                await vpn.turnOn()
            }
        }
        wake()
    }

    /// Puts the VPN configuration back as the enabled, on-demand one. iOS keeps one VPN configuration
    /// enabled: another app's VPN starting turns this one off, on-demand with it, and nothing turns
    /// it back on by itself. Called when Tether comes on screen, for tether://on and by Start Tether;
    /// `turnOn` saves only when the configuration is off or changed. A Stop and the battery guard hold.
    func rearmVPN() {
        guard vpnMode, !stopped, !batteryGuard.holding else { return }
        let vpn = servers.vpn
        Task { await vpn.turnOn() }
    }

    /// The VPN extension's memory and CPU, from its last sample (patch 0027): what iOS ends it on
    /// (about 50 MB) and what it costs the battery. Nil outside VPN mode or without a sample.
    var extensionFigures: String? {
        guard vpnMode, let text = ExtensionChannel.readStatus(within: 120)?.diag,
              let diag = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let process = diag["process"] as? [String: Any],
              let now = process["footprintMB"] as? Double else { return nil }
        let peak = (process["footprintPeakMB"] as? Double).map { ", peak \(Int($0.rounded())) MB" } ?? ""
        var cpu = ""
        for (key, span) in [("cpu60mPercent", "1 h"), ("cpu10mPercent", "10 min"), ("cpuAvgPercent", "avg")] {
            if let v = diag[key] as? Double, v >= 0 {
                cpu = "CPU " + String(format: "%.1f", v) + "% (" + span + ")"
                break
            }
        }
        return "\(Int(now.rounded())) MB\(peak) · \(cpu)"
    }

    // MARK: Home networks (patch 0026)

    /// The Wi-Fi networks where VPN mode is armed by itself, see `ExtensionServer.Plan`. Learned
    /// from the network Tether shares on over home Wi-Fi, and editable. Saved.
    @Published private(set) var homeNetworks = UserDefaults.standard.stringArray(forKey: "homeNetworks") ?? []
    /// Started by hand away from home: on everywhere until Stop.
    private var manualVPN = UserDefaults.standard.bool(forKey: "vpnManual")
    private var lastLearn = Date.distantPast

    func addHomeNetwork(_ name: String) {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, !homeNetworks.contains(name) else { return }
        setHomeNetworks(homeNetworks + [name])
    }

    func removeHomeNetworks(at offsets: IndexSet) {
        setHomeNetworks(homeNetworks.enumerated().filter { !offsets.contains($0.offset) }.map(\.element))
    }

    /// The network this iPhone is on now, if it can be read.
    func currentNetwork() async -> String? { await HomeNetwork.current() }

    private func setHomeNetworks(_ list: [String]) {
        homeNetworks = list
        UserDefaults.standard.set(list, forKey: "homeNetworks")
        Self.append("home networks: \(list.count)")
        applyPlan()
    }

    private func setManual(_ on: Bool) {
        guard on != manualVPN else { return }
        manualVPN = on
        UserDefaults.standard.set(on, forKey: "vpnManual")
        if on { Self.append("VPN mode started by hand away from home: on until Stop") }
        applyPlan()
    }

    /// The extension's on-demand rules follow the home networks and a start by hand.
    private func applyPlan() {
        servers.vpn.plan = .init(homeNetworks: homeNetworks, manual: manualVPN)
        guard vpnMode, !stopped, !batteryGuard.holding else { return }
        let vpn = servers.vpn
        Task { await vpn.turnOn() }
    }

    /// Sharing over home Wi-Fi with a device (the router) connected means this Wi-Fi network is
    /// home. At most once a minute, from the watcher and when VPN mode is turned on.
    private func learnHomeNetwork(now: Date = Date()) async {
        guard wifiMode, now.timeIntervalSince(lastLearn) >= 60 else { return }
        lastLearn = now
        guard let ssid = await HomeNetwork.current(), !homeNetworks.contains(ssid) else { return }
        if sharing, !wireGuardConnectedNow.isEmpty { addHomeNetwork(ssid) } // the router is connected here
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
        let vpn = ExtensionServer.available && VPNDefault.startsInVPN(domain: Bundle.main.bundleIdentifier ?? "")
        WireGuardServer.setCellularOnly(WiFiMode.on)
        vpnMode = vpn
        servers = ServerSwitch(app: WireGuardServer(), vpn: ExtensionServer(log: Self.append), useVPN: vpn)
        sound = SoundSwitch(sound: KeepAlive(log: Self.append), off: vpn)
        session = HotspotSession(devices: WireGuardDevices(secrets: secrets), server: servers,
                                 keepAlive: sound, page: ConfigPageServer(), statusPage: ConfigPageServer(),
                                 sceneActive: UIApplication.shared.applicationState != .background,
                                 hotspotAddress: { Interfaces.listenHosts(wifiMode: WiFiMode.on) }, log: Self.append)
        session.willChange = { [weak self] in self?.objectWillChange.send() }
        session.status = { [weak self] in self?.statusJSON() ?? Data("{}".utf8) }
        servers.vpn.plan = .init(homeNetworks: homeNetworks, manual: manualVPN)
        servers.vpn.startedByHand = { [weak self] in self?.setManual(true) }
        session.held = stopped
        TetherShortcuts.keep()
        #if DEBUG
        if let demo {
            self.demo = demo
            demo.apply(to: self)
            return // no server, keep-alive audio, watcher, sampler or scene observers
        }
        #endif
        refreshExpiryWarning()
        UIDevice.current.isBatteryMonitoringEnabled = true
        checkBattery()
        observeScene()
        if vpnMode {
            try? ExtensionChannel.save(session.setup)
            if !stopped { Task { await servers.vpn.turnOn() } }
        }
        watcher = Task { [weak self] in
            while !Task.isCancelled {
                self?.checkBattery()
                self?.session.watch()
                self?.noteEgress()
                if let added = self?.meterTick() { self?.noteFailover(added) }
                if self?.sharing == true { Task { await self?.learnHomeNetwork() } }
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
        checkBattery()
        session.syncWithHotspot()
    }

    /// See `HotspotSession.wake`.
    @discardableResult
    func wake() -> Bool {
        #if DEBUG
        if demo != nil { return true }
        #endif
        checkBattery()
        return session.wake()
    }

    func shortcutState() -> ShortcutReply.State {
        session.shortcutState()
    }

    func resetWireGuard() {
        session.resetWireGuard()
    }

    var wireGuardLoaded: Bool { session.wireGuardLoaded }

    /// What a backup saves (patch 0021). Nil while the saved setup isn't loaded: the keys in use then
    /// are new ones nothing saved, and a backup of them would restore the wrong setup.
    func backup() -> SetupBackup? {
        guard session.wireGuardLoaded else { return nil }
        return SetupBackup(created: Date(), madeBy: BuildInfo.text, setup: session.setup, meter: meter,
                           batteryGuard: batteryGuard, vpnMode: vpnMode, wifiMode: wifiMode)
    }

    /// The setup first, so a failure throws and leaves everything as it was: in VPN mode the
    /// extension's copy (it runs the server there), then the Keychain, putting the extension's copy
    /// back if that fails. Only then the reload, the settings, and the server with the new keys.
    func restore(_ backup: SetupBackup) throws {
        var next = backup.setup
        next.prepareReady() // the ready device now, so the extension's copy matches the Keychain's
        let vpn = vpnMode
        // Its 30 s sync may read this before the Keychain save below; a failed save puts the old one back at once.
        if vpn { try ExtensionChannel.save(next) }
        do {
            try session.restoreWireGuard(next)
        } catch {
            if vpn { try? ExtensionChannel.save(session.setup) }
            throw error
        }
        // A reload restarts the extension's server with the new key.
        if vpn { ExtensionChannel.post(ExtensionChannel.reload) }
        if let restored = backup.meter {
            meter = restored
            saveMeter()
        }
        if let g = backup.batteryGuard { setBatteryGuard(enabled: g.enabled, threshold: g.threshold) }
        if let on = backup.wifiMode { setWiFiMode(on) }
        if let on = backup.vpnMode, vpnAvailable { setVPNMode(on) }
        syncWithHotspot()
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
            model.checkBattery()
            model.rearmVPN() // another app's VPN may have taken the one enabled slot since launch
            model.session.cameOnScreen()
            model.startSampler() // samples at once, then every second again
        }
        observe(UIApplication.willResignActiveNotification) { model in
            model.saveMeter()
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
