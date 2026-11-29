import SwiftUI

struct MainView: View {
    @ObservedObject private var model = Model.shared
    @Environment(\.dynamicTypeSize) private var textSize
    @State private var pickingBackup = false
    @State private var backupPanel: BackupSection.Panel?

    /// A device's name and state side by side. At the accessibility text sizes they'd break words
    /// ("Connect-ed"), so the state goes under the name.
    private var deviceRow: AnyLayout {
        textSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout())
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    StatusCard(model: model)
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())

                if let warning = model.expiryWarning {
                    Section {
                        Label {
                            Text(warning)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("app.expiry")
                    }
                }

                if model.batteryGuard.holding {
                    Section {
                        Label {
                            Text("Stopped on low battery. Tether shares again on the charger or at \(model.batteryGuard.threshold + BatteryGuard.margin)%.")
                        } icon: {
                            Image(systemName: "battery.25percent").foregroundStyle(.orange)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("battery.holding")
                    }
                }

                // Above the QR code, so a reason it doesn't work and the way out are both here.
                WireGuardProblemSection(model: model)

                if model.sharing {
                    Section {
                        SpeedRow(down: model.downSpeed, up: model.upSpeed)
                    }
                }

                // How it shares: the two switches that change what Tether does, before the devices
                // that use it. Home Wi-Fi decides where WireGuard listens and where traffic leaves;
                // background VPN only decides what keeps Tether running.
                Section {
                    Toggle("Share over home Wi-Fi", isOn: Binding(get: { model.wifiMode }, set: { model.setWiFiMode($0) }))
                        .accessibilityIdentifier("app.wifiMode")
                } header: {
                    Text("How it shares")
                } footer: {
                    Text(wifiModeFooter)
                        .accessibilityIdentifier("app.wifiModeFooter")
                }

                if model.vpnAvailable {
                    Section {
                        Toggle("Keep running with a VPN", isOn: Binding(get: { model.vpnMode }, set: { model.setVPNMode($0) }))
                            .accessibilityIdentifier("app.vpnMode")
                        if model.vpnMode {
                            NavigationLink {
                                HomeNetworksView(model: model)
                            } label: {
                                LabeledContent("Home Wi-Fi", value: model.homeNetworks.isEmpty ? "not set" : model.homeNetworks.joined(separator: ", "))
                            }
                            .accessibilityIdentifier("app.homeNetworks")
                            if let figures = model.extensionFigures {
                                LabeledContent("Extension", value: figures)
                                    .monospacedDigit()
                                    .accessibilityIdentifier("app.extensionFigures")
                            }
                        }
                    } footer: {
                        Text(vpnFooter)
                            .accessibilityIdentifier("app.vpnModeFooter")
                    }
                }

                if !model.wireGuardPeers.isEmpty {
                    Section("Devices") {
                        ForEach(model.wireGuardPeers) { peer in
                            NavigationLink { DeviceView(model: model, peer: peer) } label: {
                                // A plain row: LabeledContent with a Label on its right grows several
                                // rows tall inside a NavigationLink on iOS 27.
                                deviceRow {
                                    Text(peer.name)
                                    if !textSize.isAccessibilitySize { Spacer() }
                                    ConnectedLabel(connected: model.wireGuardConnected.contains(peer.address))
                                        .font(.subheadline)
                                }
                            }
                            .accessibilityIdentifier("device.\(peer.name)")
                        }
                    }
                }

                AddDeviceSection(model: model, first: model.wireGuardPeers.isEmpty)

                DataSection(model: model)

                Section {
                    Toggle("Stop on low battery", isOn: Binding(get: { model.batteryGuard.enabled }, set: { model.setBatteryGuard(enabled: $0) }))
                        .accessibilityIdentifier("battery.guard")
                    if model.batteryGuard.enabled {
                        Stepper("Under \(model.batteryGuard.threshold)%",
                                value: Binding(get: { model.batteryGuard.threshold }, set: { model.setBatteryGuard(threshold: $0) }),
                                in: 5...50, step: 5)
                    }
                } header: {
                    Text("Battery and automation")
                } footer: {
                    Text("When not charging and under the threshold, Tether stops sharing and its keep-alive sound, and notifies. It shares again on the charger or \(BatteryGuard.margin) points over the threshold.")
                }

                Section {
                    DisclosureGroup("Start on the charger") {
                        Text("In Shortcuts: Automation, then +, then Charger. Choose Is Connected and Run Immediately, then add the Start Tether action. Add Set Personal Hotspot before it for a device on USB or the hotspot.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityIdentifier("app.chargerHint")
                } footer: {
                    Text("iOS can suspend Tether after its keep-alive sound stops. Plugging in then wakes it again.")
                }

                BackupSection(model: model, picking: $pickingBackup, panel: $backupPanel)

                Section {
                } footer: {
                    Text(BuildInfo.text)
                        .frame(maxWidth: .infinity)
                        .accessibilityIdentifier("app.version")
                }
            }
            // The status card says what this screen is, so the root drops the big title. It's still set,
            // because the screens pushed from here use it for their back button.
            .navigationTitle("Tether")
            .toolbar(.hidden, for: .navigationBar)
            .backupPresenters(model: model, picking: $pickingBackup, panel: $backupPanel)
            // The data warnings and the failover alerts are notifications. iOS asks only once.
            .task { Notifier.askOnce() }
        }
    }

    private var vpnFooter: String {
        let what = "Runs Tether's server in a VPN extension, so it keeps sharing in the background without the silent sound, also after Tether closes. The VPN carries none of this iPhone's own traffic."
        let when = model.homeNetworks.isEmpty
            ? " It runs everywhere until a home Wi-Fi network is set."
            : " It runs by itself on your home Wi-Fi, ready for the router's failover, and elsewhere only after Start."
        return what + (model.vpnMode ? when : "") + " Turn it off before installing a Tether update, then on again."
    }

    private var wifiModeFooter: String {
        guard model.wifiMode else {
            return "Off: devices join this iPhone's Personal Hotspot. On: a router on the same Wi-Fi network as this iPhone connects to it, and its traffic leaves over cellular, as a backup internet connection. No Personal Hotspot needed."
        }
        let endpoint = "\(model.wireGuardEndpoint):\(WireGuardSetup.port)"
        let cellular = switch model.egress {
        case nil: model.vpnMode ? "" : " Cellular: not checked yet."
        case "none"?: " No cellular data right now, so connections are refused rather than sent over Wi-Fi."
        case let name?: " Cellular: \(name)."
        }
        return "WireGuard listens on \(endpoint) for the router, and everything leaves over cellular, never Wi-Fi. Give this iPhone a fixed address on the router, and add the router under Devices below.\(cellular)"
    }
}

/// Data through Tether, today and this period per device, against the plan's allotment (patch 0016).
struct DataSection: View {
    @ObservedObject var model: Model

    var body: some View {
        let now = Date()
        let meter = model.meter
        let total = meter.periodTotal(now: now)
        let start = meter.periodStart(now: now).formatted(.dateTime.month(.abbreviated).day())
        Section {
            ForEach(meter.addresses(now: now), id: \.self) { address in
                LabeledContent(model.deviceName(address)) {
                    Text("today \(Format.bytes(meter.today(address, now: now))), period \(Format.bytes(meter.period(address, now: now)))")
                        .monospacedDigit()
                }
                .accessibilityIdentifier("data.device.\(address)")
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("\(Format.bytes(total)) of \(Format.bytes(meter.allotment)) since \(start)")
                    .monospacedDigit()
                ProgressView(value: min(Double(total) / Double(max(meter.allotment, 1)), 1))
                    .tint(total * 100 >= meter.allotment * 80 ? .orange : .accentColor)
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("data.total")
            Stepper("Allotment: \(meter.allotment / 1_000_000_000) GB",
                    value: Binding(get: { Int(meter.allotment / 1_000_000_000) }, set: { model.setAllotment(gigabytes: $0) }),
                    in: 1...2000)
            Stepper("Resets on day \(meter.resetDay)",
                    value: Binding(get: { meter.resetDay }, set: { model.setResetDay($0) }), in: 1...28)
        } header: {
            Text("Data")
        } footer: {
            Text("Counted through Tether only, a little over what the carrier counts. Notifications at 80% and 95% of the allotment.")
        }
    }
}

/// The version on screen, so an update can be confirmed. TetherBuild names the commit it was built from,
/// added to Info.plist by the build, next to the build number.
enum BuildInfo {
    static var text: String {
        let info = Bundle.main.infoDictionary
        let version = "Version \(info?["CFBundleShortVersionString"] ?? "?") (\(info?["CFBundleVersion"] ?? "?"))"
        return (info?["TetherBuild"] as? String).map { "\(version), build \($0)" } ?? version
    }
}

/// How fast data moves right now, down and up.
struct SpeedRow: View {
    let down: Double
    let up: Double

    var body: some View {
        HStack(spacing: 16) {
            Text("\(Image(systemName: "arrow.down")) \(Format.speed(down))")
                .foregroundStyle(Direction.download)
            Text("\(Image(systemName: "arrow.up")) \(Format.speed(up))")
                .foregroundStyle(Direction.upload)
        }
        .font(.headline.monospacedDigit())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Download \(Format.speed(down)), upload \(Format.speed(up))")
        .accessibilityIdentifier("traffic.speeds")
    }
}

/// Download and upload colours, the same in every speed and card. Orange and red stay for warnings.
enum Direction {
    static let download = Color.accentColor
    /// Darker than the system teal in light mode and lighter in dark mode, so the upload speed
    /// keeps a 4.5:1 contrast on the card in both.
    static let upload = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.35, green: 0.85, blue: 0.80, alpha: 1)
            : UIColor(red: 0.0, green: 0.47, blue: 0.48, alpha: 1)
    })
}

/// The one-second answer: is this phone sharing right now, and is anyone using it. Turning off
/// Personal Hotspot is how sharing stops, so it says that instead of having a switch.
struct StatusCard: View {
    @ObservedObject var model: Model

    private var tint: Color { model.stopped ? .gray : model.sharing ? .green : .orange }
    private var sharing: Bool { model.sharing }
    /// Grows with the text size, like the title under it.
    @ScaledMetric(relativeTo: .title2) private var iconSize: CGFloat = 30
    @ScaledMetric(relativeTo: .title2) private var dotSize: CGFloat = 12
    @Environment(\.dynamicTypeSize) private var textSize

    /// Sharing gets the brand's two colours, softly. Waiting stays orange, the warning colour.
    private var background: some ShapeStyle {
        sharing
            ? AnyShapeStyle(LinearGradient(colors: [Direction.download.opacity(0.22), Direction.upload.opacity(0.18)],
                                           startPoint: .topLeading, endPoint: .bottomTrailing))
            : AnyShapeStyle(tint.opacity(0.15))
    }

    /// Opens Settings at its main screen, where Personal Hotspot is near the top. Nothing goes
    /// straight to the Personal Hotspot page any more: on iOS 27, App-prefs:INTERNET_TETHERING and
    /// every App-prefs spelling of it open Settings > Apps, and iOS refuses prefs:root= links from apps.
    static func openHotspotSettings() {
        UIApplication.shared.open(URL(string: "App-prefs:")!)
    }

    private var headline: String {
        switch model.wireGuardConnected.count {
        case 0: return "No device is using Tether yet"
        case 1: return "1 device connected"
        case let n: return "\(n) devices connected"
        }
    }

    /// The icon sits left of the text, so the card stays a few lines tall. At the accessibility text
    /// sizes a row would squeeze the text into a narrow column, so the icon goes above it.
    private var layout: AnyLayout {
        textSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 14))
    }

    var body: some View {
        layout {
            Image(systemName: "link")
                .font(.system(size: iconSize, weight: .semibold))
                .foregroundStyle(.tint)
                .overlay(alignment: .bottomTrailing) {
                    Circle()
                        .fill(tint)
                        .frame(width: dotSize, height: dotSize)
                        .overlay(Circle().stroke(Color(.systemBackground), lineWidth: dotSize / 6))
                        .offset(x: dotSize / 3, y: dotSize / 4)
                }
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(model.stopped ? "Stopped" : sharing ? "Sharing" : model.running ? "Tether can't share yet" : model.wifiMode ? "Join Wi-Fi or turn on Personal Hotspot" : "Turn on Personal Hotspot")
                    .font(.title2.bold())
                    .accessibilityIdentifier("status.title")
                if model.stopped {
                    Text("Nothing runs: no sharing, no VPN, no keep-alive sound. Start shares again.")
                        .font(.subheadline)
                        .accessibilityIdentifier("status.headline")
                } else if sharing {
                    Text(headline)
                        .font(.headline)
                        .accessibilityIdentifier("status.headline")
                    Text(model.vpnMode ? "Stop turns everything off, the VPN too, until Start." : "Stop turns everything off until Start.")
                        .font(.subheadline)
                        .accessibilityIdentifier("status.stopHint")
                } else if model.running {
                    // The WireGuard section under the card says why, and what to do.
                    Text(model.wifiMode ? "WireGuard isn't running." : "Personal Hotspot is on, but WireGuard isn't running.")
                        .font(.headline)
                        .accessibilityIdentifier("status.headline")
                } else {
                    Button(action: Self.openHotspotSettings) {
                        // The tint fails contrast on the orange card, so the text is the label colour and the underline
                        // says "tap". Color.primary, because inside a button `.primary` is the button's tint.
                        Text("Settings > Personal Hotspot > Allow Others to Join")
                            .font(.subheadline)
                            .underline()
                            .multilineTextAlignment(.leading)
                            .foregroundStyle(Color.primary)
                    }
                    .accessibilityIdentifier("status.hotspotPath")
                    .accessibilityHint("Opens Settings")
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            // Stop and Start (patch 0026): one tap turns everything off, or back on.
            Button {
                if model.stopped { model.startAll() } else { model.stopAll(reason: "the main screen") }
            } label: {
                Label(model.stopped ? "Start" : "Stop", systemImage: model.stopped ? "play.fill" : "stop.fill")
                    .font(.headline)
                    .frame(maxWidth: textSize.isAccessibilitySize ? .infinity : nil)
            }
            .buttonStyle(.borderedProminent)
            .tint(model.stopped ? .green : .red)
            .accessibilityIdentifier(model.stopped ? "status.start" : "status.stop")
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(background, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
        .animation(.smooth, value: sharing)
    }
}

#Preview("Sharing") {
    let model = Model()
    model.running = true
    model.wireGuardConnected = ["10.7.0.2"]
    return StatusCard(model: model).padding()
}

#Preview("Hotspot on, no device") {
    let model = Model()
    model.running = true
    return StatusCard(model: model).padding()
}

#Preview("Waiting") {
    StatusCard(model: Model()).padding()
}

#Preview("Main screen") {
    MainView()
}

/// VPN mode's home networks (patch 0026): where the extension runs by itself.
struct HomeNetworksView: View {
    @ObservedObject var model: Model
    @State private var typed = ""
    @State private var current: String?

    var body: some View {
        List {
            Section {
                ForEach(model.homeNetworks, id: \.self) { Text($0) }
                    .onDelete { model.removeHomeNetworks(at: $0) }
                if let current, !model.homeNetworks.contains(current) {
                    Button("Add \(current), this iPhone's Wi-Fi") { model.addHomeNetwork(current) }
                        .accessibilityIdentifier("homeNetworks.addCurrent")
                }
            } footer: {
                Text("On these Wi-Fi networks the VPN extension runs by itself, so the router can fail over to this iPhone with nothing to turn on. Elsewhere it runs only after Start, until Stop. Tether adds the network it shares on over home Wi-Fi.")
            }
            Section("Add by name") {
                TextField("Network name", text: $typed)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onSubmit { model.addHomeNetwork(typed); typed = "" }
                    .accessibilityIdentifier("homeNetworks.name")
            }
        }
        .navigationTitle("Home Wi-Fi")
        .task { current = await model.currentNetwork() }
    }
}
