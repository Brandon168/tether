import Foundation

/// How the app and the VPN extension talk: files in their shared folder, with a Darwin notification
/// to say one changed. Tunnel provider messages never got a reply in the test extension, files did.
/// The setup file holds the keys, as the Keychain does, since the extension must start without the app.
/// Wi-Fi mode, see cellular.go: WireGuard listens on the Wi-Fi address too, for the router on that
/// network, and sends everything over cellular. In the shared defaults, so the VPN extension sees it.
enum WiFiMode {
    private static var defaults: UserDefaults { UserDefaults(suiteName: ExtensionChannel.group) ?? .standard }

    static var on: Bool {
        get { defaults.bool(forKey: "wifiMode") }
        set { defaults.set(newValue, forKey: "wifiMode") }
    }
}

enum ExtensionChannel {
    /// The app group both bundles share. An own-team build names its own in Info.plist (TetherAppGroup,
    /// patch 0022); without one it's the vendor certificate's group, as before.
    static let group = Bundle.main.object(forInfoDictionaryKey: "TetherAppGroup") as? String ?? "group.com.vsvirskyi.phoneshare"
    static let reload = "com.vsvirskyi.phoneshare.reload"
    static let sample = "com.vsvirskyi.phoneshare.sample"

    /// What the extension tells the app.
    struct Status: Codable, Equatable {
        var up: UInt64 = 0
        var down: UInt64 = 0
        var connected: [String] = []
        var problem: String?
        /// The server's diagnostics JSON (patch 0024), when the app asked for a sample.
        var diag: String?
    }

    private struct Stamped: Codable {
        var status: Status
        var at: Date
    }

    private static func file(_ name: String) -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)?.appendingPathComponent(name)
    }

    static func save(_ setup: WireGuardSetup) throws {
        guard let url = file("tether-setup.json") else { throw WireGuardServer.Failure(message: "no shared folder") }
        try JSONEncoder().encode(setup).write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    /// Nil until the app has saved one. Throws when one is there and can't be read.
    static func loadSetup() throws -> WireGuardSetup? {
        guard let data = file("tether-setup.json").flatMap({ try? Data(contentsOf: $0) }) else { return nil }
        return try JSONDecoder().decode(WireGuardSetup.self, from: data)
    }

    static func write(_ status: Status) {
        guard let url = file("tether-status.json"), let data = try? JSONEncoder().encode(Stamped(status: status, at: Date())) else { return }
        try? data.write(to: url, options: .atomic)
    }

    /// Nil when there's none from the last `within` seconds, so a dead extension shows nobody connected.
    static func readStatus(within seconds: TimeInterval) -> Status? {
        guard let data = file("tether-status.json").flatMap({ try? Data(contentsOf: $0) }),
              let stamped = try? JSONDecoder().decode(Stamped.self, from: data),
              Date().timeIntervalSince(stamped.at) < seconds else { return nil }
        return stamped.status
    }

    static func post(_ name: String) {
        CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(), CFNotificationName(name as CFString), nil, nil, true)
    }

    private static var handlers: [String: () -> Void] = [:]

    /// `handler` runs on the main queue. Call this on the main queue, once per name.
    static func observe(_ name: String, _ handler: @escaping () -> Void) {
        let alreadyRegistered = handlers[name] != nil
        handlers[name] = handler
        guard !alreadyRegistered else { return }
        CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(), nil, { _, _, name, _, _ in
            guard let name = name?.rawValue as String? else { return }
            DispatchQueue.main.async { ExtensionChannel.handlers[name]?() }
        }, name as CFString, nil, .deliverImmediately)
    }
}
