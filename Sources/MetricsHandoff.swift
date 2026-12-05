import Foundation

/// Field health for Tether (#1252; the kit is Sources/AppHealth). A companion app hands this app a metrics-only token by URL:
/// `tether://metrics?token=…&server=…`. The token goes to the Keychain (KeychainSecrets, its own item) and the server to the
/// preferences. From then on MetricKit's crash, hang and diagnostic reports go to that server, on that token and nothing else.
/// Without a handoff the build's own key sends (AppHealthKey in Info.plist, #1304), so a phone reports with no tap; a handed
/// token goes first while sevd still takes it.
@MainActor enum MetricsHandoff {
    private static let serverKey = "metricsServer"
    private static let secret = KeychainSecrets(service: "tether.metrics")
    private static let outbox = MetricsOutbox(directory: directory)
    private static let collector = MetricKitCollector(outbox: outbox)

    private static var directory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appending(path: "metrics", directoryHint: .isDirectory)
    }

    /// At launch: subscribe to MetricKit, and send whatever a handoff left behind.
    static func start() {
        collector.start()
        Task { await reconnect() }
    }

    /// A `tether://metrics` URL. Anything that doesn't parse is ignored.
    static func accept(_ url: URL) {
        guard url.scheme == "tether", url.host == "metrics",
              let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
              let token = items.first(where: { $0.name == "token" })?.value, !token.isEmpty,
              let server = items.first(where: { $0.name == "server" })?.value.flatMap({ URL(string: $0) }),
              ["https", "http"].contains(server.scheme ?? "") else { return }
        try? secret.save(Data(token.utf8))
        UserDefaults.standard.set(server.absoluteString, forKey: serverKey)
        Task {
            // The first upload after a handoff: it shows the token and the app id reached the server.
            if let json = HealthProbe.json("connected", at: .now, fields: [:]) { await outbox.save(kind: "diagnostic", json: json) }
            await outbox.connected(server: server, token: token)
        }
    }

    private static func reconnect() async {
        guard let raw = UserDefaults.standard.string(forKey: serverKey), let server = URL(string: raw),
              let data = try? secret.load(), let token = String(data: data, encoding: .utf8) else { return }
        await outbox.connected(server: server, token: token)
    }
}
