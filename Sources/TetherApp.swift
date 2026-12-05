import SwiftUI

@main
struct TetherApp: App {
    init() { MetricsHandoff.start() } // MetricKit's crash and hang reports, and a companion app's metrics token (#1252)

    var body: some Scene {
        WindowGroup {
            MainView()
                // tether://on: another app whose VPN paused this one opens it when it's done, and the
                // VPN configuration is enabled again (also done whenever Tether comes on screen).
                // tether://metrics: the token for field-health reports (MetricsHandoff.swift).
                .onOpenURL { url in
                    if url.scheme == "tether", url.host == "on" { Model.shared.rearmVPN() }
                    if url.host == "metrics" { MetricsHandoff.accept(url) }
                }
        }
    }
}
