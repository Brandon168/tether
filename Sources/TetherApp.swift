import SwiftUI

@main
struct TetherApp: App {
    var body: some Scene {
        WindowGroup {
            MainView()
                // tether://on: another app whose VPN paused this one opens it when it's done, and the
                // VPN configuration is enabled again (also done whenever Tether comes on screen).
                .onOpenURL { url in
                    if url.scheme == "tether", url.host == "on" { Model.shared.rearmVPN() }
                }
        }
    }
}
