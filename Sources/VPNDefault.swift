import Foundation

/// Which mode a launch starts in, VPN or App: the saved `vpnMode` choice, or the default when none is
/// saved. A fresh install starts in VPN. An install from before this default already has saved
/// settings but no choice: it ran App, so it keeps App. The answer is saved on the first launch that
/// can run VPN, so later launches read the saved choice.
enum VPNDefault {
    /// `domain` is the app's bundle identifier: its defaults domain holds the saved settings.
    static func startsInVPN(_ defaults: UserDefaults = .standard, domain: String) -> Bool {
        if let saved = defaults.object(forKey: "vpnMode") as? Bool { return saved }
        let hasSettings = !(defaults.persistentDomain(forName: domain) ?? [:]).isEmpty
        let on = !hasSettings
        defaults.set(on, forKey: "vpnMode")
        return on
    }
}
