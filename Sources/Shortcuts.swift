import AppIntents

// Actions for the Shortcuts app, Siri, Spotlight and the Action button. iOS suspends Tether once
// nothing has been on the hotspot for 10 minutes (KeepAlivePolicy), and Shortcuts has no trigger
// for Personal Hotspot turning on. So a shortcut turns the hotspot on with Shortcuts' own Set Personal Hotspot
// action, then runs Start Tether, which wakes Tether in the background without opening it.

struct StartTetherIntent: AppIntent {
    static var title: LocalizedStringResource = "Start Tether"
    static var description = IntentDescription(
        "Wakes Tether in the background, the same as opening it. It shares as soon as a device joins Personal Hotspot in the next 10 minutes, or at once when sharing over home Wi-Fi. Put it after Set Personal Hotspot, or in a personal automation for When Charger Is Connected, which also lets a low-battery stop share again.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<Bool> & ProvidesDialog {
        let model = Model.shared
        let wasStopped = model.stopped
        if wasStopped { model.startAll() } // a Stop holds until Start, this one included (patch 0026)
        else { model.rearmVPN() } // another app's VPN may have turned this one's configuration off
        let keptAlive = model.wake()
        let state = model.shortcutState()
        // The battery guard stopped the sound on purpose, which isn't Tether failing to keep running.
        if model.batteryGuard.holding {
            return .result(value: false, dialog: "Tether is stopped on low battery. It shares again on the charger.")
        }
        return .result(value: state.sharing, dialog: "\(ShortcutReply.start(state, keptAlive: keptAlive))")
    }
}

struct TetherStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "Is Tether Sharing?"
    static var description = IntentDescription(
        "True while Tether is sharing Personal Hotspot, for an If in a shortcut. It also says how many devices are connected.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<Bool> & ProvidesDialog {
        let model = Model.shared
        model.syncWithHotspot() // a cold launch for this action hasn't looked at the hotspot yet
        let state = model.shortcutState()
        return .result(value: state.sharing, dialog: "\(ShortcutReply.status(state))")
    }
}

/// Stop Tether in Shortcuts too, the same as the Stop button (patch 0026).
struct StopTetherShortcutIntent: AppIntent {
    static var title: LocalizedStringResource = "Stop Tether"
    static var description = IntentDescription("Stops everything Tether does until it's started again: sharing, the VPN extension, the keep-alive sound.")

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        Model.shared.stopAll(reason: "Shortcuts")
        return .result(dialog: "Tether stopped.")
    }
}

/// Ready in Shortcuts, Siri and Spotlight as soon as Tether is installed, with nothing to set up.
struct TetherShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: StartTetherIntent(),
                    phrases: ["Start \(.applicationName)", "Share internet with \(.applicationName)"],
                    shortTitle: "Start Tether", systemImageName: "link")
        AppShortcut(intent: TetherStatusIntent(),
                    phrases: ["Is \(.applicationName) sharing", "\(.applicationName) status"],
                    shortTitle: "Is Tether Sharing?", systemImageName: "link.circle")
        AppShortcut(intent: StopTetherShortcutIntent(),
                    phrases: ["Stop \(.applicationName)"],
                    shortTitle: "Stop Tether", systemImageName: "stop.circle")
    }

    /// Referenced at launch, so the optimizer keeps these types and their App Intents conformances:
    /// the open-source compiler drops what no code names, and iOS then can't run them (patch 0026).
    static func keep() {
        let types: [any AppIntent.Type] = [StartTetherIntent.self, TetherStatusIntent.self, StopTetherShortcutIntent.self]
        _ = types.count
        updateAppShortcutParameters()
    }
}
