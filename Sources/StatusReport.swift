import Foundation

/// What /status.json says, see `Model.statusJSON` (patch 0019). Only state, by construction: no
/// key, config or endpoint secret has a field here.
struct StatusReport: Encodable {
    var version: String
    var uptimeSeconds: Int
    var generated: Date
    var battery: Battery
    /// "wifi", "hotspot", "wifi+hotspot" or "off": where WireGuard listens.
    var mode: String
    var vpnMode: Bool
    var serving: Bool
    var listening: [String]
    /// Since when real traffic goes through Tether, see `FailoverWatch`.
    var failoverSince: Date?
    var devices: [Device]
    var data: DataUse
    var batteryGuard: Guard

    struct Battery: Encodable {
        var percent: Int?
        var charging: Bool
        var lowPowerMode: Bool
    }

    struct Device: Encodable {
        var name: String
        var address: String
        var connected: Bool
        var lastHandshake: Date?
        var todayBytes: UInt64
        var periodBytes: UInt64
    }

    struct DataUse: Encodable {
        var periodStart: Date
        var usedBytes: UInt64
        var allotmentBytes: UInt64
        var percent: Double
    }

    struct Guard: Encodable {
        var enabled: Bool
        var thresholdPercent: Int
        var holding: Bool
    }
}
