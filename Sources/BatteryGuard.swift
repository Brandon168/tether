import Foundation

/// Stops Tether sharing on a low battery that isn't charging (patch 0018), and lets it share again
/// once the iPhone charges or the battery is `margin` points over the threshold, so it doesn't
/// flap at the line. Off unless turned on. Foundation only, so `swift test` covers it.
struct BatteryGuard: Codable, Equatable {
    var enabled = false
    /// Percent. Under it, and not charging, Tether stops.
    var threshold = 20 { didSet { threshold = min(max(threshold, 5), 90) } }
    static let margin = 5
    /// Holding Tether stopped now. Not saved: the first reading after a launch decides again.
    private(set) var holding = false

    private enum CodingKeys: String, CodingKey { case enabled, threshold }

    init() {}

    /// `level` is 0 to 1, nil while iOS doesn't know it. `charging` includes full on the charger.
    /// True when `holding` changed.
    mutating func update(level: Double?, charging: Bool) -> Bool {
        let was = holding
        let percent = level.map { $0 * 100 }
        if !enabled {
            holding = false
        } else if holding {
            if charging || (percent ?? 0) >= Double(threshold + Self.margin) { holding = false }
        } else if !charging, let percent, percent < Double(threshold) {
            holding = true
        }
        return holding != was
    }
}
