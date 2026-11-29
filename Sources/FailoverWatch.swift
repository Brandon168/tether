import Foundation

/// Notices the house moving onto Tether (patch 0017): real traffic after a quiet spell, and the end
/// of it. WireGuard keepalives (a few dozen bytes every 25 s) and a gateway monitor's pings
/// (dpinger, one a second, about 15 KB a minute for each device that pings) stay well under
/// `busyBytes`; a household browsing or streaming is far above it. A speed test is busy too, but
/// reaches one or two hosts, so it also takes `minDestinations` (patch 0032). Foundation only, for `swift test`.
struct FailoverWatch {
    /// A minute with at least this many bytes, all devices together, is busy.
    static let busyBytes: UInt64 = 150_000
    /// This many busy minutes in a row start it, so one burst (a router's update check) doesn't.
    static let busyMinutes = 2
    /// And the devices reached at least this many remote hosts in the last few minutes: a house
    /// reaches dozens, a speed test one or two (its server, a DNS resolver), a gateway monitor none.
    static let minDestinations = 4
    /// It ends after this long with no busy minute.
    static let quietFor: TimeInterval = 10 * 60
    /// While it lasts, an update at most this often.
    static let updateEvery: TimeInterval = 30 * 60

    enum Event: Equatable {
        /// `device` sent the most in the busy minutes that started it.
        case started(device: String, bytes: UInt64)
        case update(bytes: UInt64, since: Date)
        case ended(bytes: UInt64, since: Date)
    }

    /// Since when the house is on Tether, nil while it isn't.
    private(set) var since: Date?
    /// Bytes since it started, the busy minutes that started it included.
    private(set) var used: UInt64 = 0
    private var minute: Int64?
    private var minuteBytes: [String: UInt64] = [:]
    /// Busy minutes in a row, ending with the one before `minute`, and their bytes by device.
    private var run = 0
    private var runBytes: [String: UInt64] = [:]
    private var lastBusyMinute: Int64?
    private var lastBusy: Date?
    private var lastUpdate: Date?

    /// Call on every watcher round, with nothing added too, so the end is noticed. `destinations` is
    /// the core's count of distinct remote hosts lately, nil when it doesn't count them.
    mutating func record(_ added: [String: UInt64], destinations: Int? = nil, at now: Date) -> [Event] {
        let m = Int64((now.timeIntervalSince1970 / 60).rounded(.down))
        if let minute, m != minute { close(minute) }
        if minute != m { minute = m; minuteBytes = [:] }
        for (device, n) in added { minuteBytes[device, default: 0] += n }
        let addedTotal = added.values.reduce(0, +)
        let current = minuteBytes.values.reduce(0, +)
        let currentBusy = current >= Self.busyBytes

        var events: [Event] = []
        if since == nil {
            // A busy minute so far counts at once, so it starts within the second busy minute.
            let continued = lastBusyMinute == m - 1 ? run : 0
            // Busy but too few hosts waits: it starts once the run reaches enough of them.
            if currentBusy, continued + 1 >= Self.busyMinutes, (destinations ?? Self.minDestinations) >= Self.minDestinations {
                var by = continued > 0 ? runBytes : [:]
                for (d, n) in minuteBytes { by[d, default: 0] += n }
                let total = by.values.reduce(0, +)
                let device = by.max { $0.value == $1.value ? $0.key > $1.key : $0.value < $1.value }?.key ?? ""
                since = now
                used = total
                lastBusy = now
                lastUpdate = now
                events.append(.started(device: device, bytes: total))
            }
            return events
        }
        used += addedTotal
        if currentBusy { lastBusy = now }
        if let since, let lastBusy, now.timeIntervalSince(lastBusy) >= Self.quietFor {
            events.append(.ended(bytes: used, since: since))
            reset()
        } else if let since, let lastUpdate, now.timeIntervalSince(lastUpdate) >= Self.updateEvery {
            self.lastUpdate = now
            events.append(.update(bytes: used, since: since))
        }
        return events
    }

    /// A minute is over: busy or not, and the run of busy ones.
    private mutating func close(_ minute: Int64) {
        guard minuteBytes.values.reduce(0, +) >= Self.busyBytes else { return }
        if lastBusyMinute == minute - 1 { run += 1 } else { run = 1; runBytes = [:] }
        for (d, n) in minuteBytes { runBytes[d, default: 0] += n }
        lastBusyMinute = minute
    }

    private mutating func reset() {
        since = nil
        used = 0
        run = 0
        runBytes = [:]
        lastBusyMinute = nil
        lastBusy = nil
        lastUpdate = nil
    }
}

/// What the failover notifications say, the same from the app and from the VPN extension, which
/// watches by itself while the app is suspended (patch 0026). `period` is the data meter's line.
enum FailoverNotice {
    static func text(_ event: FailoverWatch.Event, device: (String) -> String, period: String?, now: Date) -> (title: String, body: String) {
        switch event {
        case let .started(name, bytes):
            return ("The house is on your phone: \(device(name))",
                    "Real traffic through Tether since \(now.formatted(date: .omitted, time: .shortened)), \(Format.bytes(bytes)) so far.")
        case let .update(bytes, since):
            return ("Still on your phone", "\(Format.bytes(bytes)) through Tether in \(Format.duration(now.timeIntervalSince(since))).\(period.map { " This period: \($0)." } ?? "")")
        case let .ended(bytes, since):
            return ("Back to normal", "Nothing but keepalives through Tether for \(Int(FailoverWatch.quietFor / 60)) minutes. It carried \(Format.bytes(bytes)) in \(Format.duration(now.timeIntervalSince(since))).")
        }
    }
}
