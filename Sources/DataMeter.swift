import Foundation

/// How much data each device used through Tether, per day, kept across launches (patch 0016). It
/// counts WireGuard's bytes for each device (`PeerCounter`), so a router's clients count as the
/// router, and WireGuard's few percent of overhead is included: a little more than the carrier
/// sees, never less. The iPhone's own data isn't counted. Foundation only, so `swift test` covers it.
struct DataMeter: Codable, Equatable {
    /// The plan's data for a period, in bytes. Carriers count GB as 10^9 bytes.
    var allotment: UInt64 = 65_000_000_000
    /// The day of the month a period starts, 1 to 28 so every month has it.
    var resetDay = 1 { didSet { resetDay = min(max(resetDay, 1), 28) } }
    /// "yyyy-MM-dd" in the iPhone's time zone -> tunnel address -> bytes.
    private(set) var days: [String: [String: UInt64]] = [:]
    /// The period and the highest warning given in it, so each one comes once.
    private var warnedPeriod = ""
    private var warnedPercent = 0
    /// The last counter read for each device. Not saved: the server starts from zero with the app.
    private var last: [String: UInt64] = [:]

    static let warnings = [80, 95]
    /// Days older than this are dropped, which keeps the saved meter a few KB.
    static let keepDays = 100

    private enum CodingKeys: String, CodingKey { case allotment, resetDay, days, warnedPeriod, warnedPercent }

    init() {}

    /// The server started again, from zero.
    mutating func restart() {
        last = [:]
    }

    /// Adds how far each device's counter moved since the last read to today, and returns that.
    /// A counter that went down started again (the server, or the device's peer, was made again),
    /// so all of it is new.
    @discardableResult
    mutating func record(_ counters: [PeerCounter], at now: Date, calendar: Calendar = .current) -> [String: UInt64] {
        var added: [String: UInt64] = [:]
        for c in counters {
            let before = last[c.address] ?? 0
            let delta = c.bytes >= before ? c.bytes - before : c.bytes
            last[c.address] = c.bytes
            if delta > 0 { added[c.address] = delta }
        }
        guard !added.isEmpty else { return added }
        let day = Self.key(now, calendar)
        var today = days[day] ?? [:]
        for (address, n) in added { today[address, default: 0] += n }
        days[day] = today
        if days.count > Self.keepDays {
            let oldest = Self.key(calendar.date(byAdding: .day, value: -Self.keepDays, to: now) ?? now, calendar)
            days = days.filter { $0.key > oldest }
        }
        return added
    }

    func today(_ address: String, now: Date, calendar: Calendar = .current) -> UInt64 {
        days[Self.key(now, calendar)]?[address] ?? 0
    }

    /// One device's bytes since the period started.
    func period(_ address: String, now: Date, calendar: Calendar = .current) -> UInt64 {
        let start = Self.key(periodStart(now: now, calendar: calendar), calendar)
        return days.filter { $0.key >= start }.values.reduce(0) { $0 + ($1[address] ?? 0) }
    }

    /// Every device's bytes since the period started.
    func periodTotal(now: Date, calendar: Calendar = .current) -> UInt64 {
        let start = Self.key(periodStart(now: now, calendar: calendar), calendar)
        return days.filter { $0.key >= start }.values.reduce(0) { $0 + $1.values.reduce(0, +) }
    }

    /// The devices with bytes in this period.
    func addresses(now: Date, calendar: Calendar = .current) -> [String] {
        let start = Self.key(periodStart(now: now, calendar: calendar), calendar)
        return Set(days.filter { $0.key >= start }.values.flatMap(\.keys)).sorted()
    }

    /// Midnight on the last reset day, today included.
    func periodStart(now: Date, calendar: Calendar = .current) -> Date {
        var c = calendar.dateComponents([.year, .month, .day], from: now)
        let thisMonth = (c.day ?? 1) >= resetDay
        c.day = resetDay
        let start = calendar.date(from: c) ?? now
        return thisMonth ? start : calendar.date(byAdding: .month, value: -1, to: start) ?? start
    }

    /// The warning (80 or 95, percent of the allotment) this period has just reached, once each.
    /// Past both at once, only 95 comes.
    mutating func warning(now: Date, calendar: Calendar = .current) -> Int? {
        let period = Self.key(periodStart(now: now, calendar: calendar), calendar)
        if period != warnedPeriod {
            warnedPeriod = period
            warnedPercent = 0
        }
        guard allotment > 0 else { return nil }
        let percent = Double(periodTotal(now: now, calendar: calendar)) * 100 / Double(allotment)
        guard let reached = Self.warnings.last(where: { Double($0) <= percent }), reached > warnedPercent else { return nil }
        warnedPercent = reached
        return reached
    }

    static func key(_ date: Date, _ calendar: Calendar) -> String {
        let c = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }
}
