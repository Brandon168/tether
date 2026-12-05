import Foundation

/// The day counts a gate keeps (UserDefaults in an app: they persist across launches).
public protocol ProbeDayStore: AnyObject {
  /// The local day the counts are for (`yyyy-mm-dd`).
  var day: String { get set }
  var counts: [String: Int] { get set }
}

public final class MemoryDayStore: ProbeDayStore {
  public var day = ""
  public var counts: [String: Int] = [:]
  public init() {}
}

/// Per event at most one send per 10 minutes (in memory, per run) and 12 per local day; at most 30 per local day in all. The caller
/// passes the time, so the gate is a pure function of its clock (docs/agents/app-health-probes.md, "The shared rules"). Main-actor:
/// the probes ask it from their beats, which run on the main actor.
@MainActor public final class ProbeGate {
  public static let gap: TimeInterval = 600
  public static let perEventDay = 12
  public static let perDay = 30

  private let store: ProbeDayStore
  private let calendar: Calendar
  private var last: [String: Date] = [:]

  public init(store: ProbeDayStore, calendar: Calendar = .current) {
    self.store = store
    self.calendar = calendar
  }

  /// May `event` send at `now`? A yes is counted as a send.
  public func allow(_ event: String, at now: Date) -> Bool {
    let day = Self.day(now, calendar)
    if store.day != day {
      store.day = day
      store.counts = [:]
    }
    if let t = last[event], now.timeIntervalSince(t) < Self.gap { return false }
    var counts = store.counts
    guard counts[event, default: 0] < Self.perEventDay, counts.values.reduce(0, +) < Self.perDay else { return false }
    counts[event, default: 0] += 1
    store.counts = counts
    last[event] = now
    return true
  }

  static func day(_ d: Date, _ cal: Calendar) -> String {
    let c = cal.dateComponents([.year, .month, .day], from: d)
    return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
  }
}

/// `arm(key, after, still, fire)`: after `after`, if `still()` holds, `fire()` runs (the gate decides inside it). One armed beat per
/// key (arming an armed key keeps the first); `disarm` cancels. One-shot sleeps started by events, no polling.
@MainActor public final class ProbeBeats {
  public typealias Sleep = @Sendable (Duration) async -> Void
  private var armed: [String: Task<Void, Never>] = [:]
  private let sleep: Sleep

  public init(sleep: @escaping Sleep = { try? await Task.sleep(for: $0) }) { self.sleep = sleep }

  /// True when it armed (false: `key` was already armed).
  @discardableResult
  public func arm(_ key: String, after: Duration, still: @escaping @MainActor @Sendable () -> Bool,
                  fire: @escaping @MainActor @Sendable () -> Void) -> Bool {
    guard armed[key] == nil else { return false }
    let sleep = self.sleep
    armed[key] = Task { @MainActor [weak self] in
      await sleep(after)
      guard !Task.isCancelled else { return }
      self?.armed[key] = nil
      if still() { fire() }
    }
    return true
  }

  public func disarm(_ key: String) { armed.removeValue(forKey: key)?.cancel() }

  public func isArmed(_ key: String) -> Bool { armed[key] != nil }
}
