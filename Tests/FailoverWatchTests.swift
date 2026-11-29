import XCTest
@testable import TetherCore

final class FailoverWatchTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_800_000_000) // on a minute

    /// Feeds `perMinute` bytes from `device` in four rounds a minute, as the watcher reads them in
    /// the background, for `minutes` from `from`, and returns the events with when they came.
    private func feed(_ watch: inout FailoverWatch, _ device: String, perMinute: UInt64, minutes: Int,
                      from: TimeInterval) -> [(TimeInterval, FailoverWatch.Event)] {
        var events: [(TimeInterval, FailoverWatch.Event)] = []
        for round in 0..<(minutes * 4) {
            let t = from + Double(round) * 15
            let added = perMinute > 0 ? [device: perMinute / 4] : [:]
            events += watch.record(added, at: start + t).map { (t, $0) }
        }
        return events
    }

    /// Keepalives every 25 s and two gateway monitors pinging every second never count as the house.
    func testKeepalivesAndPingsNeverStartIt() {
        var watch = FailoverWatch()
        let pings: UInt64 = 2 * 60 * 256 // two devices, 128 bytes each way a second
        XCTAssertTrue(feed(&watch, "10.7.0.4", perMinute: pings, minutes: 6 * 60, from: 0).isEmpty)
        XCTAssertNil(watch.since)
    }

    func testOneBusyMinuteDoesNotStartIt() {
        var watch = FailoverWatch()
        var events = feed(&watch, "10.7.0.4", perMinute: 5_000_000, minutes: 1, from: 0)
        events += feed(&watch, "10.7.0.4", perMinute: 0, minutes: 3, from: 60)
        events += feed(&watch, "10.7.0.4", perMinute: 5_000_000, minutes: 1, from: 240)
        XCTAssertTrue(events.isEmpty)
    }

    /// It starts within the second busy minute, named after the device that sent the most, then
    /// updates every 30 minutes, and ends after 10 quiet minutes. Then it can start again.
    func testStartsUpdatesAndEnds() throws {
        var watch = FailoverWatch()
        var events = feed(&watch, "10.7.0.5", perMinute: 200_000, minutes: 2, from: 0)
        let first = try XCTUnwrap(events.first)
        XCTAssertGreaterThanOrEqual(first.0, 60)
        XCTAssertLessThan(first.0, 120)
        XCTAssertEqual(events.count, 1)
        guard case .started(device: "10.7.0.5", bytes: let bytes) = first.1 else { return XCTFail("\(first.1)") }
        XCTAssertGreaterThanOrEqual(bytes, FailoverWatch.busyBytes * 2)

        events = feed(&watch, "10.7.0.5", perMinute: 1_000_000, minutes: 65, from: 120)
        let updates = events.filter { if case .update = $0.1 { true } else { false } }
        XCTAssertEqual(updates.count, 2)
        if let gap = updates.last.map({ $0.0 - updates[0].0 }) { XCTAssertGreaterThanOrEqual(gap, FailoverWatch.updateEvery) }
        XCTAssertNotNil(watch.since)

        // Pings only: over after 10 minutes.
        events = feed(&watch, "10.7.0.5", perMinute: 15_000, minutes: 12, from: 120 + 65 * 60)
        let ends = events.filter { if case .ended = $0.1 { true } else { false } }
        XCTAssertEqual(ends.count, 1)
        guard case let .ended(total, since) = try XCTUnwrap(ends.first).1 else { return XCTFail() }
        XCTAssertEqual(since, start + first.0)
        XCTAssertGreaterThanOrEqual(total, 65 * 1_000_000)
        XCTAssertNil(watch.since)

        events = feed(&watch, "10.7.0.4", perMinute: 300_000, minutes: 2, from: 200 * 60)
        XCTAssertEqual(events.map(\.1), [.started(device: "10.7.0.4", bytes: 300_000 + 150_000)])  // the second minute's second round
    }

    /// The device named is the one that sent most, not whichever came last.
    func testNamesTheBusiestDevice() {
        var watch = FailoverWatch()
        var events: [FailoverWatch.Event] = []
        for round in 0..<8 {
            events += watch.record(["10.7.0.4": 100_000, "10.7.0.5": 1_000], at: start + Double(round) * 15)
        }
        guard case .started(device: "10.7.0.4", bytes: _) = events.first else { return XCTFail("\(events)") }
    }

    /// Rounds that stop for a while (iOS held the app) don't join two busy minutes far apart.
    func testAGapBreaksTheRun() {
        var watch = FailoverWatch()
        XCTAssertTrue(watch.record(["a": 500_000], at: start + 10).isEmpty)
        XCTAssertTrue(watch.record(["a": 500_000], at: start + 600).isEmpty)
        XCTAssertNil(watch.since)
    }
}
