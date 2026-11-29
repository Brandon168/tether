import XCTest
@testable import TetherCore

final class DataMeterTests: XCTestCase {
    private var calendar: Calendar = {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "America/Chicago")!
        return c
    }()

    private func date(_ y: Int, _ m: Int, _ d: Int, _ h: Int = 12) -> Date {
        calendar.date(from: DateComponents(year: y, month: m, day: d, hour: h))!
    }

    private func counter(_ address: String, _ bytes: UInt64) -> PeerCounter {
        PeerCounter(address: address, bytes: bytes)
    }

    func testCountsHowFarEachCounterMoved() {
        var meter = DataMeter()
        let now = date(2026, 11, 26)
        XCTAssertEqual(meter.record([counter("10.7.0.4", 1000), counter("10.7.0.5", 50)], at: now, calendar: calendar),
                       ["10.7.0.4": 1000, "10.7.0.5": 50])
        XCTAssertEqual(meter.record([counter("10.7.0.4", 1500), counter("10.7.0.5", 50)], at: now, calendar: calendar),
                       ["10.7.0.4": 500])
        XCTAssertEqual(meter.today("10.7.0.4", now: now, calendar: calendar), 1500)
        XCTAssertEqual(meter.today("10.7.0.5", now: now, calendar: calendar), 50)
        XCTAssertEqual(meter.periodTotal(now: now, calendar: calendar), 1550)
    }

    /// A counter that goes down started again from zero: all of it is new, nothing is subtracted.
    func testACounterThatStartsAgainCountsFromZero() {
        var meter = DataMeter()
        let now = date(2026, 11, 26)
        meter.record([counter("10.7.0.4", 10_000)], at: now, calendar: calendar)
        meter.record([counter("10.7.0.4", 300)], at: now, calendar: calendar)
        XCTAssertEqual(meter.today("10.7.0.4", now: now, calendar: calendar), 10_300)
        // A restart the app knows about: the new run's counter, even past the old one, is all new.
        meter.restart()
        meter.record([counter("10.7.0.4", 20_000)], at: now, calendar: calendar)
        XCTAssertEqual(meter.today("10.7.0.4", now: now, calendar: calendar), 30_300)
    }

    func testDaysAndThePeriodFromTheResetDay() {
        var meter = DataMeter()
        meter.resetDay = 15
        meter.record([counter("a", 100)], at: date(2026, 10, 14), calendar: calendar) // last period
        meter.record([counter("a", 300)], at: date(2026, 10, 15, 0), calendar: calendar) // first day, just after midnight
        meter.record([counter("a", 600)], at: date(2026, 11, 14, 23), calendar: calendar)
        let lastDay = date(2026, 11, 14, 23)
        XCTAssertEqual(meter.periodStart(now: lastDay, calendar: calendar), date(2026, 10, 15, 0))
        XCTAssertEqual(meter.period("a", now: lastDay, calendar: calendar), 500)
        XCTAssertEqual(meter.today("a", now: lastDay, calendar: calendar), 300)
        // The new period starts at midnight on the 15th with nothing in it.
        let newPeriod = date(2026, 11, 15, 0)
        XCTAssertEqual(meter.periodStart(now: newPeriod, calendar: calendar), newPeriod)
        XCTAssertEqual(meter.periodTotal(now: newPeriod, calendar: calendar), 0)
        XCTAssertEqual(meter.addresses(now: newPeriod, calendar: calendar), [])
        // Across a year: January 3rd with day 15 is in December's period.
        XCTAssertEqual(meter.periodStart(now: date(2027, 1, 3), calendar: calendar), date(2026, 12, 15, 0))
    }

    func testTheResetDayStaysInEveryMonth() {
        var meter = DataMeter()
        meter.resetDay = 31
        XCTAssertEqual(meter.resetDay, 28)
        meter.resetDay = 0
        XCTAssertEqual(meter.resetDay, 1)
    }

    func testWarnsOnceAt80AndOnceAt95EachPeriod() {
        var meter = DataMeter()
        meter.allotment = 1000
        let now = date(2026, 11, 26)
        meter.record([counter("a", 790)], at: now, calendar: calendar)
        XCTAssertNil(meter.warning(now: now, calendar: calendar))
        meter.record([counter("a", 800)], at: now, calendar: calendar)
        XCTAssertEqual(meter.warning(now: now, calendar: calendar), 80)
        XCTAssertNil(meter.warning(now: now, calendar: calendar))
        meter.record([counter("a", 960)], at: now, calendar: calendar)
        XCTAssertEqual(meter.warning(now: now, calendar: calendar), 95)
        XCTAssertNil(meter.warning(now: now, calendar: calendar))
        // Next period: nothing used yet, so nothing, then 95 alone when it jumps past both.
        let next = date(2026, 12, 2)
        XCTAssertNil(meter.warning(now: next, calendar: calendar))
        meter.record([counter("a", 2000)], at: next, calendar: calendar)
        XCTAssertEqual(meter.warning(now: next, calendar: calendar), 95)
    }

    /// Saved and read back across a launch, without the last counters: the server starts from zero with the app.
    func testSavedWithoutTheLastCounters() throws {
        var meter = DataMeter()
        meter.allotment = 5_000
        meter.resetDay = 9
        let now = date(2026, 11, 26)
        meter.record([counter("a", 700)], at: now, calendar: calendar)
        var back = try JSONDecoder().decode(DataMeter.self, from: JSONEncoder().encode(meter))
        XCTAssertEqual(back.allotment, 5_000)
        XCTAssertEqual(back.resetDay, 9)
        XCTAssertEqual(back.today("a", now: now, calendar: calendar), 700)
        back.record([counter("a", 100)], at: now, calendar: calendar) // the new launch's server
        XCTAssertEqual(back.today("a", now: now, calendar: calendar), 800)
    }

    func testOldDaysAreDropped() {
        var meter = DataMeter()
        let start = date(2026, 1, 1)
        for day in 0..<150 {
            meter.record([counter("a", UInt64(day + 1))], at: calendar.date(byAdding: .day, value: day, to: start)!, calendar: calendar)
        }
        XCTAssertLessThanOrEqual(meter.days.count, DataMeter.keepDays)
    }
}
