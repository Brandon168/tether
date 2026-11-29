import XCTest
@testable import TetherCore

final class BatteryGuardTests: XCTestCase {
    private func on(_ threshold: Int = 20) -> BatteryGuard {
        var g = BatteryGuard()
        g.enabled = true
        g.threshold = threshold
        return g
    }

    func testOffNeverHolds() {
        var g = BatteryGuard()
        XCTAssertFalse(g.update(level: 0.02, charging: false))
        XCTAssertFalse(g.holding)
    }

    func testHoldsUnderTheThresholdOnlyWhenNotCharging() {
        var g = on()
        XCTAssertFalse(g.update(level: 0.20, charging: false)) // at the line isn't under it
        XCTAssertFalse(g.update(level: 0.10, charging: true))
        XCTAssertTrue(g.update(level: 0.19, charging: false))
        XCTAssertTrue(g.holding)
    }

    /// It lets go on the charger, or 5 points over the threshold, not at the line, so it doesn't flap.
    func testLetsGoWithAMargin() {
        var g = on()
        _ = g.update(level: 0.19, charging: false)
        XCTAssertFalse(g.update(level: 0.21, charging: false))
        XCTAssertFalse(g.update(level: 0.24, charging: false))
        XCTAssertTrue(g.holding)
        XCTAssertTrue(g.update(level: 0.25, charging: false))
        XCTAssertFalse(g.holding)

        _ = g.update(level: 0.15, charging: false)
        XCTAssertTrue(g.update(level: 0.15, charging: true))
        XCTAssertFalse(g.holding)
        // Unplugged again still low: holds again.
        XCTAssertTrue(g.update(level: 0.15, charging: false))
    }

    /// An unknown level never starts holding, and doesn't let go without the charger.
    func testAnUnknownLevel() {
        var g = on()
        XCTAssertFalse(g.update(level: nil, charging: false))
        XCTAssertFalse(g.holding)
        _ = g.update(level: 0.1, charging: false)
        XCTAssertFalse(g.update(level: nil, charging: false))
        XCTAssertTrue(g.holding)
        XCTAssertTrue(g.update(level: nil, charging: true))
    }

    func testTurningItOffLetsGo() {
        var g = on()
        _ = g.update(level: 0.1, charging: false)
        g.enabled = false
        XCTAssertTrue(g.update(level: 0.1, charging: false))
        XCTAssertFalse(g.holding)
    }

    /// Saved without `holding`: the first reading after a launch decides.
    func testSavedWithoutHolding() throws {
        var g = on(30)
        _ = g.update(level: 0.1, charging: false)
        let back = try JSONDecoder().decode(BatteryGuard.self, from: JSONEncoder().encode(g))
        XCTAssertEqual(back.threshold, 30)
        XCTAssertTrue(back.enabled)
        XCTAssertFalse(back.holding)
    }
}
