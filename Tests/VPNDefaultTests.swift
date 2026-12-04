import XCTest
@testable import TetherCore

final class VPNDefaultTests: XCTestCase {
    private var suite = ""
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suite = "tether.tests.vpndefault.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suite)!
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suite)
        super.tearDown()
    }

    private func start() -> Bool { VPNDefault.startsInVPN(defaults, domain: suite) }

    func testFreshInstallStartsInVPNAndSavesIt() {
        XCTAssertTrue(start())
        XCTAssertEqual(defaults.object(forKey: "vpnMode") as? Bool, true)
    }

    func testSavedChoiceWinsEitherWay() {
        defaults.set(false, forKey: "vpnMode")
        XCTAssertFalse(start())
        defaults.set(true, forKey: "vpnMode")
        XCTAssertTrue(start())
    }

    func testInstallWithSettingsButNoChoiceKeepsApp() {
        defaults.set(true, forKey: "userStopped") // used before (a Stop), never picked a mode
        XCTAssertFalse(start())
        XCTAssertEqual(defaults.object(forKey: "vpnMode") as? Bool, false)
    }

    func testFirstLaunchChoiceHoldsOnLaterLaunches() {
        XCTAssertTrue(start()) // a fresh install saves VPN
        defaults.set(true, forKey: "vpnRules") // then VPN saves its rules, so settings exist now
        XCTAssertTrue(start())
    }
}
