import XCTest
@testable import DeviceIdentity

final class NetworkPathChangesTests: XCTestCase {
    func testStandbyChurnAndReorderingKeepTheCurrentSession() {
        var state = NetworkPathChanges()
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["wifi", "cellular"]))
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["cellular", "wifi"]))
        XCTAssertFalse(state.update(satisfied: true, interfaces: []))
        XCTAssertNil(state.pending)
    }

    func testRapidSwitchAndReturnCancelTheScheduledReconnect() {
        var state = NetworkPathChanges()
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["wifi"]))
        XCTAssertTrue(state.update(satisfied: true, interfaces: ["cellular"]))
        XCTAssertTrue(state.update(satisfied: true, interfaces: ["wifi"]))
        XCTAssertNil(state.pending)
        XCTAssertFalse(state.confirm(.online("cellular")))
    }

    func testPersistentSwitchAndRestoredNetworkRestartOnce() {
        var state = NetworkPathChanges()
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["wifi"]))
        XCTAssertTrue(state.update(satisfied: true, interfaces: ["cellular"]))
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["cellular"]))
        XCTAssertTrue(state.confirm(.online("cellular")))
        XCTAssertFalse(state.confirm(.online("cellular")))
        XCTAssertTrue(state.update(satisfied: false, interfaces: []))
        XCTAssertFalse(state.confirm(.offline))
        XCTAssertTrue(state.update(satisfied: true, interfaces: ["cellular"]))
        XCTAssertTrue(state.confirm(.online("cellular")))
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["cellular"]))
    }

    func testPendingSwitchCannotFireWhenPathHasGoneDown() {
        var state = NetworkPathChanges()
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["wifi"]))
        XCTAssertTrue(state.update(satisfied: true, interfaces: ["cellular"]))
        XCTAssertTrue(state.update(satisfied: false, interfaces: []))
        XCTAssertFalse(state.confirm(.online("cellular")))
        XCTAssertFalse(state.confirm(.offline))
        XCTAssertTrue(state.update(satisfied: true, interfaces: ["wifi"]))
        XCTAssertTrue(state.confirm(.online("wifi")))
    }

    func testBriefOutageOrFirstPhysicalInterfaceDoesNotRestart() {
        var state = NetworkPathChanges()
        XCTAssertFalse(state.update(satisfied: true, interfaces: []))
        XCTAssertFalse(state.update(satisfied: true, interfaces: ["wifi"]))
        XCTAssertTrue(state.update(satisfied: false, interfaces: []))
        XCTAssertTrue(state.update(satisfied: true, interfaces: ["wifi"]))
        XCTAssertFalse(state.confirm(.offline))
        XCTAssertNil(state.pending)
    }
}
