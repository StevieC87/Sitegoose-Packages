import Foundation
import XCTest
@testable import SiteGoose

private let minute: TimeInterval = 60

/// A phone whose clock, timers and network the test moves.
private final class Fake: Phone {
    final class Store { var items: [String: Any] = [:] }

    var time = Date(timeIntervalSince1970: 1_798_192_800)
    var status = 202
    var retryAfter: TimeInterval = 0
    var slow = false // the answer waits for answer()
    let store: Store
    var sent: [JSON] = []
    var log: [String] = []
    private var posted: [() -> Void] = []
    private var timers: [Int: (at: Date, work: () -> Void)] = [:]
    private var nextTimer = 0
    private var replies: [(Int, TimeInterval) -> Void] = []
    private(set) var client: Client!

    init(_ store: Store = Store(), siteId: String = "site") {
        self.store = store
        client = Client(phone: self, siteId: siteId, appId: "com.acme", endpoint: "https://t.example.com/", appVersion: "2.1")
        client.restore()
    }

    func now() -> Date { time }
    func device() -> JSON { ["os_version": "19.1"] }
    func post(_ work: @escaping () -> Void) { posted.append(work) }
    func later(_ seconds: TimeInterval, _ work: @escaping () -> Void) -> () -> Void {
        nextTimer += 1
        let id = nextTimer
        timers[id] = (time.addingTimeInterval(seconds), work)
        return { self.timers[id] = nil }
    }
    func send(_ url: URL, _ body: Data, _ reply: @escaping (Int, TimeInterval) -> Void) {
        XCTAssertEqual(url.absoluteString, "https://t.example.com/collectanalytics/app")
        sent.append(try! JSONSerialization.jsonObject(with: body) as! JSON)
        replies.append(reply)
        if !slow { posted.append(answer) }
    }
    func read(_ key: String) -> Any? { store.items[key] }
    func write(_ key: String, _ value: Any?) { store.items[key] = value }
    func log(_ text: String) { log.append(text) }

    func answer() { replies.removeFirst()(status, retryAfter) }
    func settle() { while !posted.isEmpty { posted.removeFirst()() } }
    func flush() {
        client.flush()
        settle()
    }
    func pass(_ seconds: TimeInterval) {
        time += seconds
        for (id, timer) in timers where timer.at <= time {
            timers[id] = nil
            timer.work()
        }
        settle()
    }

    var events: [JSON] { sent.flatMap { $0["events"] as! [JSON] } }
    /// "type:screen" or "type:name" of every event sent.
    var seen: [String] { events.map { "\($0["type"]!):\($0["name"] ?? $0["screen"]!)" } }
    var sessions: Set<String> { Set(events.map { $0["session_id"] as! String }) }
    var kept: [JSON]? { (store.items[Key.queue] as? Data).map { try! JSONSerialization.jsonObject(with: $0) as! [JSON] } }
}

private extension Dictionary where Key == String, Value == Any {
    func text(_ key: String) -> String? { self[key] as? String }
    func number(_ key: String) -> Int? { self[key] as? Int }
}

final class ClientTests: XCTestCase {
    func testCountsScreensTheTimeOnThemAndEventsInOneBatch() {
        let it = Fake()
        it.client.inFront(true)
        it.client.screen("Home", title: "Welcome")
        it.time += 5
        it.client.screen("Cart", title: nil)
        it.client.track("purchase", ["transaction_id": "7", "amount": 49.9, "items": [["name": "Mug", "quantity": 2]]])
        it.flush()
        XCTAssertEqual(it.sent.count, 1)
        let batch = it.sent[0]
        let device = batch["device"] as! JSON
        XCTAssertEqual([batch.text("site_id"), batch.text("app_id"), batch.text("platform"), device.text("app_version"), device.text("os_version"), batch.text("visitor")],
                       ["site", "com.acme", "ios", "2.1", "19.1", nil])
        XCTAssertEqual(it.seen, ["screen:Home", "engagement:Home", "screen:Cart", "event:purchase"])
        XCTAssertEqual(it.events[0].text("title"), "Welcome")
        XCTAssertEqual(it.events[0].text("at"), "2026-12-25T10:00:00.000Z")
        XCTAssertEqual(it.events[1].number("engaged_ms"), 5000)
        XCTAssertEqual(it.events[3].text("transaction_id"), "7")
        XCTAssertEqual(it.sessions.count, 1)
        // The collector's own rule for an ID.
        XCTAssertNotNil(it.events[0].text("id")!.range(of: "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", options: .regularExpression))
    }

    func testAVisitEndsAfterThirtyQuietMinutesAndTheNextStartsWithTheOpenScreen() {
        let it = Fake()
        it.client.screen("Home", title: nil)
        it.client.inFront(false)
        it.time += 31 * minute
        it.client.inFront(true)
        it.client.track("tapped", [:])
        it.settle()
        it.flush()
        XCTAssertEqual(it.seen, ["screen:Home", "screen:Home", "event:tapped"])
        XCTAssertNotEqual(it.events[0].text("session_id"), it.events[1].text("session_id"))
        XCTAssertEqual(it.events[1].text("session_id"), it.events[2].text("session_id"))
    }

    func testAShortLookAtAnotherAppKeepsTheVisitAndIsNotCounted() {
        let it = Fake()
        it.client.screen("Home", title: nil)
        it.time += 4
        it.client.inFront(false)
        it.client.inFront(false)
        it.time += 10 * minute
        it.client.inFront(true)
        it.time += 2
        it.client.screen("Cart", title: nil)
        it.settle()
        it.flush()
        XCTAssertEqual(it.events.compactMap { $0.number("engaged_ms") }, [4000, 2000])
        XCTAssertEqual(it.sessions.count, 1)
    }

    func testOfflineEventsWaitKeepTheirIdsAndAreSentLater() {
        let it = Fake()
        it.status = 0
        it.client.screen("Home", title: nil)
        it.pass(10)
        XCTAssertEqual(it.sent.count, 1)
        it.pass(1)
        XCTAssertEqual(it.sent.count, 1)
        it.status = 202
        it.pass(9)
        XCTAssertEqual(it.sent.count, 2)
        XCTAssertEqual(it.events[0].text("id"), it.events[1].text("id"))
        it.pass(minute)
        XCTAssertEqual(it.sent.count, 2)
    }

    func testWaitsAsLongAsTheServerAsksAndDropsWhatItRefusesForGood() {
        let it = Fake()
        it.status = 429
        it.retryAfter = 60
        it.client.screen("Home", title: nil)
        it.flush()
        it.flush()
        XCTAssertEqual(it.sent.count, 1)
        it.status = 403
        it.pass(minute)
        XCTAssertEqual(it.sent.count, 2)
        XCTAssertTrue(it.log.last!.hasPrefix("com.acme isn't on this site's list of apps"))
        it.pass(10 * minute)
        XCTAssertEqual(it.sent.count, 2)
    }

    func testWhatHappensDuringASendGoesWithTheNext() {
        let it = Fake()
        it.slow = true
        it.client.screen("Home", title: nil)
        it.flush()
        it.client.screen("Cart", title: nil)
        var done = false
        it.client.inFront(false) { done = true }
        it.settle()
        XCTAssertEqual(it.sent.count, 1)
        it.answer()
        XCTAssertEqual(it.seen, ["screen:Home", "screen:Cart"])
        XCTAssertFalse(done)
        it.answer()
        XCTAssertTrue(done)
        XCTAssertEqual(it.sent.count, 2)
    }

    func testAnEventOverThreeDaysOldIsDropped() {
        let it = Fake()
        it.status = 0
        it.client.screen("Home", title: nil)
        it.flush()
        it.time += 73 * 60 * minute
        it.status = 202
        it.client.track("back", [:])
        it.flush()
        XCTAssertEqual((it.sent[1]["events"] as! [JSON]).count, 2)
        XCTAssertNotEqual(it.events[0].text("id"), it.events[1].text("id"))
    }

    func testNothingIsKeptBeforeConsentAndEverythingGoesWithIt() {
        let store = Fake.Store()
        let it = Fake(store)
        it.status = 0
        it.client.screen("Home", title: nil)
        it.client.identify("42", nil)
        it.flush()
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertEqual(it.seen, ["screen:Home"])

        it.client.setConsent(true)
        it.client.identify("42", ["plan": "pro"])
        it.client.identify("sam@example.com", nil)
        it.settle()
        XCTAssertEqual(it.kept?.count, 2)

        // The app is closed and opened again, and says yes again as it does each time.
        let next = Fake(store)
        next.client.setConsent(true)
        next.client.screen("Home", title: nil)
        next.flush()
        XCTAssertEqual(next.sent[0].text("visitor"), store.items[Key.visitor] as? String)
        XCTAssertEqual(next.seen, ["screen:Home", "identify:Home", "screen:Home"])
        XCTAssertEqual(next.kept?.count, 0)

        next.client.setConsent(false)
        next.client.screen("Cart", title: nil)
        next.flush()
        XCTAssertTrue(store.items.isEmpty)
        XCTAssertNil(next.sent[1]["visitor"])
    }

    func testSwitchedOffItCountsKeepsAndSendsNothing() {
        let store = Fake.Store()
        store.items = [Key.consent: "yes", Key.visitor: "9c0d1f7e-6c0a-4a53-9a43-5d2b3f1f3d11",
                       Key.queue: Data(#"[{"type":"screen","at":"2026-12-25T09:59:00.000Z"}]"#.utf8)]
        let it = Fake(store)
        it.client.setEnabled(false)
        it.client.screen("Home", title: nil)
        it.flush()
        XCTAssertEqual(it.sent.count, 0)
        XCTAssertEqual(it.kept?.count, 0)
        it.client.setEnabled(true)
        it.client.screen("Home", title: nil)
        it.flush()
        XCTAssertEqual(it.events.count, 1)
    }

    func testBrokenStorageCostsOnlyWhatWasStored() {
        let store = Fake.Store()
        store.items = [Key.consent: "yes", Key.queue: Data(#"[{"type":"#.utf8)]
        let it = Fake(store)
        it.client.screen("Home", title: nil)
        it.flush()
        XCTAssertEqual(it.seen, ["screen:Home"])
        XCTAssertEqual(it.sent[0].text("visitor"), store.items[Key.visitor] as? String)
    }

    func testErrorsCarryWhatCameBeforeAtMostTenAScreenButACrashAlwaysGoes() {
        let it = Fake()
        it.client.screen("Cart", title: nil)
        it.time += 0.5
        for i in 0..<15 { it.client.captureError(type: "Refused", message: "boom \(i)", stack: "", kind: "handled") }
        it.client.captureError(type: "NSRangeException", message: "", stack: String(repeating: "x", count: 9000), kind: "error")
        it.flush()
        let errors = it.events.filter { $0.text("type") == "error" }
        XCTAssertEqual(errors.count, 11)
        XCTAssertEqual([errors[0].text("message"), errors[0].text("error_type")], ["boom 0", "Refused"])
        XCTAssertEqual((errors[0]["breadcrumbs"] as! [JSON])[0].number("ms"), 500)
        XCTAssertEqual([errors[10].text("message"), errors[10].text("kind")], ["NSRangeException", "error"])
        XCTAssertEqual(errors[10].text("stack")?.count, 4000)
    }

    func testACrashTakesTheTimeOnItsScreenWithIt() {
        let store = Fake.Store()
        let it = Fake(store)
        it.client.setConsent(true)
        it.client.screen("Cart", title: nil)
        it.time += 7
        it.client.captureError(type: "Handled", message: "", stack: "", kind: "handled")
        it.client.captureError(type: "NSRangeException", message: "", stack: "", kind: "error")
        it.client.keepNow()
        XCTAssertEqual(it.kept!.map { $0.text("type") }, ["screen", "error", "engagement", "error"])
        XCTAssertEqual(it.kept![2].number("engaged_ms"), 7000)
    }

    private func appleReport(signal: Int, _ binaries: [String]) -> Data {
        var frame: JSON?
        for (index, binary) in binaries.enumerated().reversed() {
            var one: JSON = ["binaryName": binary, "offsetIntoBinaryTextSegment": 4096 + index, "address": 74565, "sampleCount": 1]
            if let inner = frame { one["subFrames"] = [inner] }
            frame = one
        }
        let json: JSON = [
            "diagnosticMetaData": ["signal": signal, "exceptionType": 6, "appVersion": "2.0", "appBuildVersion": "14", "osVersion": "iPhone OS 19.1 (23B1)"],
            "callStackTree": ["callStackPerThread": true, "callStacks": [
                ["threadAttributed": false, "callStackRootFrames": [["binaryName": "libsystem", "offsetIntoBinaryTextSegment": 1]]],
                ["threadAttributed": true, "callStackRootFrames": [frame!]],
            ]],
        ]
        return try! JSONSerialization.data(withJSONObject: json)
    }

    func testApplesReportOfASwiftCrashGoesWithTheNextStart() {
        let crash = CrashReport(appleReport(signal: 5, ["libswiftCore.dylib", "Shop", "SwiftUI"]), app: "Shop", skipAborts: true)!
        let it = Fake()
        it.client.screen("Home", title: nil)
        it.client.reportCrash(crash)
        it.flush()
        XCTAssertEqual(it.seen, ["screen:Home", "error:Previous run"])
        let error = it.events[1]
        XCTAssertEqual([error.text("error_type"), error.text("kind"), error.text("file"), error.text("func")], ["SIGTRAP", "error", "Shop", "0x1001"])
        XCTAssertEqual(error.text("message"), "The app crashed in Shop at 0x1001")
        XCTAssertEqual(error.text("stack"), "App version 2.0 (14)\niPhone OS 19.1 (23B1)\n0  libswiftCore.dylib + 0x1000\n1  Shop + 0x1001\n2  SwiftUI + 0x1002")
        XCTAssertEqual(it.sessions.count, 1)
    }

    func testAnExceptionIsNotReportedTwiceAndAnUnreadableReportNotAtAll() {
        XCTAssertNil(CrashReport(appleReport(signal: 6, ["Shop"]), app: "Shop", skipAborts: true))
        XCTAssertNotNil(CrashReport(appleReport(signal: 6, ["Shop"]), app: "Shop", skipAborts: false))
        XCTAssertNil(CrashReport(Data("{}".utf8), app: "Shop", skipAborts: true))
        XCTAssertNil(CrashReport(Data("no".utf8), app: "Shop", skipAborts: true))
    }

    func testAPropertyThatCannotBeSentCostsThatEventAndNoOther() {
        let it = Fake()
        it.client.screen("Home", title: nil)
        it.client.track("date", ["properties": ["when": Date()]])
        it.client.track("endless", ["value": Double.nan])
        it.client.track("fine", ["properties": ["plan": "free"]])
        it.flush()
        XCTAssertEqual(it.seen, ["screen:Home", "event:fine"])
    }

    func testALinksTagsGoOnTheVisitsFirstScreenBeforeOrAfterIt() {
        XCTAssertEqual(campaignOf(URL(string: "shop://x?a=1&utm_source=news+letter&utm_campaign=xmas%20sale&utm_medium=#utm_term=no")!),
                       ["source": "news letter", "campaign": "xmas sale"])
        XCTAssertNil(campaignOf(URL(string: "shop://x")!))
        let link = URL(string: "https://a.com/?utm_source=mail")!
        for linkFirst in [true, false] {
            let it = Fake()
            if linkFirst { it.client.openedFrom(link) }
            it.client.screen("Home", title: nil)
            if !linkFirst { it.client.openedFrom(link) }
            it.client.screen("Cart", title: nil)
            it.flush()
            XCTAssertEqual(it.events.map { $0["campaign"] as? [String: String] }, [["source": "mail"], nil])
        }
    }

    func testMissingSettingsSendNothing() {
        let it = Fake(siteId: "")
        it.client.setEnabled(true)
        it.client.screen("Home", title: nil)
        it.flush()
        XCTAssertEqual(it.sent.count, 0)
    }
}
