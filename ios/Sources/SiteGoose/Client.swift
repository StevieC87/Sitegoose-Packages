// The whole client, with nothing from an iPhone in it: SiteGoose.swift hands it
// a Phone, so it can be tested on its own, on Linux too. The wire format is
// sdk/protocols/app.md; sdk/react-native/src/client.js is the same client in
// JavaScript, so a rule changed here changes there.
import Foundation

typealias JSON = [String: Any]

/// What the client needs of the phone. The tests bring their own.
protocol Phone: AnyObject {
    func now() -> Date
    func device() -> JSON
    /// Runs on the client's one queue, after what is already waiting there.
    func post(_ work: @escaping () -> Void)
    /// The same, later. The answer cancels it.
    func later(_ seconds: TimeInterval, _ work: @escaping () -> Void) -> () -> Void
    /// Answers on the client's queue. Status 0: there was no answer.
    func send(_ url: URL, _ body: Data, _ reply: @escaping (_ status: Int, _ retryAfter: TimeInterval) -> Void)
    func read(_ key: String) -> Any?
    /// nil removes it.
    func write(_ key: String, _ value: Any?)
    func log(_ text: String)
}

enum Key {
    static let consent = "sitegoose.consent"
    static let visitor = "sitegoose.visitor"
    static let queue = "sitegoose.queue"
    static let all = [consent, visitor, queue]
}

/// Every method is called on one queue.
final class Client {
    private static let batch = 50
    private static let queueMax = 1000
    private static let sendEvery: TimeInterval = 10
    private static let retryFirst: TimeInterval = 10
    private static let retryMax: TimeInterval = 5 * 60
    private static let visitGap: TimeInterval = 30 * 60
    // The collector refuses anything older.
    private static let lateMax: TimeInterval = 72 * 60 * 60
    // A longer stay on one screen is a phone left on the table.
    private static let engagedMax: TimeInterval = 30 * 60
    private static let errorsPerScreen = 10
    private static let crumbsMax = 20

    private let phone: Phone
    private let siteId: String
    private let appId: String
    private let appVersion: String
    private let url: URL?
    private let iso = ISO8601DateFormatter()

    private var ready: Bool { url != nil }
    private var enabled: Bool
    private var consent = false
    private var visitor = ""
    private var queue: [JSON] = []
    private var session = ""
    private var lastActive = Date.distantPast
    private var screen: String?
    private var title = ""
    private var campaign: [String: String]? // of a link, waiting for the visit's next screen
    private var visibleSince: Date? // when the current screen came into view, nil in the background
    private var screenErrors = 0
    private var crumbs: [(type: String, text: String, at: Date)] = []
    private var cancelTimer: (() -> Void)?
    private var sending = false
    private var writing = false
    private var failures = 0
    private var waitUntil = Date.distantPast
    private var whenSent: [() -> Void] = []

    init(phone: Phone, siteId: String, appId: String, endpoint: String, appVersion: String) {
        self.phone = phone
        self.siteId = siteId
        self.appId = appId
        self.appVersion = appVersion
        var base = endpoint
        while base.hasSuffix("/") { base.removeLast() }
        url = siteId.isEmpty || appId.isEmpty || base.isEmpty ? nil : URL(string: base + "/collectanalytics/app")
        enabled = url != nil
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if url == nil { phone.log("siteId and endpoint are required: nothing is sent") }
    }

    /// What an earlier run left: consent, the visitor and events never sent.
    func restore() {
        guard enabled, phone.read(Key.consent) as? String == "yes" else { return }
        consent = true
        visitor = phone.read(Key.visitor) as? String ?? ""
        if visitor.isEmpty {
            visitor = uuid()
            phone.write(Key.visitor, visitor)
        }
        if let data = phone.read(Key.queue) as? Data, let old = try? JSONSerialization.jsonObject(with: data) as? [JSON] {
            queue = old
        }
        schedule()
    }

    func screen(_ name: String, title newTitle: String?) {
        guard enabled else { return }
        let next = name.trimmingCharacters(in: .whitespacesAndNewlines)
        countEngaged()
        touch(screenFollows: true)
        let opened = next.isEmpty ? "Home" : next
        screen = opened
        title = newTitle ?? ""
        visibleSince = phone.now()
        recordScreen()
        crumb("navigation", opened)
    }

    func track(_ name: String, _ details: JSON) {
        guard enabled else { return }
        let text = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.isEmpty { return }
        // In the queue it would stop every batch after it.
        guard JSONSerialization.isValidJSONObject(details) else {
            phone.log("\(text) was dropped: its properties must be text, numbers or booleans")
            return
        }
        touch()
        push(details.merging(["type": "event", "name": text, "screen": screen ?? "Home"]) { _, ours in ours })
        crumb("note", text)
    }

    func identify(_ userId: String, _ traits: JSON?) {
        guard enabled else { return }
        // Tying visits to a person needs their consent, as on the website.
        guard consent else { return phone.log("identify() waits for setConsent(true)") }
        let id = userId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty, !id.contains("@") else { return phone.log("identify() takes your own user ID, not an email address") }
        var event: JSON = ["type": "identify", "user_id": id]
        if let traits = traits {
            guard JSONSerialization.isValidJSONObject(traits) else {
                return phone.log("identify() was dropped: its traits must be text, numbers or booleans")
            }
            event["traits"] = traits
        }
        touch()
        push(event)
    }

    /// kind: "error" when it closed the app, "handled" when the app caught it.
    func captureError(type: String, message: String, stack: String, kind: String) {
        guard enabled else { return }
        // The one that closes the app is always worth sending.
        screenErrors += 1
        if screenErrors > Client.errorsPerScreen && kind != "error" { return }
        touch()
        // The app is closing: the time on this screen has no later moment to go.
        if kind == "error" { countEngaged() }
        let now = phone.now()
        push([
            "type": "error",
            "kind": kind,
            "message": String((message.isEmpty ? type : message).prefix(500)),
            "error_type": type,
            "stack": String(stack.prefix(4000)),
            "breadcrumbs": crumbs.map { ["type": $0.type, "text": $0.text, "ms": milliseconds(now.timeIntervalSince($0.at))] as JSON },
        ])
    }

    /// A crash of an earlier run, which Apple hands over on the next start. What
    /// was open then isn't known, and it isn't the screen that is open now.
    func reportCrash(_ crash: CrashReport) {
        guard enabled else { return }
        touch()
        push([
            "type": "error", "kind": "error", "screen": "Previous run",
            "message": String(crash.message.prefix(500)), "error_type": crash.type, "stack": String(crash.stack.prefix(4000)),
            "file": crash.file, "func": crash.place,
        ])
    }

    /// The link the app was opened with: its utm_ tags belong to the visit. It
    /// may be known only after the first screen was counted, so an unsent screen
    /// of this visit takes them.
    func openedFrom(_ link: URL) {
        guard enabled, let found = campaignOf(link) else { return }
        let first = sending ? nil : queue.firstIndex { $0["type"] as? String == "screen" && $0["session_id"] as? String == session }
        if let first = first, queue[first]["campaign"] == nil {
            queue[first]["campaign"] = found
            keepQueue()
        } else {
            campaign = found
        }
    }

    /// The person's answer to the app's consent question. Yes: a lasting visitor
    /// ID, identify(), and unsent events kept on the phone. No: all of it removed.
    func setConsent(_ yes: Bool) {
        consent = yes
        if !yes {
            visitor = ""
            queue.removeAll { $0["type"] as? String == "identify" }
            Key.all.forEach { phone.write($0, nil) }
            return
        }
        if visitor.isEmpty {
            visitor = uuid()
            phone.write(Key.visitor, visitor)
            phone.write(Key.consent, "yes")
        }
        keepQueue()
    }

    /// Off: nothing is counted or sent, and what was waiting is dropped. The app
    /// remembers the choice and calls this again on its next start.
    func setEnabled(_ on: Bool) {
        enabled = ready && on
        if enabled {
            if screen != nil { visibleSince = phone.now() }
            return
        }
        queue = []
        crumbs = []
        session = ""
        visibleSince = nil
        stopTimer()
        keepQueue()
    }

    /// done runs once there is nothing left to send now.
    func inFront(_ yes: Bool, done: (() -> Void)? = nil) {
        if enabled {
            if yes, visibleSince == nil {
                visibleSince = phone.now()
                if screen != nil { touch() }
            } else if !yes, visibleSince != nil {
                countEngaged()
                visibleSince = nil
                lastActive = phone.now()
            }
        }
        flush(done)
    }

    func flush(_ done: (() -> Void)? = nil) {
        if let done = done { whenSent.append(done) }
        if sending { return }
        stopTimer()
        sendNext()
    }

    /// The queue as it is now, for an app about to close.
    func keepNow() {
        guard consent, let data = try? JSONSerialization.data(withJSONObject: queue) else { return }
        phone.write(Key.queue, data)
    }

    // Kept on the phone only once the person agreed. Many changes in a row are
    // one write, of the queue as it then is.
    private func keepQueue() {
        if !consent || writing { return }
        writing = true
        phone.post {
            self.writing = false
            self.keepNow()
        }
    }

    private func push(_ event: JSON) {
        queue.append(event.merging(["id": uuid(), "session_id": session, "at": iso.string(from: phone.now()), "screen": event["screen"] ?? screen ?? "Home"]) { _, ours in ours })
        if queue.count > Client.queueMax { queue.removeFirst(queue.count - Client.queueMax) }
        keepQueue()
        if queue.count >= Client.batch && phone.now() >= waitUntil { flush() } else { schedule() }
    }

    private func crumb(_ type: String, _ text: String) {
        crumbs.append((type, text, phone.now()))
        if crumbs.count > Client.crumbsMax { crumbs.removeFirst() }
    }

    // Time on the screen since it came into view or was last counted.
    private func countEngaged() {
        guard let since = visibleSince, screen != nil else { return }
        let now = phone.now()
        visibleSince = now
        let spent = min(now.timeIntervalSince(since), Client.engagedMax)
        if spent >= 1 { push(["type": "engagement", "engaged_ms": milliseconds(spent)]) }
    }

    private func recordScreen() {
        var event: JSON = ["type": "screen"]
        if !title.isEmpty { event["title"] = title }
        if let campaign = campaign { event["campaign"] = campaign }
        push(event)
        campaign = nil
        screenErrors = 0
    }

    // The visit this moment belongs to: a new one after 30 quiet minutes. It
    // starts with the screen that is open, or it would have no page to count.
    private func touch(screenFollows: Bool = false) {
        let now = phone.now()
        let fresh = session.isEmpty || now.timeIntervalSince(lastActive) > Client.visitGap
        lastActive = now
        if !fresh { return }
        session = uuid()
        if visibleSince != nil { visibleSince = now }
        if screen != nil && !screenFollows { recordScreen() }
    }

    private func schedule() {
        if cancelTimer != nil || sending || queue.isEmpty || !enabled { return }
        cancelTimer = phone.later(max(Client.sendEvery, waitUntil.timeIntervalSince(phone.now()))) { [weak self] in
            self?.cancelTimer = nil
            self?.flush()
        }
    }

    private func stopTimer() {
        cancelTimer?()
        cancelTimer = nil
    }

    private func sendNext() {
        let now = phone.now()
        guard enabled, now >= waitUntil, let url = url else { return sent() }
        // One it can't read is dropped as too old.
        queue.removeAll { event in
            guard let at = (event["at"] as? String).flatMap(iso.date) else { return true }
            return now.timeIntervalSince(at) > Client.lateMax
        }
        if queue.isEmpty { return sent() }
        let batch = Array(queue.prefix(Client.batch))
        let ids = Set(batch.compactMap { $0["id"] as? String })
        var body: JSON = [
            "site_id": siteId, "app_id": appId, "platform": "ios", "sent_at": iso.string(from: now),
            "device": phone.device().merging(["app_version": appVersion]) { _, ours in ours },
            "events": batch,
        ]
        if consent && !visitor.isEmpty { body["visitor"] = visitor }
        guard let data = try? JSONSerialization.data(withJSONObject: body) else {
            queue.removeFirst(batch.count)
            return sent()
        }
        sending = true
        phone.send(url, data) { status, retryAfter in
            self.sending = false
            if status == 0 || status == 429 || status >= 500 {
                self.failures += 1
                self.phone.log(status == 0 ? "\(url) could not be reached: trying again later" : "the collector answered \(status): trying again later")
                let backoff = min(Client.retryFirst * pow(2, Double(min(self.failures - 1, 10))), Client.retryMax)
                self.waitUntil = self.phone.now().addingTimeInterval(max(retryAfter, backoff))
                return self.sent()
            }
            self.failures = 0
            // Refused for good: sending it again would only be refused again.
            if status == 403 {
                self.phone.log("\(self.appId) isn't on this site's list of apps. Add it in Site settings → Installation → Mobile apps")
            } else if status >= 400 {
                self.phone.log("\(batch.count) events refused (\(status))")
            }
            self.queue.removeAll { ids.contains($0["id"] as? String ?? "") }
            self.sendNext()
        }
    }

    private func sent() {
        keepQueue()
        schedule()
        let waiting = whenSent
        whenSent = []
        waiting.forEach { $0() }
    }
}

// The collector takes an id in either case; the other clients write it small.
private func uuid() -> String { UUID().uuidString.lowercased() }

private func milliseconds(_ seconds: TimeInterval) -> Int { max(0, Int((seconds * 1000).rounded())) }

/// The utm_ tags of a link, or nil.
func campaignOf(_ link: URL) -> [String: String]? {
    guard let query = URLComponents(url: link, resolvingAgainstBaseURL: false)?.percentEncodedQuery else { return nil }
    var campaign: [String: String] = [:]
    for pair in query.split(separator: "&") {
        let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2, ["utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content"].contains(parts[0]) else { continue }
        let value = parts[1].replacingOccurrences(of: "+", with: " ").removingPercentEncoding?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !value.isEmpty { campaign[String(parts[0].dropFirst(4))] = value }
    }
    return campaign.isEmpty ? nil : campaign
}
