// Screens, events, purchases and errors from an iPhone or iPad app, in SiteGoose.
#if os(iOS)
import MetricKit
import UIKit
import SwiftUI

/// Your app's analytics. Call `start` once as your app starts, then the rest
/// anywhere, on any thread. Nothing here throws, or waits for the network.
///
/// From Objective-C: `@import SiteGoose;`, then `[SiteGoose screen:@"Cart"]`.
@objc(SiteGoose)
public final class SiteGoose: NSObject {
    private static let lock = NSLock()
    private static var made: (client: Client, phone: ApplePhone)?
    private static var current: (client: Client, phone: ApplePhone)? {
        lock.lock()
        defer { lock.unlock() }
        return made
    }

    override private init() {}

    /// Both are in SiteGoose under Site settings → Installation → Mobile apps,
    /// where the app's bundle ID must be listed first.
    ///
    /// - errors: crashes are reported by themselves.
    /// - debug: what goes wrong is written to Xcode's console. nil: in debug builds.
    public static func start(siteId: String, endpoint: String, appId: String? = nil, appVersion: String? = nil, errors: Bool = true, debug: Bool? = nil) {
        let phone = ApplePhone(debug: debug ?? isDebugBuild)
        lock.lock()
        if made != nil { return lock.unlock() }
        let info = Bundle.main.infoDictionary
        let client = Client(
            phone: phone, siteId: siteId, appId: appId ?? Bundle.main.bundleIdentifier ?? "", endpoint: endpoint,
            appVersion: appVersion ?? info?["CFBundleShortVersionString"] as? String ?? "")
        made = (client, phone)
        lock.unlock()

        phone.post { client.restore() }
        onMain {
            phone.readDevice()
            let center = NotificationCenter.default
            center.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { _ in onMain { leave(client, phone) } }
            center.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main) { _ in
                onMain { phone.readDevice() }
                phone.post { client.inFront(true) }
            }
        }
        if errors {
            catchExceptions()
            if #available(iOS 14.0, *) {
                let reader = CrashReader { crash in phone.post { client.reportCrash(crash) } }
                crashReader = reader // MetricKit doesn't keep it
                MXMetricManager.shared.add(reader)
            }
        }
    }

    /// For Objective-C, which has no default values.
    @objc(startWithSiteId:endpoint:)
    public static func start(siteId: String, endpoint: String) {
        start(siteId: siteId, endpoint: endpoint, appId: nil)
    }

    /// A screen opened. In SwiftUI, use `.siteGooseScreen("Cart")`.
    @objc public static func screen(_ name: String) { run { $0.screen(name, title: nil) } }

    public static func screen(_ name: String, title: String?) { run { $0.screen(name, title: title) } }

    public static func track(
        _ name: String, label: String? = nil, value: Any? = nil, variant: String? = nil,
        amount: Double? = nil, currency: String? = nil, properties: [String: Any]? = nil
    ) {
        send(name, ["label": label, "value": value, "variant": variant, "amount": amount, "currency": currency, "properties": properties])
    }

    @objc(track:properties:)
    public static func track(_ name: String, objcProperties properties: [String: Any]?) {
        send(name, ["properties": properties])
    }

    /// An order. `orderId` is your own order number, so the same order sent
    /// twice counts once. An item has a name or sku, and a quantity and price.
    public static func purchase(
        orderId: String? = nil, amount: Double, currency: String, coupon: String? = nil, subtotal: Double? = nil, discount: Double? = nil,
        shipping: Double? = nil, tax: Double? = nil, items: [[String: Any]]? = nil, properties: [String: Any]? = nil
    ) {
        send("purchase", [
            "transaction_id": orderId, "amount": amount, "currency": currency, "coupon": coupon, "subtotal": subtotal,
            "discount": discount, "shipping": shipping, "tax": tax, "items": items, "properties": properties,
        ])
    }

    @objc(purchaseWithOrderId:amount:currency:items:)
    public static func purchase(objcOrderId orderId: String?, amount: Double, currency: String, items: [[String: Any]]?) {
        purchase(orderId: orderId, amount: amount, currency: currency, items: items)
    }

    /// Your own ID for the signed-in person, never an email. Works after `setConsent(true)`.
    @objc(identify:traits:)
    public static func identify(_ userId: String, traits: [String: Any]? = nil) { run { $0.identify(userId, traits) } }

    /// An error your code caught.
    @objc public static func captureError(_ error: Error) {
        let stack = Thread.callStackSymbols.dropFirst().joined(separator: "\n")
        let details = error as NSError
        // A Swift error says more as text ("notFound(id: 4)") than its generated description does.
        let plain = !(error is LocalizedError) && details.userInfo.isEmpty
        let message = plain ? String(describing: error) : error.localizedDescription
        let type = plain || error is LocalizedError ? String(describing: Swift.type(of: error)) : "\(details.domain) \(details.code)"
        run { $0.captureError(type: type, message: message, stack: stack, kind: "handled") }
    }

    /// A link the app was opened with: its utm_ tags become the visit's
    /// campaign. Call it from `onOpenURL`, or your scene delegate.
    @objc public static func openedFrom(_ link: URL) { run { $0.openedFrom(link) } }

    /// The person's answer to your consent question. After a yes, returning
    /// people are recognised, `identify` works, and events that couldn't be sent
    /// are kept on the phone. A no removes everything stored.
    @objc public static func setConsent(_ agreed: Bool) { run { $0.setConsent(agreed) } }

    /// False: count and send nothing. Remember the choice in your app and call this on each start.
    @objc public static func setEnabled(_ on: Bool) { run { $0.setEnabled(on) } }

    /// Send what is waiting now.
    @objc public static func flush() { run { $0.flush() } }

    private static func run(_ work: @escaping (Client) -> Void) {
        guard let (client, phone) = current else { return }
        phone.post { work(client) }
    }

    private static func send(_ name: String, _ details: [String: Any?]) {
        let given = details.compactMapValues { $0 }
        run { $0.track(name, given) }
    }

    private static func onMain(_ work: @escaping @MainActor () -> Void) {
        if Thread.isMainThread { MainActor.assumeIsolated(work) } else { DispatchQueue.main.async { MainActor.assumeIsolated(work) } }
    }

    // iOS stops an app moments after it leaves the screen: this asks for the
    // time to send what is waiting.
    @MainActor private static func leave(_ client: Client, _ phone: ApplePhone) {
        var task = UIBackgroundTaskIdentifier.invalid
        let end = {
            onMain {
                if task != .invalid { UIApplication.shared.endBackgroundTask(task) }
                task = .invalid
            }
        }
        task = UIApplication.shared.beginBackgroundTask(withName: "sitegoose", expirationHandler: end)
        phone.post { client.inFront(false, done: end) }
    }

    private static var crashReader: NSObject?

    // Objective-C exceptions, which most of Apple's own classes raise. A Swift
    // trap (a forced nil, an index out of range) stops the app without passing
    // here: CrashReader gets those.
    private static var previousHandler: (@convention(c) (NSException) -> Void)?
    private static func catchExceptions() {
        previousHandler = NSGetUncaughtExceptionHandler()
        NSSetUncaughtExceptionHandler { exception in
            SiteGoose.crashed(exception)
            SiteGoose.previousHandler?(exception)
        }
    }

    // The app closes when this returns, so the report gets two seconds to leave
    // first. After consent it is on the phone as well, and goes with the next
    // start if it didn't.
    private static func crashed(_ exception: NSException) {
        let sent = DispatchSemaphore(value: 0)
        let stack = exception.callStackSymbols.joined(separator: "\n")
        run { client in
            client.captureError(type: exception.name.rawValue, message: exception.reason ?? "", stack: stack, kind: "error")
            client.keepNow()
            client.flush { sent.signal() }
        }
        _ = sent.wait(timeout: .now() + 2)
    }

    private static var isDebugBuild: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }
}

/// Apple's own report of a crash, handed over on the app's next start (iOS 15;
/// within a day on iOS 14). Real iPhones only: the simulator has none.
@available(iOS 14.0, *)
private final class CrashReader: NSObject, MXMetricManagerSubscriber {
    private let found: (CrashReport) -> Void

    init(_ found: @escaping (CrashReport) -> Void) { self.found = found }

    func didReceive(_ payloads: [MXMetricPayload]) {}

    func didReceive(_ payloads: [MXDiagnosticPayload]) {
        let app = Bundle.main.infoDictionary?["CFBundleExecutable"] as? String ?? ""
        for crash in payloads.flatMap({ $0.crashDiagnostics ?? [] }) {
            if let report = CrashReport(crash.jsonRepresentation(), app: app, skipAborts: true) { found(report) }
        }
    }
}

@available(iOS 13.0, *)
public extension View {
    /// Counts a screen each time this view appears.
    func siteGooseScreen(_ name: String, title: String? = nil) -> some View {
        onAppear { SiteGoose.screen(name, title: title) }
    }
}

/// The real phone: its own queue, network and preferences.
final class ApplePhone: Phone {
    private let queue = DispatchQueue(label: "com.sitegoose", qos: .utility)
    private let debug: Bool
    private var details: JSON = [:]
    private lazy var network: URLSession = {
        // Nothing of it is kept on the phone: no cookies, no cache.
        let settings = URLSessionConfiguration.ephemeral
        settings.timeoutIntervalForRequest = 20
        settings.httpCookieStorage = nil
        settings.urlCache = nil
        return URLSession(configuration: settings)
    }()

    init(debug: Bool) { self.debug = debug }

    /// On the main thread, where UIKit may be asked.
    @MainActor func readDevice() {
        let screen = UIScreen.main.bounds.size
        let tablet = UIDevice.current.userInterfaceIdiom == .pad
        let read: JSON = [
            "os_version": UIDevice.current.systemVersion, "model": UIDevice.current.model,
            "width": Int(screen.width.rounded()), "height": Int(screen.height.rounded()),
            "language": Locale.preferredLanguages.first ?? "", "tablet": tablet,
        ]
        post { self.details = read }
    }

    func now() -> Date { Date() }
    func device() -> JSON { details }
    func post(_ work: @escaping () -> Void) { queue.async(execute: work) }

    func later(_ seconds: TimeInterval, _ work: @escaping () -> Void) -> () -> Void {
        let item = DispatchWorkItem(block: work)
        queue.asyncAfter(deadline: .now() + seconds, execute: item)
        return { item.cancel() }
    }

    func send(_ url: URL, _ body: Data, _ reply: @escaping (Int, TimeInterval) -> Void) {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        network.dataTask(with: request) { [queue] _, response, _ in
            let answer = response as? HTTPURLResponse
            let wait = answer?.value(forHTTPHeaderField: "Retry-After").flatMap(TimeInterval.init) ?? 0
            queue.async { reply(answer?.statusCode ?? 0, wait) }
        }.resume()
    }

    func read(_ key: String) -> Any? { UserDefaults.standard.object(forKey: key) }

    func write(_ key: String, _ value: Any?) {
        if let value = value { UserDefaults.standard.set(value, forKey: key) } else { UserDefaults.standard.removeObject(forKey: key) }
    }

    func log(_ text: String) { if debug { NSLog("[sitegoose] %@", text) } }
}
#endif
