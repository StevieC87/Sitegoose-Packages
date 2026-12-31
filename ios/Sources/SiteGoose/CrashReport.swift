// One of Apple's crash reports (MetricKit's MXCrashDiagnostic), read from its
// JSON so it can be tested on Linux. It names the binary and the offset in it,
// not the function: `atos` with the build's dSYM turns that into a line.
import Foundation

struct CrashReport {
    let type: String
    let message: String
    let stack: String
    let file: String
    let place: String

    private static let signals = [4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 9: "SIGKILL", 10: "SIGBUS", 11: "SIGSEGV"]
    private static let framesMax = 60

    /// nil when there is nothing in it to report. app: the name of the app's
    /// own binary. skipAborts: exceptions are reported as they happen, and
    /// Apple reports each again as an abort.
    init?(_ data: Data, app: String, skipAborts: Bool) {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? JSON else { return nil }
        let details = json["diagnosticMetaData"] as? JSON ?? [:]
        let signal = (details["signal"] as? NSNumber)?.intValue ?? 0
        if skipAborts && signal == 6 { return nil }

        let stacks = (json["callStackTree"] as? JSON)?["callStacks"] as? [JSON] ?? []
        let crashed = stacks.first { ($0["threadAttributed"] as? Bool) == true } ?? stacks.first
        // Each frame holds the one that called it.
        var frames: [(binary: String, offset: String)] = []
        var next = (crashed?["callStackRootFrames"] as? [JSON])?.first
        while let frame = next, frames.count < CrashReport.framesMax {
            let offset = (frame["offsetIntoBinaryTextSegment"] as? NSNumber)?.uint64Value ?? 0
            frames.append((frame["binaryName"] as? String ?? "?", "0x" + String(offset, radix: 16)))
            next = (frame["subFrames"] as? [JSON])?.first
        }
        if signal == 0 && frames.isEmpty { return nil }

        // Xcode's debug builds keep the code in "<app>.debug.dylib".
        let own = frames.first { $0.binary == app || $0.binary == app + ".debug.dylib" } ?? frames.first
        type = CrashReport.signals[signal] ?? "Crash"
        file = own?.binary ?? ""
        place = own?.offset ?? ""
        message = "The app crashed" + (own.map { " in \($0.binary) at \($0.offset)" } ?? "")
        let about = [
            (details["appVersion"] as? String).map { "App version \($0)" + ((details["appBuildVersion"] as? String).map { " (\($0))" } ?? "") },
            details["osVersion"] as? String,
            details["terminationReason"] as? String,
        ].compactMap { $0 }
        stack = (about + frames.enumerated().map { "\($0.offset)  \($0.element.binary) + \($0.element.offset)" }).joined(separator: "\n")
    }
}
