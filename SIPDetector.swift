// SIPDetector.swift
// macOS System Integrity Protection and Gatekeeper Detection
import Foundation

enum SIPDetector {
    static func isSIPEnabled() -> Bool {
        let output = runCommand("/usr/bin/csrutil", arguments: ["status"])
        return output.contains("enabled")
    }

    static func sipStatus() -> String {
        return runCommand("/usr/bin/csrutil", arguments: ["status"])
    }

    static func isCompromised() -> Bool {
        return !isSIPEnabled()
    }

    static func reasons() -> [String] {
        var r: [String] = []
        if !isSIPEnabled() { r.append("SIP_DISABLED") }
        return r
    }

    private static func runCommand(_ path: String, arguments: [String]) -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        do {
            try process.run()
            process.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return String(data: data, encoding: .utf8) ?? ""
        } catch {
            return ""
        }
    }
}
