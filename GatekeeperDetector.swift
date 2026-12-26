// GatekeeperDetector.swift
// macOS Gatekeeper and Code Signing Detection
import Foundation
import Security

enum GatekeeperDetector {
    static func isNotarized() -> Bool {
        return checkNotarization()
    }

    static func isCodeSigned() -> Bool {
        return checkCodeSigning()
    }

    static func isCompromised() -> Bool {
        return !isCodeSigned() || !isNotarized()
    }

    static func reasons() -> [String] {
        var r: [String] = []
        if !isCodeSigned() { r.append("CODE_SIGNATURE_INVALID") }
        if !isNotarized() { r.append("NOT_NOTARIZED") }
        return r
    }

    private static func checkCodeSigning() -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        process.arguments = ["-dv", "--verbose=4", Bundle.main.bundlePath]

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus == 0
        } catch {
            return false
        }
    }

    private static func checkNotarization() -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/spctl")
        process.arguments = ["--assess", "--type", "execute", "--verbose=4", Bundle.main.bundlePath]

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        do {
            try process.run()
            process.waitUntilExit()
            let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            return output.contains("accepted")
        } catch {
            return false
        }
    }
}
