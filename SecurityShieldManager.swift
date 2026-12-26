// SecurityShieldManager.swift
// Main orchestrator - iOS/macOS Fully Strict Security Shield
import Foundation

enum SecurityShieldManager {
    private static var initialized = false

    static func init() {
        guard !initialized else { return }
        initialized = true
    }

    static func isCompromised() -> Bool {
        let jailbreak = JailbreakDetector.isJailbroken()
        let sip = !SIPDetector.isSIPEnabled()
        let gatekeeper = GatekeeperDetector.isCompromised()
        return jailbreak || sip || gatekeeper
    }

    static func blockIfCompromised() -> Bool {
        return isCompromised()
    }

    static func assessDevice() -> SecurityAssessment {
        var assessment = SecurityAssessment()

        let jailbreak = JailbreakDetector.isJailbroken()
        let sipDisabled = !SIPDetector.isSIPEnabled()
        let gatekeeperBypassed = GatekeeperDetector.isCompromised()
        let debugger = JailbreakDetector.checkDebuggerAttached()

        var score = 0
        var reasons: [String] = []

        if jailbreak {
            score += 50
            reasons.append(contentsOf: JailbreakDetector.reasons())
        }
        if sipDisabled {
            score += 40
            reasons.append(contentsOf: SIPDetector.reasons())
        }
        if gatekeeperBypassed {
            score += 35
            reasons.append(contentsOf: GatekeeperDetector.reasons())
        }
        if debugger {
            score += 45
            reasons.append("DEBUGGER_ATTACHED")
        }

        assessment.riskScore = min(score, 100)
        assessment.isSuspicious = assessment.riskScore >= 40
        assessment.reasons = reasons
        assessment.deviceFingerprint = buildDeviceFingerprint()
        assessment.isJailbroken = jailbreak
        assessment.isSIPDisabled = sipDisabled
        assessment.isGatekeeperBypassed = gatekeeperBypassed
        assessment.isDebuggerAttached = debugger

        return assessment
    }

    static func trackAction(
        riskScore: Int,
        reasons: [String],
        isJailbroken: Bool,
        isSIPDisabled: Bool,
        isGatekeeperBypassed: Bool,
        isDebuggerAttached: Bool,
        aiVerdict: String = "ALLOW",
        aiRiskAdjustment: Int = 0
    ) -> SecurityAssessment {
        var assessment = SecurityAssessment()
        assessment.riskScore = riskScore
        assessment.isSuspicious = riskScore >= 40
        assessment.reasons = reasons
        assessment.deviceFingerprint = buildDeviceFingerprint()
        assessment.isJailbroken = isJailbroken
        assessment.isSIPDisabled = isSIPDisabled
        assessment.isGatekeeperBypassed = isGatekeeperBypassed
        assessment.isDebuggerAttached = isDebuggerAttached
        assessment.aiVerdict = aiVerdict
        assessment.aiRiskAdjustment = aiRiskAdjustment

        return assessment
    }

    static func buildDeviceFingerprint() -> String {
        var parts: [String] = []
        parts.append(ProcessInfo.processInfo.operatingSystemVersionString)
        parts.append(Host.current().localizedName ?? "")
        parts.append(UIDevice.current.identifierForVendor?.uuidString ?? "")
        parts.append(Bundle.main.bundleIdentifier ?? "")
        let raw = parts.joined(separator: "|")
        let hash = SHA256.hash(data: Data(raw.utf8))
        return hash.compactMap { String(format: "%02x", $0) }.joined()
    }

    static func shutdown() {
        initialized = false
    }
}
