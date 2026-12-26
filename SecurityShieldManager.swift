import Foundation

enum SecurityShieldManager {
    private static var initialized = false

    static func init() {
        guard !initialized else { return }
        initialized = true
    }

    static func isCompromised() -> Bool {
        let jailbreak = JailbreakDetector.isJailbroken()
        let sipDisabled = !SIPDetector.isSIPEnabled()
        let gatekeeperBypassed = GatekeeperDetector.isCompromised()
        let debugger = AntiDebugSwift.isDebuggerAttached()
        let dyldInjected = DyldInjectionDetector.isInjected()
        let codeSigned = CodeSigningIntegrity.isCodeSigned()
        let kernel = KernelLevelDetector.check().isCompromised

        return jailbreak || sipDisabled || gatekeeperBypassed ||
            debugger || dyldInjected || !codeSigned || kernel
    }

    static func blockIfCompromised() -> Bool {
        return isCompromised()
    }

    static func assessDevice() -> SecurityAssessment {
        var assessment = SecurityAssessment()

        let jailbreak = JailbreakDetector.isJailbroken()
        let sipDisabled = !SIPDetector.isSIPEnabled()
        let gatekeeperBypassed = GatekeeperDetector.isCompromised()
        let debugger = AntiDebugSwift.isDebuggerAttached()
        let dyldInjected = DyldInjectionDetector.isInjected()
        let codeSigned = CodeSigningIntegrity.isCodeSigned()
        let kernelResult = KernelLevelDetector.check()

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
        if dyldInjected {
            score += 40
            reasons.append("DYLD_INJECTION_DETECTED")
        }
        if !codeSigned {
            score += 50
            reasons.append("CODE_SIGNATURE_INVALID")
        }
        if kernelResult.isCompromised {
            score += 60
            reasons.append(contentsOf: kernelResult.reasons)
        }

        assessment.riskScore = min(score, 100)
        assessment.isSuspicious = assessment.riskScore >= 30
        assessment.reasons = reasons
        assessment.deviceFingerprint = buildDeviceFingerprint()
        assessment.isJailbroken = jailbreak
        assessment.isSIPDisabled = sipDisabled
        assessment.isGatekeeperBypassed = gatekeeperBypassed
        assessment.isDebuggerAttached = debugger
        assessment.isDyldInjected = dyldInjected
        assessment.isCodeSigned = codeSigned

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
