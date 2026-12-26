// DetectionResult.swift
// Detection result types - iOS/macOS
import Foundation

struct SecurityAssessment {
    var riskScore: Int = 0
    var isSuspicious: Bool = false
    var reasons: [String] = []
    var deviceFingerprint: String = ""
    var isJailbroken: Bool = false
    var isSIPDisabled: Bool = false
    var isGatekeeperBypassed: Bool = false
    var isDebuggerAttached: Bool = false
    var isDyldInjected: Bool = false
    var isCodeSigned: Bool = true
    var isDeviceBlocked: Bool = false
    var aiVerdict: String = "ALLOW"
    var aiRiskAdjustment: Int = 0
}

struct SecurityEvent {
    let eventId: String
    let timestamp: String
    let deviceFingerprint: String
    let riskScore: Int
    let isSuspicious: Bool
    let reasons: [String]
    let isJailbroken: Bool
    let isSIPDisabled: Bool
    let isGatekeeperBypassed: Bool
    let isDebuggerAttached: Bool
    let isDyldInjected: Bool
    let isCodeSigned: Bool
    let isDeviceBlocked: Bool
    let aiVerdict: String
    let aiRiskAdjustment: Int
}
