// CodeSigningIntegrity.swift
// macOS/iOS runtime code signature verification
// Per help.txt Section 2.3 - Code Signing & Runtime Integrity
import Foundation
import Security

enum CodeSigningIntegrity {
    static func isCodeSigned() -> Bool {
        return checkCodeSigning()
    }

    static func isValid() -> Bool {
        return isCodeSigned()
    }

    static func reasons() -> [String] {
        var r: [String] = []
        if !isCodeSigned() { r.append("CODE_SIGNATURE_INVALID") }
        return r
    }

    private static func checkCodeSigning() -> Bool {
        // Use SecStaticCodeCheckValidityWithOptions to verify the main bundle
        // code signature at runtime. If invalid, the app has been repacked.
        guard let url = Bundle.main.bundleURL as CFURL? else { return false }

        var code: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(
            url,
            [],
            &code
        )
        if createStatus != errSecSuccess {
            return false
        }

        guard let secCode = code else { return false }

        var validity: SecCSFlags = []
        let checkStatus = SecStaticCodeCheckValidityWithOptions(
            secCode,
            [],
            &validity
        )
        return checkStatus == errSecSuccess
    }
}
