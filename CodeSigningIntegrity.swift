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
