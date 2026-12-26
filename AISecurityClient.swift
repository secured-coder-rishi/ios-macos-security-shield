// AISecurityClient.swift
// Encrypted AI API Client - iOS/macOS
import Foundation
import CryptoKit

enum AISecurityClient {
    static var isEnabled: Bool = true

    static func getAIEndpoint() -> String {
        let fragments: [UInt8] = [
            0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f,
            0x61, 0x69, 0x2e, 0x79, 0x6f, 0x75, 0x72, 0x2d,
            0x62, 0x61, 0x6e, 0x6b, 0x2e, 0x63, 0x6f, 0x6d,
            0x2f, 0x76, 0x31, 0x2f, 0x61, 0x69, 0x2f, 0x76,
            0x65, 0x72, 0x69, 0x66, 0x79
        ]
        let key: [UInt8] = [0x5a, 0x3f, 0x9c, 0x21, 0x7e, 0xb4, 0x1d, 0x68]

        var chars: [Character] = []
        for i in fragments.indices {
            let keyByte = key[i % key.count]
            let rotated = ((keyByte << (i % 4)) | (keyByte >> (8 - (i % 4)))) & 0xFF
            chars.append(Character(UnicodeScalar(Int(fragments[i] ^ rotated))))
        }
        return String(chars)
    }

    static func deriveSessionKey() -> SymmetricKey {
        var sources: [String] = []
        sources.append(ProcessInfo.processInfo.operatingSystemVersionString)
        sources.append(Host.current().localizedName ?? "")
        sources.append(UUID().uuidString)

        let raw = sources.joined(separator: "|")
        let keyData = SHA256.hash(data: Data(raw.utf8))
        return SymmetricKey(data: keyData)
    }

    static func encryptPayload(_ payload: String, key: SymmetricKey) -> String? {
        guard let payloadData = payload.data(using: .utf8) else { return nil }
        let iv = AES.GCM.Nonce()
        do {
            let sealed = try AES.GCM.seal(payloadData, using: key, nonce: iv)
            var combined = Data(sealed.nonce.rawValue)
            combined.append(sealed.ciphertext)
            combined.append(sealed.tag)
            return combined.base64EncodedString()
        } catch {
            return nil
        }
    }

    static func decryptResponse(_ encryptedBase64: String, key: SymmetricKey) -> String? {
        guard let combined = Data(base64Encoded: encryptedBase64) else { return nil }
        guard combined.count > 12 + 16 else { return nil }

        let nonceData = combined[0..<12]
        let ciphertext = combined[12..<(combined.count - 16)]
        let tag = combined[(combined.count - 16)..<combined.count]

        guard let nonce = AES.GCM.Nonce(rawValue: nonceData) else { return nil }
        do {
            let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            let decrypted = try AES.GCM.open(sealedBox, using: key)
            return String(data: decrypted, encoding: .utf8)
        } catch {
            return nil
        }
    }

    static func buildEncryptedRequest(
        deviceFingerprint: String,
        riskScore: Int,
        reasons: [String],
        isJailbroken: Bool,
        isSIPDisabled: Bool,
        isGatekeeperBypassed: Bool
    ) -> String? {
        let key = deriveSessionKey()
        let timestamp = Date().timeIntervalSince1970
        let nonce = UUID().uuidString

        let reasonsJSON = reasons.map { "\"\($0)\"" }.joined(separator: ",")

        let request = """
        {"nonce":"\(nonce)","timestamp":\(timestamp),"deviceFingerprint":"\(deviceFingerprint)","riskScore":\(riskScore),"reasons":[\(reasonsJSON)],"isJailbroken":\(isJailbroken),"isSIPDisabled":\(isSIPDisabled),"isGatekeeperBypassed":\(isGatekeeperBypassed),"apiVersion":"v1"}
        """

        return encryptPayload(request, key: key)
    }

    static func parseAIVerdict(_ encryptedResponse: String) -> [String: Any]? {
        let key = deriveSessionKey()
        guard let decrypted = decryptResponse(encryptedResponse, key: key) else { return nil }
        guard let data = decrypted.data(using: .utf8) else { return nil }
        do {
            if let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                return json
            }
        } catch {
            return nil
        }
        return nil
    }
}
