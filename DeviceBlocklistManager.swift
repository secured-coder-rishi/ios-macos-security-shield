// DeviceBlocklistManager.swift
// Encrypted device blocklist using Keychain - iOS/macOS
// Per help.txt Section 2.2 - Keychain access control with kSecAttrAccessGroup
import Foundation
import Security

enum DeviceBlocklistManager {
    private static let service = "com.appsecurity.blocklist"
    private static let account = "blocked_devices"
    private static let accessGroup = "YOUR_TEAM_ID.com.appsecurity.blocklist"

    static func hashIdentifier(_ input: String) -> String {
        let salt = "app_security_identifier_v2"
        let combined = salt + input
        let hash = SHA256.hash(data: Data(combined.utf8))
        return hash.compactMap { String(format: "%02x", $0) }.joined()
    }

    static func isBlocked(identifier: String) -> Bool {
        let hash = hashIdentifier(identifier)
        let stored = loadFromKeychain() ?? ""
        return stored.contains(hash)
    }

    static func block(identifier: String, reason: String = "JAILBREAK_DETECTED") {
        let hash = hashIdentifier(identifier)
        var stored = loadFromKeychain() ?? ""
        if !stored.contains(hash) {
            stored = stored.isEmpty ? hash : stored + "," + hash
        }
        saveToKeychain(value: stored)
        saveReason(hash: hash, reason: reason)
    }

    static func unblock(identifier: String) {
        let hash = hashIdentifier(identifier)
        var stored = loadFromKeychain() ?? ""
        let parts = stored.components(separatedBy: ",").filter { $0 != hash && !$0.isEmpty }
        stored = parts.joined(separator: ",")
        saveToKeychain(value: stored)
        removeReason(hash: hash)
    }

    static func getBlockedReason(identifier: String) -> String? {
        let hash = hashIdentifier(identifier)
        return loadReason(hash: hash)
    }

    static func getBlockedCount() -> Int {
        let stored = loadFromKeychain() ?? ""
        return stored.components(separatedBy: ",").filter { !$0.isEmpty }.count
    }

    static func clearAll() {
        deleteFromKeychain()
    }

    // MARK: - Keychain helpers

    private static var keychainQuery: [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: accessGroup
        ]
    }

    private static func reasonKeychainQuery(hash: String) -> [String: Any] {
        let key = "reason_\(hash)"
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecAttrAccessGroup as String: accessGroup
        ]
    }

    private static func loadFromKeychain() -> String? {
        var query = keychainQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            return String(data: data, encoding: .utf8)
        }
        return nil
    }

    private static func saveToKeychain(value: String) {
        guard let data = value.data(using: .utf8) else { return }

        let query = keychainQuery
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            SecItemAdd(addQuery as CFDictionary, nil)
        }
    }

    private static func deleteFromKeychain() {
        SecItemDelete(keychainQuery as CFDictionary)
    }

    private static func saveReason(hash: String, reason: String) {
        let key = "reason_\(hash)"
        let query = reasonKeychainQuery(hash: hash)
        let attributes: [String: Any] = [
            kSecValueData as String: reason.data(using: .utf8) ?? Data(),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = reason.data(using: .utf8) ?? Data()
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            SecItemAdd(addQuery as CFDictionary, nil)
        }
    }

    private static func loadReason(hash: String) -> String? {
        var query = reasonKeychainQuery(hash: hash)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            return String(data: data, encoding: .utf8)
        }
        return nil
    }

    private static func removeReason(hash: String) {
        let query = reasonKeychainQuery(hash: hash)
        SecItemDelete(query as CFDictionary)
    }
}
