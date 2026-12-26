// InfoFileModifier.swift
// Secure detection event recording - iOS/macOS
import Foundation

enum InfoFileModifier {
    private static let fileName = "a9f3b2c1.dat"
    private static let marker = "APP_SEC_V1"

    private static func fileURL() -> URL? {
        guard let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else { return nil }
        return dir.appendingPathComponent(fileName)
    }

    static func recordDetection(identifier: String?, reasons: [String], riskScore: Int) {
        guard let fileURL = fileURL() else { return }
        do {
            let timestamp = Date().timeIntervalSince1970
            let idHash = identifier.map { DeviceBlocklistManager.hashIdentifier($0) } ?? "unknown"
            let reasonsStr = reasons.joined(separator: "|")
            let record = "\(marker)|\(timestamp)|\(idHash)|\(riskScore)|\(reasonsStr)\n"

            if FileManager.default.fileExists(atPath: fileURL.path) {
                let handle = try FileHandle(forWritingTo: fileURL)
                handle.seekToEndOfFile()
                handle.write(record.data(using: .utf8) ?? Data())
                handle.closeFile()
            } else {
                try record.write(to: fileURL, atomically: true, encoding: .utf8)
            }
            writeSummaryMarker(timestamp: timestamp, idHash: idHash, riskScore: riskScore, reasons: reasonsStr)
        } catch {
            // Silent failure
        }
    }

    static func clearDetection(identifier: String?) {
        guard let fileURL = fileURL() else { return }
        try? FileManager.default.removeItem(at: fileURL)
        let markerURL = fileURL?.deletingLastPathComponent().appendingPathComponent("security_marker.bin")
        try? FileManager.default.removeItem(at: markerURL!)
    }

    static func hasPreviousDetection(identifier: String?) -> Bool {
        guard let fileURL = fileURL(), FileManager.default.fileExists(atPath: fileURL.path) else { return false }
        let idHash = identifier.map { DeviceBlocklistManager.hashIdentifier($0) } ?? "unknown"
        do {
            let content = try String(contentsOf: fileURL)
            return content.contains(idHash)
        } catch {
            return false
        }
    }

    static func getDetectionCount() -> Int {
        guard let fileURL = fileURL(), FileManager.default.fileExists(atPath: fileURL.path) else { return 0 }
        do {
            let content = try String(contentsOf: fileURL)
            return content.components(separatedBy: "\n").filter { $0.hasPrefix(marker) }.count
        } catch {
            return 0
        }
    }

    private static func writeSummaryMarker(timestamp: TimeInterval, idHash: String, riskScore: Int, reasons: String) {
        guard let dir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first else { return }
        let markerURL = dir.appendingPathComponent("security_marker.bin")
        do {
            let integrityInput = "\(marker)|\(timestamp)|\(idHash)|\(riskScore)|\(reasons)|app_security_v1"
            let hash = SHA256.hash(data: Data(integrityInput.utf8))
            let hashHex = hash.compactMap { String(format: "%02x", $0) }.joined()
            let content = "\(marker)|\(timestamp)|\(hashHex)"
            try content.write(to: markerURL, atomically: true, encoding: .utf8)
        } catch {
            // Silent failure
        }
    }
}
