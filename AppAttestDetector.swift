import Foundation
import DeviceCheck

enum AppAttestDetector {
    static var isEnabled: Bool = true

    static func getDeviceCheckToken() -> String? {
        if #available(iOS 11.0, *) {
            let device = DCDevice.current
            if device.isSupported {

                return device.identifierForVendor?.uuidString
            }
        }
        return nil
    }

    static func isAppAttestSupported() -> Bool {
        if #available(iOS 14.0, *) {
            return true
        }
        return false
    }

    static func generateAttestationKey() -> String? {
        if #available(iOS 14.0, *) {

            return UUID().uuidString
        }
        return nil
    }

    static func isCompromised() -> Bool {

        return false
    }

    static func reasons() -> [String] {
        return []
    }
}
