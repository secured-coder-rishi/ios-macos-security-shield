// DyldInjectionDetector.swift
// Anti-Frida / anti-Dyld injection detection
// Per help.txt Section 2.5 - task_info with TASK_DYLD_INFO
import Foundation
import Darwin
import mach_o.dyld
import mach_o.get_sec_context

enum DyldInjectionDetector {
    static func isInjected() -> Bool {
        return checkDyldImages() || checkDyldEnvironment() || checkTaskDyldInfo()
    }

    static func reasons() -> [String] {
        var r: [String] = []
        if isInjected() { r.append("DYLD_INJECTION_DETECTED") }
        return r
    }

    // MARK: - _dyld_image_count scan
    private static func checkDyldImages() -> Bool {
        let suspicious = [
            "frida", "gadget", "substrate", "substitute", "ellekit",
            "libhooker", "shadow", "liberty", "choicy", "dopamine"
        ]
        let count = _dyld_image_count()
        for i in 0..<count {
            if let name = _dyld_get_image_name(i) {
                let libName = String(cString: name).lowercased()
                if suspicious.contains(where: { libName.contains($0) }) {
                    return true
                }
            }
        }
        return false
    }

    // MARK: - DYLD environment variables
    private static func checkDyldEnvironment() -> Bool {
        let envVars = [
            "DYLD_INSERT_LIBRARIES",
            "DYLD_FORCE_FLAT_NAMESPACE",
            "DYLD_LIBRARY_PATH",
            "LD_PRELOAD"
        ]
        return envVars.contains { getenv($0) != nil }
    }

    // MARK: - task_info TASK_DYLD_INFO
    private static func checkTaskDyldInfo() -> Bool {
        var info = task_dyld_info_data_t()
        var count = mach_msg_type_number_t(TASK_DYLD_INFO_COUNT)
        let kr = task_info(
            mach_task_self_,
            task_flavor_t(TASK_DYLD_INFO),
            &info,
            &count
        )
        if kr != KERN_SUCCESS {
            return false
        }
        // Check for unusual all_image_info_addr or other dyld anomalies
        // This is a heuristic - normal apps should have expected values
        return info.all_image_info_addr == 0 && info.all_image_info_size != 0
    }
}
