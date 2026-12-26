import Foundation

enum KernelLevelDetector {
    static func check() -> KernelCheckResult {
        var result = KernelCheckResult()

        checkAMFI(&result)
        checkKernelExtensions(&result)
        checkSystemExtensions(&result)
        checkBootArgs(&result)
        checkSandbox(&result)

        return result
    }

    private static func checkAMFI(_ result: inout KernelCheckResult) {

        let output = runCommand("/usr/bin/csrutil", arguments: ["status"])
        let lower = output.lowercased()
        if lower.contains("disabled") || lower.contains("unavailable") {
            result.isCompromised = true
            result.reasons.add("AMFI_OR_SIP_DISABLED")
            result.details["csrutil"] = output
        }
    }

    private static func checkKernelExtensions(_ result: inout KernelCheckResult) {

        let output = runCommand("/usr/bin/kextstat", arguments: [])
        let lower = output.lowercased()
        let suspicious = [
            "kernelsu", "ksu", "apatch", "susfs", "frida", "substrate",
            "magisk", "zygisk", "hide", "rootkit", "cloak"
        ]
        for ext in suspicious {
            if lower.contains(ext) {
                result.isCompromised = true
                result.reasons.add("KEXT:$ext")
                result.details["kext"] = ext
            }
        }
    }

    private static func checkSystemExtensions(_ result: inout KernelCheckResult) {

        let output = runCommand("/usr/bin/systemextensionsctl", arguments: ["list"])
        let lower = output.lowercased()
        let suspicious = [
            "kernelsu", "ksu", "apatch", "susfs", "frida", "substrate",
            "magisk", "zygisk", "hide", "rootkit", "cloak"
        ]
        for ext in suspicious {
            if lower.contains(ext) {
                result.isCompromised = true
                result.reasons.add("SYSTEM_EXTENSION:$ext")
                result.details["system_extension"] = ext
            }
        }
    }

    private static func checkBootArgs(_ result: inout KernelCheckResult) {

        let output = runCommand("/usr/sbin/nvram", arguments: ["boot-args"])
        let lower = output.lowercased()
        let suspicious = [
            "amfi_get_out_of_my_way", "debug=0x100", "keepsyms=1",
            "csr_enforcement_disable", "amfi=0"
        ]
        for flag in suspicious {
            if lower.contains(flag) {
                result.isCompromised = true
                result.reasons.add("BOOT_ARGS:$flag")
                result.details["boot_arg"] = flag
            }
        }
    }

    private static func checkSandbox(_ result: inout KernelCheckResult) {

        let testPath = "/private/jailbreak_test_\(UUID().uuidString)"
        do {
            try "test".write(toFile: testPath, atomically: true, encoding: .utf8)
            try? FileManager.default.removeItem(atPath: testPath)
            result.isCompromised = true
            result.reasons.add("SANDBOX_ESCAPE")
            result.details["sandbox"] = "escaped"
        } catch {

        }
    }

    private static func runCommand(_ path: String, arguments: [String]) -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments

        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe

        do {
            try process.run()
            process.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return String(data: data, encoding: .utf8) ?? ""
        } catch {
            return ""
        }
    }
}

struct KernelCheckResult {
    var isCompromised: Bool = false
    var reasons: [String] = []
    var details: [String: String] = [:]
}
