// JailbreakDetector.swift
// iOS Jailbreak Detection - Fully Strict
import Foundation
import UIKit

enum JailbreakDetector {
    static func isJailbroken() -> Bool {
        return checkRootfulFiles() ||
               checkRootlessFiles() ||
               checkSandboxEscape() ||
               checkEnvironmentVariables() ||
               checkDynamicLibraries() ||
               checkDebuggerAttached() ||
               checkSymlinks() ||
               checkURLSchemes()
    }

    static func reasons() -> [String] {
        var r: [String] = []
        if checkRootfulFiles() { r.append("JAILBREAK_FILES_ROOTFUL") }
        if checkRootlessFiles() { r.append("JAILBREAK_FILES_ROOTLESS") }
        if checkSandboxEscape() { r.append("SANDBOX_ESCAPE") }
        if checkEnvironmentVariables() { r.append("ENV_VARS_JAILBREAK") }
        if checkDynamicLibraries() { r.append("DYNAMIC_LIBRARIES_INJECTED") }
        if checkDebuggerAttached() { r.append("DEBUGGER_ATTACHED") }
        if checkSymlinks() { r.append("SUSPICIOUS_SYMLINKS") }
        if checkURLSchemes() { r.append("JAILBREAK_URL_SCHEMES") }
        return r
    }

    // MARK: - Rootful jailbreak files
    private static func checkRootfulFiles() -> Bool {
        let paths = [
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Applications/Installer.app",
            "/Applications/Undecimus.app",
            "/Applications/Taurine.app",
            "/Applications/Odyssey.app",
            "/Applications/Chimera.app",
            "/Applications/Electra.app",
            "/Applications/Pangu.app",
            "/Applications/Evasi0n.app",
            "/Applications/redsn0w.app",
            "/Applications/Absinthe.app",
            "/Applications/blackra1n.app",
            "/Applications/FakeCarrier.app",
            "/Applications/Icy.app",
            "/Applications/IntelliScreen.app",
            "/Applications/MxTube.app",
            "/Applications/RockApp.app",
            "/Applications/SBSettings.app",
            "/Applications/WinterBoard.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/Library/MobileSubstrate/DynamicLibraries/LiveClock.plist",
            "/Library/MobileSubstrate/DynamicLibraries/Veency.plist",
            "/bin/bash",
            "/bin/sh",
            "/etc/apt",
            "/etc/ssh/sshd_config",
            "/private/var/lib/apt",
            "/private/var/lib/cydia",
            "/private/var/mobile/Library/SBSettings/Themes",
            "/private/var/stash",
            "/private/var/tmp/cydia.log",
            "/usr/bin/sshd",
            "/usr/libexec/sftp-server",
            "/usr/libexec/ssh-keysign",
            "/usr/sbin/sshd",
            "/var/cache/apt",
            "/var/lib/apt",
            "/var/lib/cydia",
            "/usr/sbin/frida-server",
            "/usr/bin/cycript",
            "/usr/local/bin/cycript",
            "/usr/lib/libcycript.dylib",
            "/var/log/syslog"
        ]
        return paths.contains { FileManager.default.fileExists(atPath: $0) }
    }

    // MARK: - Rootless jailbreak files
    private static func checkRootlessFiles() -> Bool {
        let paths = [
            "/var/jb",
            "/var/jb/Applications/Cydia.app",
            "/var/jb/Applications/Sileo.app",
            "/var/jb/Applications/Zebra.app",
            "/var/jb/Library/MobileSubstrate",
            "/var/jb/usr/bin/ssh",
            "/var/jb/usr/sbin/sshd",
            "/var/binpack",
            "/var/binpack/usr/bin",
            "/var/binpack/sbin",
            "/private/var/jb",
            "/private/var/jb/Applications/Cydia.app",
            "/private/var/jb/Applications/Sileo.app",
            "/private/var/jb/Library/MobileSubstrate"
        ]
        return paths.contains { FileManager.default.fileExists(atPath: $0) }
    }

    // MARK: - Sandbox escape write test
    private static func checkSandboxEscape() -> Bool {
        let testPath = "/private/jailbreak_test_\(UUID().uuidString)"
        do {
            try "test".write(toFile: testPath, atomically: true, encoding: .utf8)
            try? FileManager.default.removeItem(atPath: testPath)
            return true
        } catch {
            return false
        }
    }

    // MARK: - Environment variables
    private static func checkEnvironmentVariables() -> Bool {
        let envVars = [
            "DYLD_INSERT_LIBRARIES",
            "LD_PRELOAD",
            "CYDIA_SUBSTRATE_VERSION",
            "SUBSTITUTE",
            "CYDIA",
            "TWEAKS",
            "HOOKS",
            "FRIDA",
            "MOBILE_SUBSTRATE",
            "BOOTSTRAPDIR",
            "INJECTED",
            "CYDIA_INJECTED",
            "_MSSafeMode",
            "_SafeMode",
            "JB_ROOT_PATH",
            "JB_SANDBOX_EXTENSIONS",
            "DYLD_FORCE_FLAT_NAMESPACE"
        ]
        return envVars.contains { getenv($0) != nil }
    }

    // MARK: - Dynamic libraries
    private static func checkDynamicLibraries() -> Bool {
        let libs = [
            "MobileSubstrate",
            "Substrate",
            "Substitute",
            "ElleKit",
            "libhooker",
            "FridaGadget",
            "frida",
            "Shadow",
            "Liberty",
            "Choicy",
            "Dopamine"
        ]
        guard let images = _dyld_image_count() as? Int else { return false }
        for i in 0..<images {
            if let name = _dyld_get_image_name(i) {
                let libName = String(cString: name).lowercased()
                if libs.contains(where: { libName.contains($0.lowercased()) }) {
                    return true
                }
            }
        }
        return false
    }

    // MARK: - Debugger attached
    private static func checkDebuggerAttached() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        if result == 0 {
            return (info.kp_proc.p_flag & P_TRACED) != 0
        }
        return false
    }

    // MARK: - Symlinks
    private static func checkSymlinks() -> Bool {
        let symlinks = [
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Applications/Undecimus.app",
            "/Applications/Taurine.app",
            "/Applications/Odyssey.app",
            "/Applications/Chimera.app",
            "/Applications/Electra.app",
            "/Applications/Filza.app",
            "/Applications/iFile.app",
            "/Applications/blackra1n.app",
            "/Applications/IntelliScreen.app",
            "/Applications/Veency.app",
            "/Library/MobileSubstrate",
            "/private/var/lib/apt",
            "/private/var/lib/cydia",
            "/var/lib/cydia",
            "/palera1n",
            "/usr/libexec/palera1n-loader"
        ]
        for path in symlinks {
            var statInfo = stat()
            if lstat(path, &statInfo) == 0 {
                if (statInfo.st_mode & S_IFMT) == S_IFLNK {
                    return true
                }
            }
        }
        return false
    }

    // MARK: - URL schemes
    private static func checkURLSchemes() -> Bool {
        let schemes = [
            "cydia://",
            "sileo://",
            "zbra://",
            "filza://",
            "undecimus-sileo://",
            "activator://",
            "dopamine://",
            "palera1n://",
            "xina://",
            "taurine://",
            "odyssey://",
            "chimera://",
            "electra://"
        ]
        guard let app = UIApplication.shared as? UIApplication else { return false }
        for scheme in schemes {
            if let url = URL(string: scheme) {
                if app.canOpenURL(url) {
                    return true
                }
            }
        }
        return false
    }
}
