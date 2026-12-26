// AntiDebugSwift.swift
// Anti-debugging for iOS/macOS
// Per help.txt Section 2.4 - ptrace(PTRACE_TRACEME) and timer-based anti-debug
import Foundation
import Darwin

enum AntiDebugSwift {
    static func isDebuggerAttached() -> Bool {
        return checkPtraceTraceMe() || checkSysctlPTraced() || checkTimerBased()
    }

    static func reasons() -> [String] {
        var r: [String] = []
        if isDebuggerAttached() { r.append("DEBUGGER_ATTACHED") }
        return r
    }

    // MARK: - ptrace(PTRACE_TRACEME)
    // If a debugger is already attached, PTRACE_TRACEME returns -1.
    private static func checkPtraceTraceMe() -> Bool {
        let result = ptrace(PTRACE_TRACEME, 0, 1, 0)
        if result == -1 {
            return true
        }
        ptrace(PTRACE_DETACH, 0, 1, 0)
        return false
    }

    // MARK: - sysctl KERN_PROC P_TRACED
    private static func checkSysctlPTraced() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        if result == 0 {
            return (info.kp_proc.p_flag & P_TRACED) != 0
        }
        return false
    }

    // MARK: - Timer-based anti-debug
    // If a debugger is attached, single-stepping slows down execution.
    private static func checkTimerBased() -> Bool {
        let iterations = 1_000_000
        let start = Date()
        var sum = 0
        for _ in 0..<iterations {
            sum += 1
        }
        let elapsed = Date().timeIntervalSince(start)
        // A tight loop of 1M iterations should take < 0.01s on any device.
        // If it takes much longer, a debugger may be single-stepping.
        return elapsed > 0.5
    }
}
