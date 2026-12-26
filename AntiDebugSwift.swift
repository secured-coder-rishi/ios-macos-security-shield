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

    private static func checkPtraceTraceMe() -> Bool {
        let result = ptrace(PTRACE_TRACEME, 0, 1, 0)
        if result == -1 {
            return true
        }
        ptrace(PTRACE_DETACH, 0, 1, 0)
        return false
    }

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

    private static func checkTimerBased() -> Bool {
        let iterations = 1_000_000
        let start = Date()
        var sum = 0
        for _ in 0..<iterations {
            sum += 1
        }
        let elapsed = Date().timeIntervalSince(start)

        return elapsed > 0.5
    }
}
