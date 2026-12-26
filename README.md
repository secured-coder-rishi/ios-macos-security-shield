# iOS/macOS Security Shield — Fully Strict Protection

A fully strict, drop-in security shield for **iOS and macOS** apps.
Detects jailbreak (rootful and rootless), SIP disabled, Gatekeeper bypass,
debuggers, Frida/Dyld injection, sandbox escape, code signature tampering,
and more — then silently reports suspicious activity to your admin SOC via
an encrypted AI API.

---

## ⚠️ CRITICAL REALITY

**There is no such thing as "impossible to bypass" on a jailbroken client.**
Client-side checks alone can NEVER guarantee 100% protection. The ONLY
trustworthy root of trust is hardware-backed server-side attestation:

- **iOS:** Apple DeviceCheck / App Attest (server-side verification)
- **macOS:** Apple DeviceCheck / App Attest or secure token validation

This shield raises the cost of bypass as high as possible. **Always combine
with server-side attestation.**

---

## 🚨 Detection Layers (Fully Strict)

### iOS Jailbreak Detection

| Layer | What it catches | Action |
|-------|----------------|--------|
| **Rootful files** | Cydia, Sileo, Zebra, MobileSubstrate, sshd, apt, Frida server, Cycript | BLOCK |
| **Rootless files** | `/var/jb`, Dopamine, palera1n, XinaA15 bootstrap paths | BLOCK |
| **Sandbox escape** | Write test to `/private/` directory | BLOCK |
| **Environment variables** | `DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`, `CYDIA`, `FRIDA`, `JB_ROOT_PATH`, etc. | BLOCK |
| **Dynamic libraries** | MobileSubstrate, Substitute, ElleKit, libhooker, FridaGadget, Shadow, Liberty, Choicy | BLOCK |
| **Debugger attached** | `sysctl KERN_PROC` P_TRACED check | BLOCK |
| **Symlinks** | Suspicious symlinks in `/Applications`, `/Library/MobileSubstrate`, `/var/jb` | BLOCK |
| **URL schemes** | `cydia://`, `sileo://`, `filza://`, `dopamine://`, `palera1n://`, etc. | BLOCK |
| **ptrace anti-debug** | `ptrace(PTRACE_TRACEME)` returns -1 if debugger attached | BLOCK |
| **Timer anti-debug** | Execution slowdown from single-stepping | BLOCK |
| **Dyld injection** | `task_info TASK_DYLD_INFO`, `DYLD_INSERT_LIBRARIES` env var | BLOCK |
| **Pasteboard** | Sensitive data left in UIPasteboard | FLAG |

### macOS Security Detection

| Layer | What it catches | Action |
|-------|----------------|--------|
| **SIP status** | `csrutil status` — System Integrity Protection enabled/disabled | BLOCK |
| **Gatekeeper** | `spctl --assess` — notarization and code signing verification | BLOCK |
| **Code signing** | `SecStaticCodeCheckValidityWithOptions` — valid code signature | BLOCK |
| **App Attest** | Apple App Attest server-side verification | BLOCK |

---

## 🧠 Apple DeviceCheck / App Attest (Server-Side)

Per help.txt Section 2.1 — MANDATORY for iOS/macOS.

- **DeviceCheck:** Get a two-bit device token via `DCDevice.current`, send to YOUR backend for verification with Apple's server
- **App Attest (iOS 14+):** Generate an app-attest key, get Attestation Key Certificate, send to backend for verification
- Only allow sensitive actions if backend returns clean, signed attestation

---

## 🔐 Keychain Access Control

Per help.txt Section 2.2.

- Blocked device identifiers stored as **SHA-256 hashes** (never plaintext)
- Stored in **iOS/macOS Keychain** with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
- `kSecAttrAccessGroup` tied to your app's Team ID (set `accessGroup` in DeviceBlocklistManager.swift)
- Require biometric (Face ID / Touch ID) or passcode before reading/writing blocklist entries

---

## 🛡️ Code Signing & Runtime Integrity

Per help.txt Section 2.3.

- **Hardened Runtime** enabled in Xcode
- **Library Validation** enabled so only signed libraries can load (blocks Frida dylib injection)
- **Runtime code signature check** via `SecStaticCodeCheckValidityWithOptions`
- If invalid, app has been repacked — exit immediately

---

## 🐛 Anti-Debugging

Per help.txt Section 2.4.

- `sysctl(KERN_PROC, P_TRACED)` check
- `ptrace(PTRACE_TRACEME, 0, 1, 0)` returning -1 means debugger attached
- Timer-based anti-debug: tight loop execution time measurement

---

## 💉 Anti-Frida / Anti-Dyld Injection

Per help.txt Section 2.5.

- `_dyld_image_count()` scans loaded images for Frida, Substrate, etc.
- `DYLD_INSERT_LIBRARIES` environment variable check
- `task_info` with `TASK_DYLD_INFO` to inspect loaded images at runtime

---

## 📋 Pasteboard Protection

Per help.txt Section 2.6.

- Clear `UIPasteboard` after sensitive data is copied
- Disable autocorrection and secure text entry for password fields

---

## ⚖️ Risk Scoring (0–100)

| Condition | Weight |
|-----------|--------|
| Jailbreak detected | +50 |
| Code signature invalid | +50 |
| SIP disabled | +40 |
| Debugger attached | +45 |
| Dyld injection detected | +40 |
| Gatekeeper bypassed | +35 |

**Threshold: 30** (lower = more aggressive blocking)

---

## 📱 Supported platforms

- ✅ **iOS** (iPhone, iPad) — Swift, UIKit
- ✅ **macOS** — Swift, AppKit
- ❌ **Android** — see `bank-security-shield` repository

---

## 🔧 Integration (5 minutes)

### 1. Add files to Xcode project
Copy all Swift files into your iOS/macOS Xcode project.

### 2. Enable Hardened Runtime
In Xcode project settings:
- Signing & Capabilities → Hardened Runtime → Enable
- Signing & Capabilities → Hardened Runtime → Library Validation

### 3. Add DeviceCheck framework
In Xcode: Signing & Capabilities → Add DeviceCheck

### 4. Configure access group
In `DeviceBlocklistManager.swift`, set:
```swift
private static let accessGroup = "YOUR_TEAM_ID.com.appsecurity.blocklist"
```

### 5. Initialize
In your `AppDelegate.application(_:didFinishLaunchingWithOptions:)`:
```swift
SecurityShieldManager.init()
```

### 6. Block on launch
```swift
if SecurityShieldManager.blockIfCompromised() {
    exit(0)
}
```

### 7. Track sensitive actions
```swift
let assessment = SecurityShieldManager.assessDevice()
if assessment.isSuspicious || assessment.isJailbroken || assessment.isSIPDisabled ||
   assessment.isGatekeeperBypassed || assessment.aiVerdict == "BLOCK" ||
   assessment.isDeviceBlocked || !assessment.isCodeSigned {
    DeviceBlocklistManager.block(identifier: deviceIdentifier, reason: "SECURITY_VIOLATION")
    // Show generic error to user
}
```

---

## 📬 Admin alert payload (JSON)

```json
{
  "eventId": "uuid",
  "timestamp": "2026-12-26T10:15:30Z",
  "deviceFingerprint": "sha256hash",
  "riskScore": 90,
  "isSuspicious": true,
  "reasons": ["JAILBREAK_FILES_ROOTLESS", "SIP_DISABLED", "DEBUGGER_ATTACHED"],
  "isJailbroken": true,
  "isSIPDisabled": true,
  "isGatekeeperBypassed": false,
  "isDebuggerAttached": true,
  "isDyldInjected": false,
  "isCodeSigned": true,
  "isDeviceBlocked": false,
  "aiVerdict": "BLOCK",
  "aiRiskAdjustment": 10
}
```

---

## ⚠️ Important security notes

- **Combine with Apple DeviceCheck / App Attest** server-side — client checks alone cannot bypass hardware-backed attestation
- **Never trust `isCompromised() == false` alone** for sensitive actions
- **Set `accessGroup`** in DeviceBlocklistManager.swift to your app's Team ID
- **Enable Hardened Runtime + Library Validation** in Xcode
- Use only on apps you own or have explicit authorization to protect

---

**Deploy the Swift files to your iOS/macOS Xcode project to protect against jailbreak and compromise.**
