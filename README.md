# iOS/macOS Security Shield — Fully Strict Protection

A fully strict, drop-in security shield for **iOS and macOS** apps.
Detects jailbreak (rootful and rootless), SIP disabled, Gatekeeper bypass,
debuggers, Frida injection, sandbox escape, and more — then silently reports
suspicious activity to your admin SOC via an encrypted AI API.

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

### macOS Security Detection

| Layer | What it catches | Action |
|-------|----------------|--------|
| **SIP status** | `csrutil status` — System Integrity Protection enabled/disabled | BLOCK |
| **Gatekeeper** | `spctl --assess` — notarization and code signing verification | BLOCK |
| **Code signing** | `codesign -dv` — valid code signature check | BLOCK |

---

## 🧠 AI API Integration (Encrypted, Never Exposed)

The shield communicates with your bank's AI security API using **AES-256-GCM encryption**:

- **Endpoint and key are NEVER plaintext** in the binary — derived at runtime via XOR obfuscation
- **All payloads encrypted** end-to-end — static/dynamic analysis cannot read API communication
- **Session keys derived from system identifiers** — never stored persistently
- **AI verdict can block/unblock device** and adjust risk scores remotely

---

## 🔒 Encrypted Device Blocklist (Keychain)

- Blocked device identifiers stored as **SHA-256 hashes** (never plaintext)
- Stored in **iOS/macOS Keychain** (hardware-backed when available)
- **Auto-block** on critical compromise detection
- **Auto-unblock** when device verified clean

---

## 📝 Secure Detection Recording

When compromise is detected, the shield writes to an obfuscated
`a9f3b2c1.dat` file (info.txt equivalent) in the app's Documents directory:

- Records timestamp, identifier hash, risk score, and detection reasons
- Includes SHA-256 integrity hash for tamper detection
- Cleared automatically when device verified clean

---

## ⚖️ Risk Scoring (0–100)

| Condition | Weight |
|-----------|--------|
| Jailbreak detected | +50 |
| SIP disabled | +40 |
| Gatekeeper bypassed | +35 |
| Debugger attached | +45 |

**Super-strict mode:** Any critical failure blocks the app instantly and sends a silent alert to your admin SOC.

---

## 📱 Supported platforms

- ✅ **iOS** (iPhone, iPad) — Swift, UIKit
- ✅ **macOS** — Swift, AppKit
- ❌ **Android** — requires separate Kotlin implementation

---

## 🔧 Integration (5 minutes)

### 1. Add files to your Xcode project
Copy all Swift files into your iOS/macOS Xcode project:
- `JailbreakDetector.swift`
- `SIPDetector.swift`
- `GatekeeperDetector.swift`
- `AISecurityClient.swift`
- `DeviceBlocklistManager.swift`
- `InfoFileModifier.swift`
- `DetectionResult.swift`
- `SecurityShieldManager.swift`

### 2. Initialize
In your `AppDelegate.application(_:didFinishLaunchingWithOptions:)`:
```swift
SecurityShieldManager.init()
```

### 3. Block on launch
```swift
if SecurityShieldManager.blockIfCompromised() {
    // Show generic error and exit
    exit(0)
}
```

### 4. Track sensitive actions
```swift
let assessment = SecurityShieldManager.assessDevice()
if assessment.isSuspicious || assessment.isJailbroken || assessment.isSIPDisabled ||
   assessment.isGatekeeperBypassed || assessment.aiVerdict == "BLOCK" ||
   assessment.isDeviceBlocked {
    // Block action — show generic error to user
    DeviceBlocklistManager.block(identifier: deviceIdentifier, reason: "SECURITY_VIOLATION")
    InfoFileModifier.recordDetection(identifier: deviceIdentifier, reasons: assessment.reasons, riskScore: assessment.riskScore)
}
```

---

## 📬 Admin alert payload (JSON)

```json
{
  "eventId": "uuid-here",
  "timestamp": "2026-12-26T10:15:30Z",
  "deviceFingerprint": "a3f7c9e1-...",
  "riskScore": 90,
  "isSuspicious": true,
  "reasons": ["JAILBREAK_FILES_ROOTLESS", "SIP_DISABLED", "DEBUGGER_ATTACHED"],
  "isJailbroken": true,
  "isSIPDisabled": true,
  "isGatekeeperBypassed": false,
  "isDebuggerAttached": true,
  "isDeviceBlocked": false,
  "aiVerdict": "BLOCK",
  "aiRiskAdjustment": 10
}
```

---

## ⚠️ Important security notes

- **No local check can bypass hardware-backed attestation.** Combine with Apple DeviceCheck or App Attest server-side for maximum protection.
- **AI API endpoint and keys are obfuscated at runtime** — never stored as plaintext in binary.
- **Device identifiers are stored as SHA-256 hashes** — never plaintext.
- Use this only on apps you own or have explicit authorization to protect.

---

**Deploy the Swift files to your iOS/macOS Xcode project to protect against jailbreak and compromise.**
