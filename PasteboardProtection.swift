// PasteboardProtection.swift
// Keyboard / Pasteboard protection for iOS
// Per help.txt Section 2.6
import UIKit

enum PasteboardProtection {
    static func clearPasteboard() {
        UIPasteboard.general.items = []
    }

    static func setSecurePasteboard(_ text: String) {
        UIPasteboard.general.setValue(text, forPasteboardType: "public.text")
        // Clear after a short delay to prevent lingering sensitive data
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
            UIPasteboard.general.items = []
        }
    }

    static func isPasteboardSensitive() -> Bool {
        let item = UIPasteboard.general.items
        return !item.isEmpty
    }
}
