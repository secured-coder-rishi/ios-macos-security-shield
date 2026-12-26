import UIKit

enum PasteboardProtection {
    static func clearPasteboard() {
        UIPasteboard.general.items = []
    }

    static func setSecurePasteboard(_ text: String) {
        UIPasteboard.general.setValue(text, forPasteboardType: "public.text")

        DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
            UIPasteboard.general.items = []
        }
    }

    static func isPasteboardSensitive() -> Bool {
        let item = UIPasteboard.general.items
        return !item.isEmpty
    }
}
