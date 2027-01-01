// How a request ended, sealed by the Mac into the push that replaces its
// notification. Apple sees only that the request is over. The key is derived from the
// pairing key and opens nothing else.

import CryptoKit
import Foundation

struct PushOutcome: Codable, Equatable {
    let result: String
    let how: String?
    let ttl: UInt64?
    let at: UInt64

    static func key(pairing: String) -> Data {
        Data(SHA256.hash(data: Data("openvault-push-seal-v1\n\(pairing)".utf8)))
    }

    /// Nil for anything that this pairing's Mac did not seal for this request.
    static func open(_ sealed: String?, request: String, key: Data) -> PushOutcome? {
        guard let sealed, let d = Data(base64Encoded: sealed),
            let box = try? ChaChaPoly.SealedBox(combined: d),
            let text = try? ChaChaPoly.open(
                box, using: SymmetricKey(data: key),
                authenticating: Data("openvault-push-outcome-v1:\(request)".utf8))
        else { return nil }
        return try? JSONDecoder().decode(PushOutcome.self, from: text)
    }

    /// Short enough for a notification and for the title of a screen.
    var title: String { Self.title(result, how) }

    static func title(_ result: String, _ how: String?, mine: Bool = false) -> String {
        switch (result, how) {
        case ("approved", "iphone") where mine: return String(localized: "You approved this")
        case ("approved", "iphone"): return String(localized: "Approved on an iPhone")
        case ("approved", "earlier"): return String(localized: "Covered by an earlier approval")
        case ("approved", _): return String(localized: "Already approved on the Mac")
        case ("denied", _):
            return mine
                ? String(localized: "You denied this") : String(localized: "Denied on an iPhone")
        case ("expired", _): return String(localized: "Expired without an answer")
        case ("cancelled", _): return String(localized: "The request was cancelled")
        default: return String(localized: "No longer waiting")
        }
    }
}
