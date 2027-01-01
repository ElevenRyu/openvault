// The phone's half of src/phone.rs. Only Foundation and CryptoKit, generic over
// the key type, so ios/harness can run the same code on a Mac against the real
// openvault binary (tests/phone.rs).

import CryptoKit
import Foundation

struct ProtocolError: LocalizedError {
    let errorDescription: String?
    init(_ s: String) { errorDescription = s }
}

/// What the QR code of `openvault phone enroll` contains.
struct Pairing: Codable, Equatable {
    let v: Int
    let vault: String
    let addr: String
    let key: String
    /// What the Mac calls itself. Older versions of openvault do not say.
    let name: String?

    /// The address without the port.
    var host: String {
        String(addr[..<(addr.lastIndex(of: ":") ?? addr.endIndex)])
    }

    /// Names this pairing in a push (`push_tag` in src/phone.rs).
    var tag: String {
        String(Data(SHA256.hash(data: Data("openvault-push-tag-v1\n\(key)".utf8))).hex.prefix(16))
    }

    /// A name from a Mac or a text field, fit to be shown.
    static func label(_ s: String?) -> String? {
        let printable = (s ?? "").unicodeScalars.filter {
            !CharacterSet.controlCharacters.contains($0)
        }
        let t = String(String.UnicodeScalarView(printable.prefix(40)))
            .trimmingCharacters(in: .whitespaces)
        return t.isEmpty ? nil : t
    }

    static func parse(_ text: String) throws -> Pairing {
        guard let p = try? JSONDecoder().decode(Pairing.self, from: Data(text.utf8)),
            p.v == 1, Data(hex: p.key)?.count == 32, !p.vault.isEmpty, p.addr.contains(":")
        else { throw ProtocolError(String(localized: "This is not an OpenVault pairing code.")) }
        return p
    }

    /// Must equal the code shown on the Mac.
    func code(signKey: Data, sealKey: Data) -> String {
        let text = "openvault-pair-v1\n\(key)\n\(signKey.hex)\n\(sealKey.hex)"
        let h = Array(Data(SHA256.hash(data: Data(text.utf8))).hex.prefix(16))
        return stride(from: 0, to: 16, by: 4).map { String(h[$0..<$0 + 4]) }.joined(separator: " ")
    }
}

struct RequestItem: Decodable {
    let name: String
    let confirm: Bool
    let once: Bool
    /// The owner's description, as the Mac reports it. Only the name is verified.
    var note: String? = nil
    let enc: String
    let ct: String
}

/// What the requester wants to run.
struct ShownCommand: Decodable, Equatable {
    let argv: [String]
    let dir: String
    /// Characters that the Mac left out.
    let cut: UInt64
}

struct ApprovalRequest: Decodable, Identifiable {
    let v: Int
    let id: String
    let vault: String
    let eph: String
    let items: [RequestItem]
    let defaultTtl: UInt32
    let maxTtl: UInt32
    let project: String?
    let process: String
    // The next four come from openvault after 0.1 build 23; older ones do not say.
    /// The agent or app that asked, and the app it runs in.
    var app: String? = nil
    var host: String? = nil
    var command: ShownCommand? = nil
    /// The requester's own words. Nobody checked them.
    var reason: String? = nil
    let expires: UInt64

    static let hardMaxTtl: UInt32 = 8 * 3600

    /// Parse the exact text the Mac sent and refuse anything that could mislead
    /// the person reading it.
    static func parse(_ text: String, for pairing: Pairing) throws -> ApprovalRequest {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        let r = try d.decode(ApprovalRequest.self, from: Data(text.utf8))
        let names = r.items.map(\.name)
        guard r.v == 1, r.vault == pairing.vault, (1...32).contains(names.count),
            Set(names).count == names.count, names.allSatisfy(validName),
            r.maxTtl <= hardMaxTtl, r.defaultTtl <= r.maxTtl
        else { throw ProtocolError(String(localized: "The Mac sent an invalid request.")) }
        return r
    }

    static func validName(_ n: String) -> Bool {
        (1...200).contains(n.utf8.count)
            && n.utf8.allSatisfy {
                (97...122).contains($0) || (48...57).contains($0) || "._-/".utf8.contains($0)
            }
    }

    var isExpired: Bool { Date().timeIntervalSince1970 >= Double(expires) }
}

enum Wire {
    static let wrapSuite = HPKE.Ciphersuite(
        kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .chaChaPoly)

    enum Direction: String {
        case toMac = "to-mac"
        case toPhone = "to-phone"
    }

    // MARK: channel (hides names, authenticates denials)

    private static func channel(_ p: Pairing, _ d: Direction) throws -> (SymmetricKey, Data) {
        guard let k = Data(hex: p.key) else { throw ProtocolError(String(localized: "Bad pairing key.")) }
        return (SymmetricKey(data: k), Data("openvault-chan-v1:\(d.rawValue):\(p.vault)".utf8))
    }

    static func seal(_ msg: [String: Any], _ p: Pairing) throws -> String {
        let (key, aad) = try channel(p, .toMac)
        let pt = try JSONSerialization.data(withJSONObject: msg)
        return try ChaChaPoly.seal(pt, using: key, authenticating: aad).combined.hex
    }

    static func open(_ line: String, _ p: Pairing) throws -> [String: Any] {
        let (key, aad) = try channel(p, .toPhone)
        guard let raw = Data(hex: line) else { throw ProtocolError(String(localized: "Bad answer from the Mac.")) }
        let pt = try ChaChaPoly.open(.init(combined: raw), using: key, authenticating: aad)
        return try JSONSerialization.jsonObject(with: pt) as? [String: Any] ?? [:]
    }

    // MARK: push

    /// What the Mac needs to ring this phone. The signing profile says which of
    /// Apple's two push services the app belongs to; apps from the store have none.
    static func pushAddress(token: Data, topic: String, profile: Data?) -> [String: String] {
        var env = "production"
        if let p = profile, let key = p.range(of: Data("<key>aps-environment</key>".utf8)),
            let end = p[key.upperBound...].range(of: Data("</string>".utf8)),
            p[key.upperBound..<end.lowerBound].range(of: Data("development".utf8)) != nil
        {
            env = "development"
        }
        return ["token": token.hex, "topic": topic, "env": env]
    }

    // MARK: approval

    /// Open the wraps of exactly the listed items (each only opens under the name
    /// and `confirm` flag that is displayed), seal their file keys to this
    /// request's one-time key and sign the result together with the request.
    static func approve<SK: HPKEDiffieHellmanPrivateKey>(
        _ r: ApprovalRequest, text: String, ttl: UInt32, vault: String, sealKey: SK,
        sign: (Data) throws -> Data
    ) throws -> [String: Any] {
        guard ttl <= r.maxTtl else { throw ProtocolError(String(localized: "That is longer than allowed.")) }
        guard !r.isExpired else { throw ProtocolError(String(localized: "This request has expired.")) }
        var payload = withUnsafeBytes(of: ttl.bigEndian) { Data($0) }
        for i in r.items {
            guard let enc = Data(hex: i.enc), let ct = Data(hex: i.ct) else {
                throw ProtocolError(String(localized: "The Mac sent an invalid request."))
            }
            var box = try HPKE.Recipient(
                privateKey: sealKey, ciphersuite: wrapSuite,
                info: Data("openvault-wrap-v1:\(vault)".utf8), encapsulatedKey: enc)
            guard
                let k = try? box.open(
                    ct, authenticating: Data("\(i.confirm ? 1 : 0):\(i.name)".utf8)),
                k.count == 16
            else {
                throw ProtocolError(
                    String(localized: "\(i.name): the request does not match what it claims to be. Nothing was approved.")
                )
            }
            payload.append(k)
        }
        guard let eph = Data(hex: r.eph) else { throw ProtocolError(String(localized: "Bad request key.")) }
        let hash = Data(SHA256.hash(data: Data(text.utf8)))
        var out = try HPKE.Sender(
            recipientKey: Curve25519.KeyAgreement.PublicKey(rawRepresentation: eph),
            ciphersuite: .Curve25519_SHA256_ChachaPoly, info: Data("openvault-approve-v1".utf8))
        let ct = try out.seal(payload, authenticating: hash)
        let sig = try sign(
            Data("openvault-approval-sig-v1\0".utf8) + hash + out.encapsulatedKey + ct)
        return [
            "op": "approve", "id": r.id, "enc": out.encapsulatedKey.hex, "ct": ct.hex,
            "sig": sig.hex,
        ]
    }
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        let c = Array(hex.utf8)
        guard c.count % 2 == 0 else { return nil }
        func nibble(_ b: UInt8) -> UInt8? {
            switch b {
            case 48...57: return b - 48
            case 97...102: return b - 87
            case 65...70: return b - 55
            default: return nil
            }
        }
        self.init(capacity: c.count / 2)
        for i in stride(from: 0, to: c.count, by: 2) {
            guard let h = nibble(c[i]), let l = nibble(c[i + 1]) else { return nil }
            append(h << 4 | l)
        }
    }
}
