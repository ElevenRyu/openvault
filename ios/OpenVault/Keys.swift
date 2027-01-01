// The phone's two Secure Enclave keys and the pairing data.
//
// Both keys need Face ID for every use (`biometryCurrentSet`: enrolling another
// face or finger destroys them, and the passcode alone is not enough). What the
// Keychain stores is the enclave's own encrypted handle, useless on any other
// device and excluded from backups.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct PhoneKeys {
    let sign: Data
    let seal: Data
    let signPublic: Data
    let sealPublic: Data

    private static func accessControl() throws -> SecAccessControl {
        var err: Unmanaged<CFError>?
        guard
            let ac = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                [.privateKeyUsage, .biometryCurrentSet], &err)
        else { throw err!.takeRetainedValue() as Error }
        return ac
    }

    static func create() throws -> PhoneKeys {
        guard SecureEnclave.isAvailable else {
            throw ProtocolError(String(localized: "This device has no Secure Enclave."))
        }
        var why: NSError?
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &why)
        else { throw ProtocolError(why?.localizedDescription ?? String(localized: "Face ID is not set up.")) }
        let s = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl())
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
        return PhoneKeys(
            sign: s.dataRepresentation, seal: k.dataRepresentation,
            signPublic: s.publicKey.x963Representation, sealPublic: k.publicKey.x963Representation)
    }
}

/// One paired Mac: its pairing and the keys made for it. Each Mac has its own
/// Keychain item.
struct Enrollment: Codable, Identifiable {
    let pairing: Pairing
    let sign: Data
    let seal: Data
    /// What the Mac calls itself, and what the owner calls it here.
    var reported: String?
    var custom: String?
    /// False until the Mac has answered under this pairing: only then is it known
    /// that the code was confirmed there too. Nil for pairings of earlier versions.
    var confirmed: Bool?
    /// The Keychain account. "mac" is the item of the versions that knew one Mac.
    var id = UUID().uuidString

    private enum CodingKeys: String, CodingKey {
        case pairing, sign, seal, reported, custom, confirmed
    }

    var name: String {
        custom ?? reported ?? Pairing.label(pairing.name) ?? String(localized: "Mac at \(pairing.host)")
    }

    /// With the address when another Mac goes by the same name.
    func title(among macs: [Enrollment]) -> String {
        macs.contains { $0.id != id && $0.name == name } ? "\(name) (\(pairing.host))" : name
    }

    private static let service: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: "openvault.enrollment",
    ]

    private var query: [CFString: Any] {
        var q = Self.service
        q[kSecAttrAccount] = id
        return q
    }

    /// Adds this Mac, or rewrites its own item. Other Macs are not touched.
    func save() throws {
        let data = try JSONEncoder().encode(self)
        var st = SecItemUpdate(query as CFDictionary, [kSecValueData: data] as CFDictionary)
        if st == errSecItemNotFound {
            var q = query
            q[kSecAttrAccessible] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            q[kSecValueData] = data
            st = SecItemAdd(q as CFDictionary, nil)
        }
        guard st == errSecSuccess else {
            throw ProtocolError(String(localized: "Could not save the pairing (\(st)). The phone needs a passcode."))
        }
    }

    /// In the order they were paired.
    static func loadAll() -> [Enrollment] {
        var q = service
        q[kSecMatchLimit] = kSecMatchLimitAll
        q[kSecReturnAttributes] = true
        q[kSecReturnData] = true
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
            let items = out as? [[String: Any]]
        else { return [] }
        let date = { (i: [String: Any]) in
            i[kSecAttrCreationDate as String] as? Date ?? .distantPast
        }
        return items.sorted { date($0) < date($1) }.compactMap { i in
            guard let account = i[kSecAttrAccount as String] as? String,
                let d = i[kSecValueData as String] as? Data,
                var e = try? JSONDecoder().decode(Enrollment.self, from: d)
            else { return nil }
            e.id = account
            return e
        }
    }

    func delete() { SecItemDelete(query as CFDictionary) }

    /// Face ID, then the approval message. The authenticated context lives for
    /// this one call only, so every approval needs a new Face ID.
    func approve(_ r: ApprovalRequest, text: String, ttl: UInt32, reason: String) async throws
        -> [String: Any]
    {
        let ctx = LAContext()
        ctx.localizedFallbackTitle = ""
        ctx.touchIDAuthenticationAllowableReuseDuration = 0
        defer { ctx.invalidate() }
        guard
            try await ctx.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        else { throw ProtocolError(String(localized: "Not approved.")) }
        let signKey = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: sign, authenticationContext: ctx)
        let sealKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: seal, authenticationContext: ctx)
        return try Wire.approve(
            r, text: text, ttl: ttl, vault: pairing.vault, sealKey: sealKey,
            sign: { try signKey.signature(for: $0).rawRepresentation })
    }
}
