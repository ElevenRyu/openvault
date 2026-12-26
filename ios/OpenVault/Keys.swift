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
            throw ProtocolError("This device has no Secure Enclave.")
        }
        var why: NSError?
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &why)
        else { throw ProtocolError(why?.localizedDescription ?? "Face ID is not set up.") }
        let s = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl())
        let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl())
        return PhoneKeys(
            sign: s.dataRepresentation, seal: k.dataRepresentation,
            signPublic: s.publicKey.x963Representation, sealPublic: k.publicKey.x963Representation)
    }
}

/// Everything this app remembers: one Keychain item.
struct Enrollment: Codable {
    let pairing: Pairing
    let sign: Data
    let seal: Data

    private static let query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: "openvault.enrollment",
        kSecAttrAccount: "mac",
    ]

    func save() throws {
        Self.delete()
        var q = Self.query
        q[kSecAttrAccessible] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        q[kSecValueData] = try JSONEncoder().encode(self)
        let st = SecItemAdd(q as CFDictionary, nil)
        guard st == errSecSuccess else {
            throw ProtocolError(
                "Could not save the pairing (\(st)). The phone needs a passcode.")
        }
    }

    static func load() -> Enrollment? {
        var q = query
        q[kSecReturnData] = true
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
            let d = out as? Data
        else { return nil }
        return try? JSONDecoder().decode(Enrollment.self, from: d)
    }

    static func delete() { SecItemDelete(query as CFDictionary) }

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
        else { throw ProtocolError("Not approved.") }
        let signKey = try SecureEnclave.P256.Signing.PrivateKey(
            dataRepresentation: sign, authenticationContext: ctx)
        let sealKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: seal, authenticationContext: ctx)
        return try Wire.approve(
            r, text: text, ttl: ttl, vault: pairing.vault, sealKey: sealKey,
            sign: { try signKey.signature(for: $0).rawRepresentation })
    }
}
