// What the notification extension knows of the paired Macs, in a Keychain group shared
// with it: a push only carries a tag (`Pairing.tag`), so that Apple never learns a name.
// The name, and a key that only opens how a request ended (`PushOutcome`). No secret, no
// pairing key. Without the group (an app built without push notifications) these calls
// do nothing.

import Foundation
import Security

enum MacNames {
    private static let name = "openvault.macname"
    private static let key = "openvault.pushkey"

    private static func query(_ service: String, _ tag: String) -> [CFString: Any]? {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "OVSharedGroup") as? String
        else { return nil }
        return [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: tag,
            kSecAttrAccessGroup: group,
        ]
    }

    private static func write(_ data: Data, _ service: String, _ tag: String) {
        guard var q = query(service, tag) else { return }
        SecItemDelete(q as CFDictionary)
        // Notifications arrive while the phone is locked.
        q[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        q[kSecValueData] = data
        SecItemAdd(q as CFDictionary, nil)
    }

    private static func read(_ service: String, _ tag: String) -> Data? {
        guard var q = query(service, tag) else { return nil }
        q[kSecReturnData] = true
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    static func set(_ text: String, pushKey: Data, tag: String) {
        write(Data(text.utf8), name, tag)
        write(pushKey, key, tag)
    }

    static func get(tag: String) -> String? {
        read(name, tag).flatMap { String(data: $0, encoding: .utf8) }
    }

    static func pushKey(tag: String) -> Data? { read(key, tag) }

    static func delete(tag: String) {
        for s in [name, key] {
            if let q = query(s, tag) { SecItemDelete(q as CFDictionary) }
        }
    }
}
