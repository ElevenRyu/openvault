// The names of the paired Macs, shared with the notification extension: a push
// only carries a tag (`Pairing.tag`), so that Apple never learns a name. Nothing
// secret is in the shared Keychain group. Without the group (an app built without
// push notifications) these calls do nothing.

import Foundation
import Security

enum MacNames {
    private static func query(_ tag: String) -> [CFString: Any]? {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "OVSharedGroup") as? String
        else { return nil }
        return [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "openvault.macname",
            kSecAttrAccount: tag,
            kSecAttrAccessGroup: group,
        ]
    }

    static func set(_ name: String, tag: String) {
        guard var q = query(tag) else { return }
        SecItemDelete(q as CFDictionary)
        // Notifications arrive while the phone is locked.
        q[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        q[kSecValueData] = Data(name.utf8)
        SecItemAdd(q as CFDictionary, nil)
    }

    static func get(tag: String) -> String? {
        guard var q = query(tag) else { return nil }
        q[kSecReturnData] = true
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data
        else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func delete(tag: String) {
        if let q = query(tag) { SecItemDelete(q as CFDictionary) }
    }
}
