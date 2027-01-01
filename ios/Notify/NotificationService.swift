// Puts the Mac's name on a notification, on the phone, before it is shown. If the
// request is over, also says how it ended.

import UserNotifications

final class NotificationService: UNNotificationServiceExtension {
    override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler done: @escaping (UNNotificationContent) -> Void
    ) {
        guard let content = request.content.mutableCopy() as? UNMutableNotificationContent,
            let tag = content.userInfo["mac"] as? String
        else { return done(request.content) }
        if let name = MacNames.get(tag: tag) { content.subtitle = name }
        // Apple carries fixed English texts; the phone knows the owner's language.
        if let id = content.userInfo["id"] as? String {
            if let sealed = content.userInfo["outcome"] as? String {
                let outcome = MacNames.pushKey(tag: tag).flatMap {
                    PushOutcome.open(sealed, request: id, key: $0)
                }
                let title = outcome?.title ?? String(localized: "No longer waiting")
                content.body = String(localized: "\(title). Nothing to do.")
            } else {
                content.body = String(localized: "Waiting for your approval.")
            }
        } else {
            content.body = String(localized: "Notifications from your Mac work.")
        }
        done(content)
    }
}
