// Puts the Mac's name on a notification, on the phone, before it is shown.

import UserNotifications

final class NotificationService: UNNotificationServiceExtension {
    override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler done: @escaping (UNNotificationContent) -> Void
    ) {
        guard let content = request.content.mutableCopy() as? UNMutableNotificationContent,
            let tag = content.userInfo["mac"] as? String, let name = MacNames.get(tag: tag)
        else { return done(request.content) }
        content.subtitle = name
        done(content)
    }
}
