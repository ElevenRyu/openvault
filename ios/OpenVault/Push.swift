// Push notifications. They only ring: a tap says which request to look for, and
// everything about it still comes from the paired Mac.

import SwiftUI
import UserNotifications

struct Tapped: Equatable {
    let request: String
    /// Says which Mac it came from (`Pairing.tag`).
    let mac: String?
}

@MainActor @Observable final class Push {
    static let shared = Push()
    /// Where Apple reaches this app. Asked for at every launch, never stored.
    var address: [String: String]?
    /// The request of the notification that was tapped, until it is found or gone.
    var opened: Tapped?
    /// How requests ended, sealed, by their id: from pushes that arrived since the launch.
    private(set) var outcomes: [String: String] = [:]

    fileprivate func note(_ info: [AnyHashable: Any]) {
        if let id = info["id"] as? String, let o = info["outcome"] as? String { outcomes[id] = o }
    }

    /// The app is open: read what the notifications say, then take them away.
    func collect() async {
        let center = UNUserNotificationCenter.current()
        for n in await center.deliveredNotifications() { note(n.request.content.userInfo) }
        center.removeAllDeliveredNotifications()
    }

    /// Only if the owner allowed notifications before.
    func registerIfAllowed() async {
        let s = await UNUserNotificationCenter.current().notificationSettings()
        if s.authorizationStatus == .authorized { register() }
    }

    /// The Mac can send notifications: ask the owner, once.
    func enable() async {
        let ok = try? await UNUserNotificationCenter.current().requestAuthorization(
            options: [.alert, .sound])
        if ok == true { register() }
    }

    func stop() {
        UIApplication.shared.unregisterForRemoteNotifications()
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
        address = nil
        opened = nil
    }

    private func register() { UIApplication.shared.registerForRemoteNotifications() }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    func application(
        _: UIApplication,
        didFinishLaunchingWithOptions _: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // Before launch ends, or a tap that starts the app is lost.
        UNUserNotificationCenter.current().delegate = self
        return true
    }

    func application(
        _: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data
    ) {
        let profile = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision")
        Push.shared.address = Wire.pushAddress(
            token: token, topic: Bundle.main.bundleIdentifier ?? "",
            profile: profile.flatMap { try? Data(contentsOf: $0) })
    }

    func application(_: UIApplication, didFailToRegisterForRemoteNotificationsWithError _: Error) {
        Push.shared.address = nil
    }

    /// The app is open: a request shows up by itself, only the test needs a banner.
    nonisolated func userNotificationCenter(
        _: UNUserNotificationCenter, willPresent n: UNNotification,
        withCompletionHandler done: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        done(n.request.content.userInfo["id"] == nil ? [.banner, .sound] : [])
    }

    nonisolated func userNotificationCenter(
        _: UNUserNotificationCenter, didReceive r: UNNotificationResponse,
        withCompletionHandler done: @escaping () -> Void
    ) {
        let info = r.notification.request.content.userInfo
        let tapped = (info["id"] as? String).map { Tapped(request: $0, mac: info["mac"] as? String) }
        // Always called on the main thread.
        MainActor.assumeIsolated {
            Push.shared.note(info)
            Push.shared.opened = tapped
        }
        done()
    }
}
