import UserNotifications

/// Local notifications (patches 0016 to 0018): no push server, Tether posts them itself while the
/// silent sound keeps it running. iOS asks the user once; after that `askOnce` does nothing.
@MainActor
enum Notifier {
    static func askOnce() {
        let center = UNUserNotificationCenter.current()
        center.delegate = Presenter.shared
        center.getNotificationSettings { settings in
            guard settings.authorizationStatus == .notDetermined else { return }
            center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    /// A later one with the same `id` replaces it in Notification Center.
    static func post(_ title: String, _ body: String, id: String) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.threadIdentifier = "tether"
        UNUserNotificationCenter.current().delegate = Presenter.shared
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
    }

    /// Shows them while Tether is on screen too, where iOS would hold them back.
    private final class Presenter: NSObject, UNUserNotificationCenterDelegate {
        static let shared = Presenter()

        func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                    withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
            completionHandler([.banner, .list, .sound])
        }
    }
}
