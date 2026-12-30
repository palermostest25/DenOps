import BackgroundTasks
import UserNotifications

/// Checks for new alerts whenever iOS allows it. The server decides what is worth telling.
enum Alerts {
    static let task = "io.github.palermostest25.denops.alerts"

    static func schedule() {
        let r = BGAppRefreshTaskRequest(identifier: task)
        r.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(r)
    }

    @discardableResult
    static func check() async -> Int {
        guard let r = try? await Api.paired?.call("/api/alerts?after=\(Store.last)"), let list = r["alerts"] as? [[String: Any]], let last = r["last"] as? Int else { return 0 }
        for a in list {
            let c = UNMutableNotificationContent()
            c.title = a["title"] as? String ?? "DenOps"
            c.body = a["text"] as? String ?? ""
            c.sound = .default
            let link = a["link"] as? String ?? "#overview"
            c.userInfo = ["link": link]
            c.threadIdentifier = link
            // The same incident reuses its notification, so a recovery replaces the alarm.
            try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: link, content: c, trigger: nil))
        }
        Store.last = last
        return list.count
    }
}
