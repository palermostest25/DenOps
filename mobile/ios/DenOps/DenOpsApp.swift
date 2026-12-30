import SwiftUI
import UserNotifications

@MainActor
final class AppModel: NSObject, ObservableObject, UNUserNotificationCenterDelegate {
    @Published var paired = Store.token != nil
    @Published var offer: Link?
    @Published var link: String?
    @Published var trouble: String?
    @Published var note: String?
    @Published var dark = UserDefaults.standard.object(forKey: "dark") as? Bool ?? true { didSet { UserDefaults.standard.set(dark, forKey: "dark") } }

    override init() {
        super.init()
        UNUserNotificationCenter.current().delegate = self
        #if DEBUG
        // Lets the simulator tests pair without tapping through the system's Open in DenOps? question.
        if let text = UserDefaults.standard.string(forKey: "pair"), let l = Link(text) { paired = false; offer = l; Task { try? await finish(l) } }
        link = UserDefaults.standard.string(forKey: "open").map { "#" + $0 }
        #endif
    }

    func finish(_ l: Link) async throws {
        try await Api.pair(l)
        offer = nil
        note = nil
        trouble = nil
        paired = true
        #if DEBUG
        if UserDefaults.standard.bool(forKey: "quiet") { return }
        #endif
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
    }

    func signedOut() {
        Store.forget()
        paired = false
        note = "This iPhone was signed out. Pair it again to continue."
    }

    nonisolated func userNotificationCenter(_ c: UNUserNotificationCenter, didReceive r: UNNotificationResponse) async {
        let to = r.notification.request.content.userInfo["link"] as? String
        guard let to, to.range(of: "^#[\\w/:.-]+$", options: .regularExpression) != nil else { return }
        await MainActor.run { link = to }
    }

    nonisolated func userNotificationCenter(_ c: UNUserNotificationCenter, willPresent n: UNNotification) async -> UNNotificationPresentationOptions { [.banner, .sound] }
}

@main
struct DenOpsApp: App {
    @StateObject private var app = AppModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            Root().environmentObject(app).onOpenURL { if let l = Link($0.absoluteString) { app.offer = l } }
        }
        .onChange(of: phase) { if phase == .background, app.paired { Alerts.schedule() } }
        .backgroundTask(.appRefresh(Alerts.task)) {
            Alerts.schedule()
            await Alerts.check()
        }
    }
}

struct Root: View {
    @EnvironmentObject var app: AppModel
    @State private var tries = 0

    var body: some View {
        Group {
            if let offer = app.offer { OfferScreen(link: offer) } else if !app.paired { PairScreen() } else if let trouble = app.trouble {
                Page(title: "Can’t reach DenOps", text: trouble) {
                    Button("Try again") { app.trouble = nil; tries += 1 }.buttonStyle(Main())
                    Button("Pair again") { app.paired = false; app.trouble = nil }.buttonStyle(Other())
                }
            } else {
                WebScreen().id(tries).ignoresSafeArea().background(app.dark ? Color(red: 0.071, green: 0.086, blue: 0.094) : Color(red: 0.949, green: 0.953, blue: 0.933)).preferredColorScheme(app.dark ? .dark : .light)
            }
        }
    }
}

struct PairScreen: View {
    @EnvironmentObject var app: AppModel
    @State private var scanning = false

    var body: some View {
        Page(title: "DenOps", text: app.note ?? "In DenOps on a computer, open Settings and choose Add the phone app.") {
            if Scanner.works { Button("Scan the code") { scanning = true }.buttonStyle(Main()) } else { Text("Scan the code with the Camera app to continue.").foregroundStyle(.secondary) }
            if Store.token != nil { Button("Cancel") { app.paired = true }.buttonStyle(Other()) }
        }
        .sheet(isPresented: $scanning) {
            Scanner { l in scanning = false; app.offer = l }.ignoresSafeArea()
                .overlay(alignment: .topTrailing) { Button("Cancel") { scanning = false }.buttonStyle(.borderedProminent).padding() }
        }
    }
}

struct OfferScreen: View {
    @EnvironmentObject var app: AppModel
    let link: Link
    @State private var busy = false
    @State private var error = ""

    var body: some View {
        Page(title: "Pair with DenOps?", text: "This iPhone will be able to see and control the DenOps server at \(link.url.host ?? ""). Only continue if you just opened the code yourself.") {
            if !error.isEmpty { Text(error).foregroundStyle(.red) }
            Button(busy ? "Pairing…" : "Pair this iPhone") {
                busy = true
                Task {
                    do { try await app.finish(link) } catch { self.error = error.localizedDescription }
                    busy = false
                }
            }.buttonStyle(Main()).disabled(busy)
            Button("Cancel") { app.offer = nil }.buttonStyle(Other()).disabled(busy)
        }
    }
}

struct Page<Content: View>: View {
    let title: String, text: String
    @ViewBuilder let content: Content

    var body: some View {
        GeometryReader { g in
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Mark().frame(width: 58, height: 50).padding(.bottom, 8).accessibilityHidden(true)
                    Text(title).font(.system(.largeTitle, weight: .bold).width(.condensed)).accessibilityAddTraits(.isHeader)
                    Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.bottom, 8)
                    content
                }
                .frame(maxWidth: 420, alignment: .leading).padding(28).frame(maxWidth: .infinity, minHeight: g.size.height)
            }
        }
    }
}

struct Mark: View {
    var body: some View {
        Canvas { c, size in
            c.scaleBy(x: size.width / 336, y: size.width / 336)
            c.translateBy(x: -88, y: -112)
            var roof = Path(), pulse = Path()
            roof.addLines([.init(x: 108, y: 268), .init(x: 256, y: 132), .init(x: 404, y: 268)])
            pulse.addLines([.init(x: 148, y: 372), .init(x: 206, y: 372), .init(x: 240, y: 296), .init(x: 278, y: 412), .init(x: 308, y: 372), .init(x: 364, y: 372)])
            c.stroke(roof, with: .color(.primary), style: .init(lineWidth: 40, lineCap: .round, lineJoin: .round))
            c.stroke(pulse, with: .color(Color("Accent")), style: .init(lineWidth: 30, lineCap: .round, lineJoin: .round))
        }
    }
}

struct Main: ButtonStyle {
    func makeBody(configuration c: Configuration) -> some View {
        c.label.fontWeight(.semibold).frame(maxWidth: .infinity, minHeight: 50).background(Color("Accent").opacity(c.isPressed ? 0.8 : 1), in: .rect(cornerRadius: 12)).foregroundStyle(Color(.systemBackground))
    }
}

struct Other: ButtonStyle {
    func makeBody(configuration c: Configuration) -> some View {
        c.label.fontWeight(.medium).frame(maxWidth: .infinity, minHeight: 50).background(Color(.secondarySystemBackground).opacity(c.isPressed ? 0.7 : 1), in: .rect(cornerRadius: 12))
    }
}
