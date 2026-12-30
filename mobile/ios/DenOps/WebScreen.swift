import SwiftUI
import WebKit

/// The DenOps interface itself, served by the paired server.
struct WebScreen: UIViewRepresentable {
    @EnvironmentObject var app: AppModel

    func makeCoordinator() -> Coordinator { Coordinator(app) }

    func makeUIView(context: Context) -> WKWebView {
        let c = WKWebViewConfiguration()
        c.websiteDataStore = .nonPersistent()
        c.userContentController.addScriptMessageHandler(context.coordinator, contentWorld: .page, name: "denops")
        let w = WKWebView(frame: .zero, configuration: c)
        w.navigationDelegate = context.coordinator
        w.isOpaque = false
        w.backgroundColor = .clear
        w.scrollView.contentInsetAdjustmentBehavior = .never
        w.allowsLinkPreview = false
        context.coordinator.web = w
        context.coordinator.open(app.link)
        return w
    }

    func updateUIView(_ w: WKWebView, context: Context) { context.coordinator.follow(app.link) }

    @MainActor
    final class Coordinator: NSObject, WKNavigationDelegate, WKScriptMessageHandlerWithReply {
        let app: AppModel
        weak var web: WKWebView?
        private var ready = false

        init(_ app: AppModel) { self.app = app }

        func open(_ link: String?) {
            guard let url = Store.url, let token = Store.token, let web, let cookie = HTTPCookie(properties: [
                .name: "__Host-denops", .value: token, .domain: url.host!, .path: "/", .secure: "TRUE", .init("HttpOnly"): "TRUE", .sameSitePolicy: HTTPCookieStringPolicy.sameSiteStrict, .expires: Date(timeIntervalSinceNow: 31_536_000),
            ]) else { return }
            Task {
                await web.configuration.websiteDataStore.httpCookieStore.setCookie(cookie)
                web.load(URLRequest(url: URL(string: "/" + (link ?? ""), relativeTo: url)!))
            }
        }

        func follow(_ link: String?) {
            guard ready, let link, let web else { return }
            Task { @MainActor in
                app.link = nil
                _ = try? await web.callAsyncJavaScript("location.hash = link", arguments: ["link": link], contentWorld: .page)
            }
        }

        func userContentController(_ c: WKUserContentController, didReceive m: WKScriptMessage) async -> (Any?, String?) {
            guard m.frameInfo.isMainFrame, let body = m.body as? [String: Any] else { return (nil, "Not allowed") }
            switch body["type"] as? String {
            case "confirm":
                let secret = await Task.detached { Store.confirm() }.value
                guard let secret, (try? await Api.paired?.call("/api/elevate", ["confirm": secret])) != nil else { return (false, nil) }
                return (true, nil)
            case "theme": app.dark = body["theme"] as? String != "paper"
            case "signedOut": app.signedOut()
            default: return (nil, "Unknown")
            }
            return (true, nil)
        }

        func webView(_ w: WKWebView, respondTo challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) { Trust.answer(challenge, authority: Store.authority) }

        func webView(_ w: WKWebView, decidePolicyFor a: WKNavigationAction) async -> WKNavigationActionPolicy {
            guard let u = a.request.url, let home = Store.url else { return .cancel }
            if u.scheme == home.scheme, u.host == home.host, u.port == home.port, a.targetFrame != nil { return .allow }
            if ["http", "https"].contains(u.scheme) { await UIApplication.shared.open(u) }
            return .cancel
        }

        func webView(_ w: WKWebView, didFinish n: WKNavigation!) {
            ready = true
            app.link = nil
        }

        func webView(_ w: WKWebView, didFailProvisionalNavigation n: WKNavigation!, withError error: Error) {
            let code = (error as NSError).code
            if code == NSURLErrorCancelled && Store.authority == nil { return }
            app.trouble = [NSURLErrorCancelled, NSURLErrorServerCertificateUntrusted, NSURLErrorServerCertificateHasUnknownRoot, NSURLErrorServerCertificateHasBadDate].contains(code)
                ? "The server’s certificate isn’t the one this iPhone was paired with. If you reinstalled DenOps, pair again."
                : "Check that this iPhone is on the home network, or that your VPN is on."
        }

        func webViewWebContentProcessDidTerminate(_ w: WKWebView) { w.reload() }
    }
}
