import Foundation
import UIKit

/// Calls to the paired server. While pairing, `pin` picks its authority out of the certificate chain.
final class Api: NSObject, URLSessionDelegate {
    private let base: URL, token: String?, pin: String
    private(set) var authority: SecCertificate?
    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)

    init(base: URL, token: String?, authority: SecCertificate?, pin: String = "") {
        self.base = base
        self.token = token
        self.authority = authority
        self.pin = pin
    }

    static var paired: Api? { Store.url.flatMap { u in Store.token.map { Api(base: u, token: $0, authority: Store.authority) } } }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        if !pin.isEmpty, authority == nil, let t = challenge.protectionSpace.serverTrust {
            guard let found = Trust.chain(t).first(where: { Trust.sha256($0) == pin }) else { return (.cancelAuthenticationChallenge, nil) }
            authority = found
        }
        return Trust.answer(challenge, authority: authority)
    }

    func call(_ path: String, _ body: [String: Any]? = nil) async throws -> [String: Any] {
        defer { session.finishTasksAndInvalidate() }
        var r = URLRequest(url: URL(string: path, relativeTo: base)!, timeoutInterval: 15)
        if let token { r.setValue("Bearer " + token, forHTTPHeaderField: "Authorization") }
        if let body {
            r.httpMethod = "POST"
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            r.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, answer) = try await session.data(for: r)
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        let code = (answer as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(code) else { throw Problem(json["detail"] as? String ?? "DenOps answered with an error (\(code)).") }
        return json
    }

    static func pair(_ link: Link) async throws {
        let api = Api(base: link.url, token: nil, authority: nil, pin: link.pin)
        let r: [String: Any]
        do { r = try await api.call("/api/pair", ["code": link.code, "name": UIDevice.current.name]) } catch is URLError {
            throw Problem("That server can’t be reached, or it isn’t the one in the code. Check that this iPhone is on the home network and that DenOps may use the local network in Settings.")
        }
        guard let token = r["token"] as? String, let confirm = r["confirm"] as? String else { throw Problem("That isn’t a DenOps server.") }
        try Store.save(url: link.url, authority: api.authority, token: token, confirm: confirm)
        Store.last = (try? await Api.paired?.call("/api/alerts"))?["last"] as? Int ?? 0
    }
}
