import Foundation

/// What the pairing QR code carries: denops://pair?url=…&code=…&pin=…
struct Link: Equatable, Identifiable {
    let url: URL, code: String, pin: String
    var id: String { url.absoluteString + code }

    init?(_ text: String) {
        guard let c = URLComponents(string: text.trimmingCharacters(in: .whitespacesAndNewlines)), c.scheme == "denops", c.host == "pair" else { return nil }
        let q = Dictionary((c.queryItems ?? []).map { ($0.name, $0.value ?? "") }, uniquingKeysWith: { a, _ in a })
        let code = (q["code"] ?? "").uppercased().filter { $0.isLetter || $0.isNumber }, pin = q["pin"] ?? ""
        guard let u = URLComponents(string: q["url"] ?? ""), u.scheme == "https", let host = u.host, !host.isEmpty, u.path.isEmpty, u.user == nil, u.query == nil, let url = u.url,
              code.count == 10, pin.isEmpty || (pin.count == 64 && pin.allSatisfy { "0123456789abcdef".contains($0) }) else { return nil }
        self.url = url
        self.code = code
        self.pin = pin
    }
}
