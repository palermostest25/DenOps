import Foundation
import LocalAuthentication
import Security

/// The server, its certificate and this phone's tokens. Tokens stay in the Keychain of this device and are never in a backup.
enum Store {
    private static let service = "io.github.palermostest25.denops"
    static var defaults = UserDefaults.standard

    static var url: URL? { defaults.url(forKey: "url") }
    static var authority: SecCertificate? { defaults.data(forKey: "ca").flatMap { SecCertificateCreateWithData(nil, $0 as CFData) } }
    static var last: Int {
        get { defaults.integer(forKey: "last") }
        set { defaults.set(newValue, forKey: "last") }
    }
    static var token: String? { read("token") }

    static func save(url: URL, authority: SecCertificate?, token: String, confirm: String) throws {
        forget()
        try add("token", token, [kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly])
        // Reading this one needs Face ID, Touch ID or the passcode. Without a passcode it can't be saved, so those approvals stay on the web.
        if let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, nil) { try? add("confirm", confirm, [kSecAttrAccessControl: access]) }
        defaults.set(url, forKey: "url")
        defaults.set(authority.map { SecCertificateCopyData($0) as Data }, forKey: "ca")
    }

    /// Asks the person, then returns the secret that proves to the server that they agreed.
    static func confirm() -> String? {
        let context = LAContext()
        context.localizedReason = "Confirm this change in DenOps."
        return read("confirm", [kSecUseAuthenticationContext: context])
    }

    static func forget() {
        for name in ["token", "confirm"] { SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: name] as CFDictionary) }
        for key in ["url", "ca", "last"] { defaults.removeObject(forKey: key) }
    }

    private static func add(_ name: String, _ value: String, _ more: [CFString: Any]) throws {
        let item = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: name, kSecValueData: Data(value.utf8)].merging(more) { a, _ in a }
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw Problem("This iPhone couldn’t store the key (\(status)).") }
    }

    private static func read(_ name: String, _ more: [CFString: Any] = [:]) -> String? {
        var out: CFTypeRef?
        let query = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: name, kSecReturnData: true].merging(more) { a, _ in a }
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }
}

struct Problem: LocalizedError {
    let text: String
    init(_ text: String) { self.text = text }
    var errorDescription: String? { text }
}
