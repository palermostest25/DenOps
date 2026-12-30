import CryptoKit
import Foundation
import Security

/// Trusts one DenOps server: its certificate must be signed by the private authority this phone was paired with.
enum Trust {
    static func sha256(_ c: SecCertificate) -> String { SHA256.hash(data: SecCertificateCopyData(c) as Data).map { String(format: "%02x", $0) }.joined() }

    static func chain(_ t: SecTrust) -> [SecCertificate] { SecTrustCopyCertificateChain(t) as? [SecCertificate] ?? [] }

    /// Validity dates, the address and the signature are all checked by the system, against this one authority only.
    static func check(_ t: SecTrust, authority: SecCertificate, host: String) -> Bool {
        SecTrustSetPolicies(t, SecPolicyCreateSSL(true, host as CFString))
        SecTrustSetAnchorCertificates(t, [authority] as CFArray)
        SecTrustSetAnchorCertificatesOnly(t, true)
        return SecTrustEvaluateWithError(t, nil)
    }

    static func answer(_ challenge: URLAuthenticationChallenge, authority: SecCertificate?) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust, let t = challenge.protectionSpace.serverTrust, let authority else { return (.performDefaultHandling, nil) }
        return check(t, authority: authority, host: challenge.protectionSpace.host) ? (.useCredential, URLCredential(trust: t)) : (.cancelAuthenticationChallenge, nil)
    }
}
