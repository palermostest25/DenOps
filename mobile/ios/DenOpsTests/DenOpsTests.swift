import XCTest
@testable import DenOps

final class DenOpsTests: XCTestCase {
    let pin = String(repeating: "a1", count: 32)

    func cert(_ name: String) throws -> SecCertificate {
        let text = try String(contentsOf: XCTUnwrap(Bundle(for: Self.self).url(forResource: name, withExtension: "pem")), encoding: .utf8)
        let der = try XCTUnwrap(Data(base64Encoded: text.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()))
        return try XCTUnwrap(SecCertificateCreateWithData(nil, der as CFData))
    }

    func trust(_ names: String...) throws -> SecTrust {
        var t: SecTrust?
        SecTrustCreateWithCertificates(try names.map(cert) as CFArray, SecPolicyCreateBasicX509(), &t)
        return try XCTUnwrap(t)
    }

    func testReadsAPairingCode() {
        let l = Link("denops://pair?url=https%3A%2F%2F192.0.2.10%3A8443&code=ABCDE23456&pin=\(pin)")
        XCTAssertEqual(l?.url.absoluteString, "https://192.0.2.10:8443")
        XCTAssertEqual(l?.code, "ABCDE23456")
    }

    func testRefusesAnythingElse() {
        for bad in ["", "https://example.com", "denops://open?url=x", "denops://pair", "denops://pair?url=http%3A%2F%2F192.0.2.10&code=ABCDE23456&pin=\(pin)", "denops://pair?url=https%3A%2F%2Fa%40b.example&code=ABCDE23456&pin=\(pin)",
                    "denops://pair?url=https%3A%2F%2F192.0.2.10%2Fx&code=ABCDE23456&pin=\(pin)", "denops://pair?url=https%3A%2F%2F192.0.2.10&code=ABC&pin=\(pin)", "denops://pair?url=https%3A%2F%2F192.0.2.10&code=ABCDE23456&pin=zz"] {
            XCTAssertNil(Link(bad), bad)
        }
    }

    func testTrustsOnlyThePairedServer() throws {
        let ca = try cert("ca")
        XCTAssertTrue(Trust.check(try trust("server", "ca"), authority: ca, host: "192.0.2.10"))
        XCTAssertFalse(Trust.check(try trust("server", "ca"), authority: ca, host: "192.0.2.11"))
        XCTAssertFalse(Trust.check(try trust("server", "ca"), authority: try cert("other-ca"), host: "192.0.2.10"))
    }

    func testKeepsAndForgetsTheToken() throws {
        try Store.save(url: URL(string: "https://192.0.2.10")!, authority: try cert("ca"), token: "t", confirm: "c")
        XCTAssertEqual(Store.token, "t")
        XCTAssertNotNil(Store.authority)
        Store.forget()
        XCTAssertNil(Store.token)
        XCTAssertNil(Store.url)
    }
}
