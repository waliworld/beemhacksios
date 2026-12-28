import XCTest
import Network
import CryptoKit
@testable import PocketCore

/// Coverage for M4c (Core/Enroll.swift): the enrollment certificate built byte-for-byte
/// against the Python enroll.py output, the install-request wire format, challenge
/// decoding, and an end-to-end enroll over loopback against a fake MGU.
final class EnrollTests: XCTestCase {

    // Fixed challenge used to pin the deterministic certificate vector.
    private let challenge = "A1B2C3D4E5F607182938475665748392A0B1C2D3E4F500112233445566778899"

    private func assetText(_ name: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("Resources/flash/\(name)"), encoding: .utf8)
    }

    private func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

    private func buildCert() throws -> EnrolledCertificate {
        try Enroll.build(challenge: challenge,
                         enrollmentKeyPem: try assetText("01_PRIVATE_KEY.pem"),
                         pmoCertPem: try assetText("03_CERTIFICATE.pem"),
                         pmoKeyPem: try assetText("04_RSA_PRIVATE_KEY.pem"))
    }

    // MARK: byte-exact certificate vector

    func testCertificateVector() throws {
        let cert = try buildCert()
        XCTAssertEqual(cert.der.count, 1093)
        // SHA-256 of the full certificate DER produced by mgu7/enroll.py on the same
        // assets + challenge (PKCS#1 v1.5 signing is deterministic, so it must match).
        let digest = hex(Array(SHA256.hash(data: Data(cert.der))))
        XCTAssertEqual(digest, "dc93fa1cdc30eccc7432390fdbdc18cb68c9144c125c487fbdb0bfc6c8e7e0ed")
        XCTAssertTrue(cert.pem.hasPrefix("-----BEGIN CERTIFICATE-----\r\n"))
        XCTAssertTrue(cert.pem.hasSuffix("-----END CERTIFICATE-----\r\n"))
    }

    func testCertRejectsBadChallenge() throws {
        let k1 = try assetText("01_PRIVATE_KEY.pem"), c3 = try assetText("03_CERTIFICATE.pem"), k4 = try assetText("04_RSA_PRIVATE_KEY.pem")
        XCTAssertThrowsError(try Enroll.build(challenge: "tooshort", enrollmentKeyPem: k1, pmoCertPem: c3, pmoKeyPem: k4))
        XCTAssertThrowsError(try Enroll.build(challenge: challenge, enrollmentKeyPem: k1, pmoCertPem: "not a cert", pmoKeyPem: k4))
    }

    // MARK: install request wire format

    func testInstallRequestFormat() throws {
        let cert = try buildCert()
        let pmo = try assetText("03_CERTIFICATE.pem")
        let req = Enroll.buildInstallRequest(cert: cert, pmoCertPem: pmo)
        XCTAssertEqual(Array(req.prefix(4)), [0x31, 0x01, 0xA0, 0xFD])
        // both PEMs follow, CRLF-normalised and concatenated
        let body = Array(req.dropFirst(4))
        XCTAssertEqual(body, Enroll.crlf(Array(cert.pem.utf8)) + Enroll.crlf(Array(pmo.utf8)))
        // CRLF normalisation: every LF is preceded by CR
        for i in body.indices where body[i] == 0x0A { XCTAssertTrue(i > 0 && body[i - 1] == 0x0D) }
    }

    // MARK: challenge decoding

    func testChallengeExtraction() throws {
        var payload: [UInt8] = [0x71, 0x01, 0xA6, 0x71]       // routine echo (non-hex-ascii)
        payload += Array(challenge.utf8)
        XCTAssertEqual(try Enroll.extractChallengeText(payload), challenge)
        XCTAssertThrowsError(try Enroll.extractChallengeText(Array("ABCD".utf8)))
    }

    func testDerIntMinimal() {
        XCTAssertEqual(DER.intFromContent([0x02]), [0x02, 0x01, 0x02])
        XCTAssertEqual(DER.intFromContent([0x01, 0xA9]), [0x02, 0x02, 0x01, 0xA9])
        XCTAssertEqual(DER.intFromContent([0x00, 0x00, 0x05]), [0x02, 0x01, 0x05])   // strip leading zeros
        XCTAssertEqual(DER.intFromContent([0x80]), [0x02, 0x02, 0x00, 0x80])         // add sign byte
    }

    // MARK: end-to-end enroll over loopback

    func testEnrollEndToEnd() throws {
        let car = EnrollCar(challenge: challenge)
        let gw = try EnrollCarServer(car)
        defer { gw.stop() }
        let ready = expectation(description: "ready")
        gw.onReady = { ready.fulfill() }
        gw.start()
        wait(for: [ready], timeout: 5)

        let client = EnetClient(host: "127.0.0.1", port: gw.port)
        let done = expectation(description: "done")
        var got: String?
        var status: UInt8?
        var readback = false
        var thrown: Error?
        DispatchQueue.global().async {
            do {
                try client.connect(timeout: 5)
                let ch = try Enroll.readChallenge(client)
                got = ch
                let cert = try Enroll.build(challenge: ch,
                                            enrollmentKeyPem: try self.assetText("01_PRIVATE_KEY.pem"),
                                            pmoCertPem: try self.assetText("03_CERTIFICATE.pem"),
                                            pmoKeyPem: try self.assetText("04_RSA_PRIVATE_KEY.pem"))
                status = try Enroll.installCertificate(client, cert: cert, pmoCertPem: try self.assetText("03_CERTIFICATE.pem"))
                readback = Enroll.readbackCertificateAddress(client, retries: 2, backoff: 0.05)
            } catch { thrown = error }
            done.fulfill()
        }
        wait(for: [done], timeout: 20)
        client.close()
        if let thrown { throw thrown }

        XCTAssertEqual(got, challenge)
        XCTAssertEqual(status, Enroll.routineStatusOK)
        XCTAssertTrue(readback)
        XCTAssertTrue(car.installed)
    }
}

// MARK: - Fake MGU for enrollment

private final class EnrollCar {
    let challenge: String
    var installed = false
    init(challenge: String) { self.challenge = challenge }

    func respond(_ req: [UInt8]) -> [UInt8]? {
        if req == Enroll.routineChallenge {
            return [0x71, 0x01, 0xA6, 0x71] + Array(challenge.utf8)
        }
        if req.count >= 4, Array(req.prefix(4)) == Enroll.routineInstall {
            installed = true
            return [0x71, 0x01, 0xA0, 0xFD, Enroll.routineStatusOK]
        }
        if req == Enroll.didReadback {
            return installed ? [0x62, 0x17, 0x2A, 0x01] : [0x7F, 0x22, 0x31]
        }
        return nil
    }
}

private final class EnrollCarServer {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake.enroll.mgu")
    private let car: EnrollCar
    var onReady: (() -> Void)?
    var port: UInt16 { listener.port?.rawValue ?? 0 }

    init(_ car: EnrollCar) throws {
        self.car = car
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        self.listener = try NWListener(using: params)
    }

    func start() {
        listener.stateUpdateHandler = { [weak self] state in if case .ready = state { self?.onReady?() } }
        listener.newConnectionHandler = { [weak self] conn in
            guard let self else { return }
            conn.start(queue: self.queue)
            self.serve(conn, parser: HsfzParser())
        }
        listener.start(queue: queue)
    }

    func stop() { listener.cancel() }

    private func serve(_ conn: NWConnection, parser: HsfzParser) {
        var parser = parser
        conn.receive(minimumIncompleteLength: 1, maximumLength: 262_144) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                parser.feed(Array(data))
                if let frames = try? parser.drain() {
                    for f in frames where f.type == Enet.typeDiag {
                        if let reply = self.car.respond(f.payload),
                           let raw = try? HsfzFrame(Enet.typeDiag, Enet.mgu, Enet.tester, reply).raw() {
                            conn.send(content: Data(raw), completion: .contentProcessed { _ in })
                        }
                    }
                }
            }
            if error == nil && !isComplete { self.serve(conn, parser: parser) }
        }
    }
}
