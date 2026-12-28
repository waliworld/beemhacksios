import XCTest
import Network
import Security
@testable import PocketCore

/// Coverage for M3 (Core/Signer.swift + Core/Restore.swift): the RSA 27 02 signer and
/// an end-to-end coding restore against a stateful fake MGU that verifies the signature
/// before unlocking, writes the coding, and reports the CAFD read-back.
final class RestoreTests: XCTestCase {

    private let seed: [UInt8] = [0x27, 0x36, 0xB0, 0xC6, 0xC1, 0x1A, 0x55, 0x4F]

    // MARK: signer

    func testBenchSignAndVerify() throws {
        let (signer, pub) = try BenchKey.generate()
        let payload = try signer.sign(seed: seed)
        XCTAssertEqual(payload.count, 132)
        XCTAssertEqual(Array(payload.prefix(4)), [0x00, 0x00, 0x00, 0x20])
        XCTAssertTrue(BenchKey.verify(seed: seed, payload: payload, publicKey: pub))
        XCTAssertFalse(BenchKey.verify(seed: [0, 0, 0, 0, 0, 0, 0, 1], payload: payload, publicKey: pub))
        var tampered = payload; tampered[20] ^= 0xFF
        XCTAssertFalse(BenchKey.verify(seed: seed, payload: tampered, publicKey: pub))
    }

    func testSignerDERRoundTrip() throws {
        let (signer, pub) = try BenchKey.generate()
        let der = try signer.externalDER()
        let reloaded = try RSASigner.fromDER(der)
        let payload = try reloaded.sign(seed: seed)
        XCTAssertTrue(BenchKey.verify(seed: seed, payload: payload, publicKey: pub))
    }

    // MARK: restore gate without a car

    func testExpectedCafds() {
        let snap = Self.snapshot()
        XCTAssertEqual(CodingRestore.expectedCafds(snap), ["CAFD_00000011_003_019_005"])
    }

    // MARK: end-to-end restore over loopback

    func testRestoreEndToEnd() throws {
        let (signer, pub) = try BenchKey.generate()
        let car = RestoreCar(publicKey: pub, svkCafd: [0x05, 0x00, 0x00, 0x00, 0x11, 0x03, 0x13, 0x05])
        try withConnectedClient(car) { client in
            let report = try CodingRestore.restore(client, backup: Self.snapshot(), signer: signer, confirm: true)
            XCTAssertEqual(report.written, [0x3000, 0x3001])
            XCTAssertTrue(report.failed.isEmpty)
            XCTAssertEqual(report.cafdRestored, true)
            XCTAssertTrue(report.safeForStore)
            XCTAssertEqual(car.stored[0x3000], [0xAA, 0xBB])
            XCTAssertEqual(car.stored[0x3001], [0x01, 0x02, 0x03])
            XCTAssertTrue(car.unlocked)
        }
    }

    func testRestoreRefusesWithoutSigner() throws {
        let (_, pub) = try BenchKey.generate()
        let car = RestoreCar(publicKey: pub, svkCafd: [0x05, 0x00, 0x00, 0x00, 0x11, 0x03, 0x13, 0x05])
        try withConnectedClient(car) { client in
            XCTAssertThrowsError(try CodingRestore.restore(client, backup: Self.snapshot(), signer: nil, confirm: true)) { error in
                XCTAssertTrue(error is CodingError)
            }
            XCTAssertTrue(car.stored.isEmpty)      // nothing was written
            XCTAssertFalse(car.unlocked)
        }
    }

    func testRestoreDryRunWritesNothing() throws {
        let (_, pub) = try BenchKey.generate()
        let car = RestoreCar(publicKey: pub, svkCafd: [0x05, 0x00, 0x00, 0x00, 0x11, 0x03, 0x13, 0x05])
        try withConnectedClient(car) { client in
            let report = try CodingRestore.restore(client, backup: Self.snapshot(), signer: nil, confirm: false, dryRun: true)
            XCTAssertTrue(report.dryRun)
            XCTAssertEqual(report.written, [0x3000, 0x3001])
            XCTAssertNil(report.cafdRestored)
            XCTAssertTrue(car.stored.isEmpty)
            XCTAssertFalse(car.unlocked)
        }
    }

    // MARK: helpers

    private static func snapshot() -> CodingSnapshot {
        let cafd = SvkRecord(type: 5, name: "CAFD", version: 0x11, trip: [3, 19, 5])
        return CodingSnapshot(
            taken: "20261228T000000", gateway: "auto", arch: "id7", vin: "WBA12345678901234",
            svkSummary: cafd.text, svk: [cafd], cafdRecords: [cafd], isSupportedMgu: true,
            mguIp: nil, dtcs: nil,
            coding: (cafd: "00000011", version: "003.019.005", dids: [(0x3000, [0xAA, 0xBB]), (0x3001, [0x01, 0x02, 0x03])]),
            ncdCaptured: true, ncdProtocol: "confirmed"
        )
    }

    private func withConnectedClient(_ car: RestoreCar, _ body: @escaping (EnetClient) throws -> Void) throws {
        let gw = try RestoreCarServer(car)
        defer { gw.stop() }
        let ready = expectation(description: "ready")
        gw.onReady = { ready.fulfill() }
        gw.start()
        wait(for: [ready], timeout: 5)

        let client = EnetClient(host: "127.0.0.1", port: gw.port)
        let done = expectation(description: "done")
        var thrown: Error?
        DispatchQueue.global().async {
            do { try client.connect(timeout: 5); try body(client) } catch { thrown = error }
            done.fulfill()
        }
        wait(for: [done], timeout: 25)
        client.close()
        if let thrown { throw thrown }
    }
}

// MARK: - Stateful fake MGU for restore

/// Verifies the 27 02 signature against a trusted public key before unlocking, then
/// records 2E writes and serves them back on 0x22, mirroring installer/tests/fake_enet.py.
private final class RestoreCar {
    let publicKey: SecKey
    let svkCafd: [UInt8]
    let seed: [UInt8] = [0x27, 0x36, 0xB0, 0xC6, 0xC1, 0x1A, 0x55, 0x4F]
    var unlocked = false
    var stored: [UInt16: [UInt8]] = [:]

    init(publicKey: SecKey, svkCafd: [UInt8]) { self.publicKey = publicKey; self.svkCafd = svkCafd }

    func respond(_ req: [UInt8]) -> [UInt8]? {
        if req.first == 0x10 { return [0x50] + Array(req.dropFirst()) }
        if req == [0x27, 0x01, 0xFF, 0xFF, 0xFF, 0xFF] { return [0x67, 0x01] + seed }
        if req.count >= 2, req[0] == 0x27, req[1] == 0x02 {
            let payload = Array(req.dropFirst(2))
            if BenchKey.verify(seed: seed, payload: payload, publicKey: publicKey) {
                unlocked = true
                return [0x67, 0x02]
            }
            return [0x7F, 0x27, 0x35]   // invalidKey
        }
        if req.count == 3, req[0] == 0x22 {
            if req[1] == 0xF1 && req[2] == 0x01 { return [0x62, 0xF1, 0x01] + svkCafd }
            let did = UInt16(req[1]) << 8 | UInt16(req[2])
            if let d = stored[did] { return [0x62, req[1], req[2]] + d }
            return [0x7F, 0x22, 0x31]   // requestOutOfRange -> end of block
        }
        if req.count >= 3, req[0] == 0x2E {
            guard unlocked else { return [0x7F, 0x2E, 0x33] }   // securityAccessDenied
            let did = UInt16(req[1]) << 8 | UInt16(req[2])
            stored[did] = Array(req.dropFirst(3))
            return [0x6E, req[1], req[2]]
        }
        if req == [0x31, 0x01, 0x0F, 0x01] { return [0x71, 0x01, 0x0F, 0x01] }
        if req.first == 0x11 { return [0x51] + Array(req.dropFirst()) }
        if req.first == 0x14 { return [0x54] }
        return nil
    }
}

private final class RestoreCarServer {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake.restore.mgu")
    private let car: RestoreCar
    var onReady: (() -> Void)?
    var port: UInt16 { listener.port?.rawValue ?? 0 }

    init(_ car: RestoreCar) throws {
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
