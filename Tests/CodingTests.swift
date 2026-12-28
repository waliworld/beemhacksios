import XCTest
import Network
@testable import PocketCore

/// Coverage for M2 (Core/Coding.swift): the S-record writer is asserted byte-identical
/// to installer/srec.py output, SVK parsing matches mgu7/diag.py, and a full read-only
/// coding backup runs end-to-end against an in-process fake MGU on loopback.
final class CodingTests: XCTestCase {

    // MARK: S-record / .ncd (byte-identical to installer/srec.py)

    func testWriteNcdByteIdentical() throws {
        // Vector generated from the real Python srec.write_ncd(0x12345678, (3,19,5), ...).
        let didData: [(UInt16, [UInt8])] = [
            (0x3000, [0x01, 0x02, 0x03]),
            (0x3001, (0..<40).map { UInt8($0) }),   // 40 bytes -> two S2 records (32 + 8)
        ]
        let expected = [
            "S00A000012345678031305C6",
            "S207300000010203C2",
            "S224300100000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1FBA",
            "S20C300120202122232425262786",
            "S5030003F9",
        ].joined(separator: "\r\n") + "\r\n"
        XCTAssertEqual(try SRecord.writeNcd("12345678", "3.19.5", didData), expected)
        XCTAssertEqual(SRecord.ncdFilename("12345678", "3.19.5"), "CAFD_12345678_003_019_005.ncd")
        XCTAssertEqual(SRecord.ncdFilename("CAFD_00000011", "003.019.005"), "CAFD_00000011_003_019_005.ncd")
    }

    func testChecksum() {
        // SREC one's-complement checksum = 0xFF - (sum(body) & 0xFF).
        XCTAssertEqual(SRecord.checksum([0x0A, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x03, 0x13, 0x05]), 0xC6)
        XCTAssertEqual(SRecord.checksum([0x03, 0x00, 0x03]), 0xF9)
    }

    // MARK: SVK parsing

    func testParseSvk() throws {
        let payload: [UInt8] =
            [0x62, 0xF1, 0x01] +
            [0x05, 0x00, 0x00, 0x00, 0x11, 0x03, 0x13, 0x05] +   // CAFD 00000011 / 003.019.005
            [0x06, 0x00, 0x00, 0x3F, 0x36, 0x00, 0x00, 0x00] +   // BTLD 00003F36 (supported MGU)
            [0x01, 0x00, 0x00, 0xAB, 0xCD, 0x01, 0x02, 0x03]     // HWEL 0000ABCD
        let svk = try parseSvk(payload)
        XCTAssertEqual(svk.records.count, 3)
        let cafd = svk.find("CAFD")
        XCTAssertEqual(cafd?.versionHex, "00000011")
        XCTAssertEqual(cafd?.tripText, "003.019.005")
        XCTAssertEqual(svk.find("BTLD")?.versionHex, "00003F36")
        XCTAssertTrue(svk.isSupportedMgu)
        XCTAssertTrue(svk.summary.contains("CAFD 00000011_003.019.005"))
    }

    func testParseSvkRejectsGarbage() {
        XCTAssertThrowsError(try parseSvk([0x12, 0x34, 0x56]))   // no 62 F1 01
    }

    func testIsWipedCafd() {
        XCTAssertTrue(CodingBackup.isWipedCafd("FFFFFFFF"))
        XCTAssertTrue(CodingBackup.isWipedCafd(""))
        XCTAssertTrue(CodingBackup.isWipedCafd(nil))
        XCTAssertFalse(CodingBackup.isWipedCafd("00000011"))
    }

    // MARK: end-to-end backup over loopback

    func testLoopbackCodingBackup() throws {
        let vin = "WBA12345678901234"
        let svkBody: [UInt8] =
            [0x05, 0x00, 0x00, 0x00, 0x11, 0x03, 0x13, 0x05] +   // CAFD 00000011 / 003.019.005
            [0x06, 0x00, 0x00, 0x3F, 0x36, 0x00, 0x00, 0x00]     // BTLD (supported)

        let gw = try MguFake { req in
            if req.first == 0x10 { return [0x50] + Array(req.dropFirst()) }   // DiagSessionControl positive
            if req == [0x22, 0xF1, 0x90] { return [0x62, 0xF1, 0x90] + Array(vin.utf8) }
            if req == [0x22, 0xF1, 0x01] { return [0x62, 0xF1, 0x01] + svkBody }
            if req == [0x22, 0x17, 0x2A] { return [0x62, 0x17, 0x2A, 0x00] + [UInt8](repeating: 0x0A, count: 12) }
            if req == [0x19, 0x02, 0x0C] { return [0x59, 0x02, 0xFF, 0x00, 0x11, 0x22] }
            if req == [0x22, 0x30, 0x00] { return [0x62, 0x30, 0x00, 0xAA, 0xBB] }
            if req == [0x22, 0x30, 0x01] { return [0x62, 0x30, 0x01, 0x01, 0x02, 0x03] }
            if req == [0x22, 0x30, 0x02] { return [0x7F, 0x22, 0x31] }         // out of range -> end of block
            return nil
        }
        defer { gw.stop() }
        let ready = expectation(description: "ready")
        gw.onReady = { ready.fulfill() }
        gw.start()
        wait(for: [ready], timeout: 5)

        let client = EnetClient(host: "127.0.0.1", port: gw.port)
        let done = expectation(description: "backup")
        var captured: Result<CodingSnapshot, Error>!
        DispatchQueue.global().async {
            do {
                try client.connect(timeout: 5)
                captured = .success(try CodingBackup.capture(client))
            } catch {
                captured = .failure(error)
            }
            done.fulfill()
        }
        wait(for: [done], timeout: 20)
        client.close()

        switch captured! {
        case .failure(let error):
            XCTFail("backup failed: \(error.localizedDescription)")
        case .success(let snap):
            XCTAssertEqual(snap.vin, vin)
            XCTAssertTrue(snap.isSupportedMgu)
            XCTAssertEqual(snap.cafdRecords.first?.versionHex, "00000011")
            XCTAssertTrue(snap.ncdCaptured)
            XCTAssertEqual(snap.ncdProtocol, "confirmed")
            XCTAssertEqual(snap.coding?.cafd, "00000011")
            XCTAssertEqual(snap.coding?.dids.count, 2)
            XCTAssertEqual(snap.coding?.dids.first?.0, 0x3000)
            XCTAssertEqual(snap.coding?.dids.first?.1, [0xAA, 0xBB])

            let ncd = try snap.ncdText()
            XCTAssertEqual(ncd?.name, "CAFD_00000011_003_019_005.ncd")

            // Manifest round-trips through JSON with the schema-3 shape.
            let obj = try JSONSerialization.jsonObject(with: snap.manifestData()) as? [String: Any]
            XCTAssertEqual(obj?["schema"] as? Int, 3)
            XCTAssertEqual(obj?["vin"] as? String, vin)
            let coding = obj?["coding"] as? [String: Any]
            let dids = coding?["dids"] as? [String: String]
            XCTAssertEqual(dids?["0x3000"], "aabb")
            XCTAssertEqual(dids?["0x3001"], "010203")
        }
    }
}

// MARK: - In-process fake MGU (loopback)

/// Routes incoming UDS requests through `handler`, replying with a framed MGU->tester
/// diagnostic response. Loopback only; no car, no Local Network.
private final class MguFake {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake.mgu")
    private let handler: ([UInt8]) -> [UInt8]?
    var onReady: (() -> Void)?
    var port: UInt16 { listener.port?.rawValue ?? 0 }

    init(handler: @escaping ([UInt8]) -> [UInt8]?) throws {
        self.handler = handler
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
                        if let reply = self.handler(f.payload),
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
