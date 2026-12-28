import XCTest
import Network
@testable import PocketCore

/// Unit coverage for the native HSFZ/ENET core (Core/Enet.swift): framing, UDS
/// reject/echo verification, the receive profiles, and an end-to-end request round
/// trip against an in-process fake gateway on loopback (no car, no Local Network).
final class EnetTests: XCTestCase {

    // MARK: framing

    func testFrameRoundTrip() throws {
        let f = HsfzFrame(Enet.typeDiag, Enet.tester, Enet.mgu, [0x22, 0xF1, 0x90])
        let raw = try f.raw()
        // length = src+dst+payload = 5; header = 00 00 00 05 00 01, then F4 63 22 F1 90
        XCTAssertEqual(raw, [0, 0, 0, 5, 0, 1, 0xF4, 0x63, 0x22, 0xF1, 0x90])
        let back = try HsfzFrame.parse(raw[...])
        XCTAssertEqual(back, f)
        XCTAssertEqual(try HsfzFrame.totalLength(raw[0..<6]), raw.count)
    }

    func testFrameRejectsBadLength() {
        XCTAssertThrowsError(try HsfzFrame.parse([0, 0, 0, 1, 0, 1, 0xF4][...]))      // length < 2
        XCTAssertThrowsError(try HsfzFrame.totalLength([0, 0][...]))                   // short header
        XCTAssertThrowsError(try HsfzFrame.parse([0, 0, 0, 5, 0, 1, 0xF4, 0x63][...])) // body short
    }

    // MARK: streaming parser

    func testParserHandlesSplitAndMultipleFrames() throws {
        let a = try HsfzFrame(Enet.typeDiag, Enet.mgu, Enet.tester, [0x62, 0xF1, 0x90, 0x41]).raw()
        let b = try HsfzFrame(Enet.typeEcho, Enet.mgu, Enet.tester, [0x00]).raw()
        var p = HsfzParser()
        // Feed a partial header: nothing complete yet.
        p.feed(Array(a[0..<3]))
        XCTAssertTrue(try p.drain().isEmpty)
        // Feed the rest of A plus all of B concatenated: both come out, in order.
        p.feed(Array(a[3...]) + b)
        let frames = try p.drain()
        XCTAssertEqual(frames.count, 2)
        XCTAssertEqual(frames[0].type, Enet.typeDiag)
        XCTAssertEqual(frames[0].payload, [0x62, 0xF1, 0x90, 0x41])
        XCTAssertEqual(frames[1].type, Enet.typeEcho)
        XCTAssertTrue(try p.drain().isEmpty)
    }

    // MARK: UDS response

    func testUdsPositiveAndEcho() throws {
        let ok = UdsResponse([0x62, 0xF1, 0x90] + Array("WBA".utf8))
        XCTAssertFalse(ok.negative)
        XCTAssertNoThrow(try ok.require([0x22, 0xF1, 0x90]))
        // Routine control echoes subfunction + 2-byte id (3 bytes).
        let routine = UdsResponse([0x71, 0x01, 0x0F, 0x01, 0x00])
        XCTAssertNoThrow(try routine.require([0x31, 0x01, 0x0F, 0x01]))
    }

    func testUdsEchoMismatchRejected() {
        let wrongDid = UdsResponse([0x62, 0xF1, 0x91])
        XCTAssertThrowsError(try wrongDid.require([0x22, 0xF1, 0x90])) { error in
            XCTAssertTrue(error is UdsReject)
        }
    }

    func testUdsWrongServiceRejected() {
        let wrong = UdsResponse([0x59, 0x02, 0xFF])
        XCTAssertThrowsError(try wrong.require([0x22, 0xF1, 0x90]))
    }

    func testUdsNegativeAndPending() {
        let neg = UdsResponse([0x7F, 0x22, 0x31])
        XCTAssertTrue(neg.negative)
        XCTAssertFalse(neg.isPending)
        XCTAssertEqual(neg.nrc, 0x31)
        XCTAssertThrowsError(try neg.require([0x22, 0xF1, 0x90])) { error in
            guard let r = error as? UdsReject else { return XCTFail("expected UdsReject") }
            XCTAssertEqual(r.sid, 0x22)
            XCTAssertEqual(r.nrc, 0x31)
        }
        let pending = UdsResponse([0x7F, 0x22, 0x78])
        XCTAssertTrue(pending.isPending)
    }

    func testMatchAndRequireResponse() throws {
        let diag = HsfzFrame(Enet.typeDiag, Enet.mgu, Enet.tester, [0x62, 0xF1, 0x90, 0x41])
        let echo = HsfzFrame(Enet.typeEcho, Enet.mgu, Enet.tester, [0x00])
        XCTAssertNil(matchResponse([echo], src: Enet.mgu))
        let x = matchResponse([echo, diag], src: Enet.mgu)
        XCTAssertEqual(x?.data, [0x62, 0xF1, 0x90, 0x41])
        XCTAssertNoThrow(try requireResponse([diag], request: [0x22, 0xF1, 0x90], src: Enet.mgu))
        XCTAssertThrowsError(try requireResponse([echo], request: [0x22, 0xF1, 0x90], src: Enet.mgu)) // missing
    }

    // MARK: profiles

    func testProfilesMatchPython() {
        XCTAssertEqual(EnetProfile.main.overallMs, 8001)
        XCTAssertEqual(EnetProfile.main.quietMs, 251)
        XCTAssertEqual(EnetProfile.readIP.overallMs, 2001)
        XCTAssertEqual(EnetProfile.advanced.sleepMs, 1)
        XCTAssertTrue(EnetProfile.advanced.requireComplete)
        XCTAssertTrue(EnetProfile.flashTail.requireComplete)
        XCTAssertFalse(EnetProfile.svk.requireComplete)
        XCTAssertEqual(EnetProfile.main.slice, 0.1, accuracy: 1e-9)
        XCTAssertEqual(EnetProfile.readIP.quiet, 0.201, accuracy: 1e-9)
    }

    // MARK: end-to-end over loopback

    func testLoopbackRequestRoundTrip() throws {
        let vin = "WBA12345678901234"
        let gw = try FakeGateway { request in
            // Answer a VIN read (0x22 F1 90) with the positive response frame.
            guard request.starts(with: [0x22, 0xF1, 0x90]) else { return nil }
            return [0x62, 0xF1, 0x90] + Array(vin.utf8)
        }
        defer { gw.stop() }
        let ready = expectation(description: "listener ready")
        gw.onReady = { ready.fulfill() }
        gw.start()
        wait(for: [ready], timeout: 5)

        let client = EnetClient(host: "127.0.0.1", port: gw.port)
        let done = expectation(description: "request round trip")
        var captured: Result<[HsfzFrame], Error>!
        DispatchQueue.global().async {
            do {
                try client.connect(timeout: 5)
                let frames = try client.request(Enet.mgu, [0x22, 0xF1, 0x90], .readIP)
                captured = .success(frames)
            } catch {
                captured = .failure(error)
            }
            done.fulfill()
        }
        wait(for: [done], timeout: 10)
        client.close()

        switch captured! {
        case .failure(let error):
            XCTFail("round trip failed: \(error.localizedDescription)")
        case .success(let frames):
            let x = try requireResponse(frames, request: [0x22, 0xF1, 0x90], src: Enet.mgu)
            XCTAssertNotNil(x)
            let body = Array(x!.data.dropFirst(3))
            XCTAssertEqual(String(bytes: body, encoding: .ascii), vin)
        }
    }
}

// MARK: - In-process fake ENET gateway (loopback only)

/// Minimal HSFZ responder used by the round-trip test. Accepts one TCP connection,
/// parses incoming diagnostic frames, and replies with a framed response from `handler`.
private final class FakeGateway {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake.enet.gateway")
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
        listener.stateUpdateHandler = { [weak self] state in
            if case .ready = state { self?.onReady?() }
        }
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
