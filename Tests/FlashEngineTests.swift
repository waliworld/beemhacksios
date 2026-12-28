import XCTest
import Network
@testable import PocketCore

/// Coverage for M4b (Core/Flash.swift FlashEngine + Core/Enet.swift await helpers): the
/// flash replay state machine driven end-to-end over loopback against a stateful fake MGU
/// that computes real SecurityAccess seeds/keys, plus unit checks of the pinned-sequence
/// predicates on the real recorded id7 material. No real car is touched.
final class FlashEngineTests: XCTestCase {

    private func asset(_ name: String) throws -> [UInt8] {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        return [UInt8](try Data(contentsOf: root.appendingPathComponent("Resources/flash/\(name)")))
    }

    private func id7Data() throws -> FlashData {
        try FlashData.build(name: "id7", vin: "WBA12345678901234", material: try asset("13_HEXDUMP.txt"))
    }

    // MARK: pinned-sequence predicates (no car)

    func testPinnedSequencePredicates() throws {
        let data = try id7Data()
        let n = data.frames.count
        XCTAssertEqual(n, 174)
        XCTAssertTrue(FlashEngine.isFinalReset(data, n - 1))
        XCTAssertFalse(FlashEngine.isFinalReset(data, n - 2))
        XCTAssertTrue(FlashEngine.isDfTailRoutine(data, n - 3))
        XCTAssertTrue(FlashEngine.isDfTailRoutine(data, n - 2))
        XCTAssertFalse(FlashEngine.isDfTailRoutine(data, 0))
        // the final three frames are the functional tail + reset
        XCTAssertEqual(data.frames[n - 3].payload, [0x31, 0x01, 0x0F, 0x0C, 0x00])
        XCTAssertEqual(data.frames[n - 2].payload, [0x31, 0x01, 0x10, 0x0F])
        XCTAssertEqual(data.frames[n - 1].payload, [0x11, 0x01])
    }

    // MARK: gates (no car)

    func testFlashLockedWithoutOperands() throws {
        let data = try id7Data()
        let engine = FlashEngine(client: EnetClient(host: "127.0.0.1", port: 1), operands: nil)
        XCTAssertThrowsError(try engine.run(data)) { XCTAssertTrue($0 is FlashError) }
    }

    func testFlashLockedByGate() throws {
        let data = try id7Data()
        let ops = try SecurityOperands(try asset("07_M7F1.bin"))
        let engine = FlashEngine(client: EnetClient(host: "127.0.0.1", port: 1), operands: ops, gate: { false })
        XCTAssertThrowsError(try engine.run(data)) { XCTAssertTrue($0 is FlashError) }
    }

    // MARK: end-to-end flash over loopback

    func testFlashEndToEndID7() throws {
        let data = try id7Data()
        let ops = try SecurityOperands(try asset("07_M7F1.bin"))
        let seed: [UInt8] = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18]
        // Both seed frames are level 0x11 -> key level 0x12; precompute the one expected key
        // so the fake verifies cryptographically without re-running the slow modexp twice.
        let expectedKey = try ops.computeKeyPayload(seed: seed, level: 0x12)
        let car = FlashCar(seed: seed, expectedKey: expectedKey)

        let gw = try FlashCarServer(car)
        defer { gw.stop() }
        let ready = expectation(description: "ready")
        gw.onReady = { ready.fulfill() }
        gw.start()
        wait(for: [ready], timeout: 5)

        let client = EnetClient(host: "127.0.0.1", port: gw.port)
        let done = expectation(description: "done")
        var result: FlashResult?
        var thrown: Error?
        DispatchQueue.global().async {
            do {
                try client.connect(timeout: 5)
                let engine = FlashEngine(client: client, operands: ops, gate: { true },
                                         responseTimeoutMs: 4000, testerPresentMs: 1, hardResetMs: 1,
                                         reachableWaitMs: 2000, reachablePollMs: 200)
                result = try engine.run(data)
            } catch { thrown = error }
            done.fulfill()
        }
        wait(for: [done], timeout: 180)
        client.close()
        if let thrown { throw thrown }

        let r = try XCTUnwrap(result)
        XCTAssertEqual(r.frames, 174)
        XCTAssertEqual(r.keys, 2)
        XCTAssertEqual(r.vin, "WBA12345678901234")
        XCTAssertEqual(r.variant, "A")
        XCTAssertTrue(car.unlocked)
        XCTAssertEqual(car.keyAccepts, 2)
    }
}

// MARK: - Stateful fake MGU for flashing

/// Responds to the pinned flash sequence generically by service id: returns a seed for
/// SecurityAccess, verifies the key against the precomputed expected payload, and echoes
/// positive responses for every other service so the engine's route/payload checks pass.
private final class FlashCar {
    let seed: [UInt8]
    let expectedKey: [UInt8]
    var unlocked = false
    var keyAccepts = 0

    init(seed: [UInt8], expectedKey: [UInt8]) { self.seed = seed; self.expectedKey = expectedKey }

    /// nil -> send nothing at all (suppressed tester-present); otherwise the diagnostic
    /// response payloads to relay back (the server adds the echo frame itself).
    func respond(_ req: [UInt8]) -> [[UInt8]]? {
        guard let sid = req.first else { return [[0x7F, 0x00, 0x10]] }
        switch sid {
        case 0x3E:
            if req.count > 1 && req[1] == 0x80 { return nil }    // suppressed tester-present
            return [[0x7E]]
        case 0x27:
            if req.count >= 100 {                                // sendKey (134 bytes)
                if req == expectedKey { unlocked = true; keyAccepts += 1; return [[0x67, req[1]]] }
                return [[0x7F, 0x27, 0x35]]                       // invalidKey
            }
            return [[0x67, req.count > 1 ? req[1] : 0x11] + seed] // seed request
        case 0x11:
            return [[0x51, req.count > 1 ? req[1] : 0x01]]        // ECUReset
        case 0x31:
            // RoutineControl: echo subfunction + routine id (3 bytes) for a positive 71
            let tail = Array(req.dropFirst().prefix(3))
            return [[0x71] + tail]
        case 0x22:
            return [[0x62] + Array(req.dropFirst().prefix(2))]
        case 0x2E:
            return [[0x6E] + Array(req.dropFirst().prefix(2))]
        default:
            return [[UInt8((Int(sid) + 0x40) & 0xFF)]]
        }
    }
}

private final class FlashCarServer {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake.flash.mgu")
    private let car: FlashCar
    var onReady: (() -> Void)?
    var port: UInt16 { listener.port?.rawValue ?? 0 }

    init(_ car: FlashCar) throws {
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
                        guard let resps = self.car.respond(f.payload) else { continue }
                        // Echo our own frame first (the real gateway does), so await_reset
                        // and await_one see the expected echo before the response.
                        if let echo = try? HsfzFrame(Enet.typeEcho, Enet.tester, f.dst, f.payload).raw() {
                            conn.send(content: Data(echo), completion: .contentProcessed { _ in })
                        }
                        for r in resps {
                            if let raw = try? HsfzFrame(Enet.typeDiag, Enet.mgu, Enet.tester, r).raw() {
                                conn.send(content: Data(raw), completion: .contentProcessed { _ in })
                            }
                        }
                    }
                }
            }
            if error == nil && !isComplete { self.serve(conn, parser: parser) }
        }
    }
}
