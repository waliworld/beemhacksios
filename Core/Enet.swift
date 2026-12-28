import Foundation
import Network

// Native HSFZ / ENET transport for the BMW MGU head unit over Wi-Fi (a DoIP-like
// framing on TCP 6801). Ported faithfully from tools/idrive7-8-ssh-root/mgu7/hsfz.py
// in the Bimmhacks repo so the on-car timing matches the proven desktop/box tooling.
//
// M1 scope: framing, UDS request/response (reject + echo verification), the receive
// timing profiles, and a synchronous EnetClient built on NWConnection (so iOS's
// Local Network permission flow still applies). The flash-only helpers (await_one /
// await_routine / await_reset) are deliberately left for M4.
//
// Threading: EnetClient.request(_:_:_:) blocks until the receive window closes, so it
// must be called off the main thread. A background receive pump feeds a shared buffer
// guarded by an NSCondition; request() drains and parses that buffer within the window.

// MARK: - Constants

enum Enet {
    static let port: UInt16 = 6801
    static let tester: UInt8 = 244      // 0xF4
    static let mgu: UInt8 = 99          // 0x63
    static let gateway: UInt8 = 223     // 0xDF
    static let typeDiag: UInt16 = 1
    static let typeEcho: UInt16 = 2
    static let typeReject: UInt16 = 255
    static let maxFrame = 1_048_576
    static let defaultGatewayHost = "169.254.0.2"
}

// MARK: - Errors

struct HsfzError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
    init(_ message: String) { self.message = message }
}

struct UdsReject: LocalizedError {
    let message: String
    let sid: UInt8
    let nrc: UInt8
    var errorDescription: String? { message }
    init(_ message: String, sid: UInt8 = 0, nrc: UInt8 = 0) {
        self.message = message; self.sid = sid; self.nrc = nrc
    }
}

// MARK: - HSFZ frame (mgu7/hsfz.py `T`)

struct HsfzFrame: Equatable {
    var type: UInt16
    var src: UInt8
    var dst: UInt8
    var payload: [UInt8]

    init(_ type: UInt16, _ src: UInt8, _ dst: UInt8, _ payload: [UInt8]) {
        self.type = type; self.src = src; self.dst = dst; self.payload = payload
    }

    /// Wire bytes: `>IH` length+type header (length counts src+dst+payload) then the body.
    func raw() throws -> [UInt8] {
        let bodyLen = 2 + payload.count
        if bodyLen > Enet.maxFrame { throw HsfzError("HSFZ frame exceeds the supported size.") }
        var out = [UInt8]()
        out.reserveCapacity(6 + bodyLen)
        let len = UInt32(bodyLen)
        out.append(UInt8((len >> 24) & 0xFF))
        out.append(UInt8((len >> 16) & 0xFF))
        out.append(UInt8((len >> 8) & 0xFF))
        out.append(UInt8(len & 0xFF))
        out.append(UInt8((type >> 8) & 0xFF))
        out.append(UInt8(type & 0xFF))
        out.append(src)
        out.append(dst)
        out.append(contentsOf: payload)
        return out
    }

    /// Parse one complete frame (header + exact body).
    static func parse(_ data: ArraySlice<UInt8>) throws -> HsfzFrame {
        let d = Array(data)
        if d.count < 8 { throw HsfzError("HSFZ frame is shorter than its header.") }
        let length = Int(d[0]) << 24 | Int(d[1]) << 16 | Int(d[2]) << 8 | Int(d[3])
        if length < 2 || length > Enet.maxFrame { throw HsfzError("HSFZ frame contains an invalid body length.") }
        if d.count != 6 + length { throw HsfzError("HSFZ frame length does not match its header.") }
        let type = UInt16(d[4]) << 8 | UInt16(d[5])
        return HsfzFrame(type, d[6], d[7], Array(d[8...]))
    }

    /// Total frame length (header + body) from the 6-byte header, for streaming reads.
    static func totalLength(_ header: ArraySlice<UInt8>) throws -> Int {
        let h = Array(header)
        if h.count < 6 { throw HsfzError("The ENET gateway returned a truncated HSFZ header.") }
        let length = Int(h[0]) << 24 | Int(h[1]) << 16 | Int(h[2]) << 8 | Int(h[3])
        if length < 2 || length > Enet.maxFrame { throw HsfzError("The ENET gateway returned an invalid HSFZ frame length.") }
        return 6 + length
    }
}

// MARK: - UDS response (mgu7/hsfz.py `X`)

/// Services whose positive response must echo N identifier bytes after the SID.
/// 0x22/0x2E echo the 2-byte DID; 0x31 echoes subfunction + 2-byte routine id.
private let echoBytes: [UInt8: Int] = [
    0x22: 2, 0x2E: 2, 0x31: 3, 0x10: 1, 0x11: 1, 0x19: 1, 0x27: 1, 0x28: 1, 0x36: 1, 0x3E: 1, 0x85: 1
]

struct UdsResponse: Equatable {
    let data: [UInt8]
    let negative: Bool
    let sid: UInt8
    let nrc: UInt8

    init(_ payload: [UInt8]) {
        data = payload
        if payload.count >= 3 && payload[0] == 0x7F {
            negative = true; sid = payload[1]; nrc = payload[2]
        } else {
            negative = false; sid = 0; nrc = 0
        }
    }

    /// Negative response with NRC 0x78 (requestCorrectlyReceived-ResponsePending).
    var isPending: Bool { negative && nrc == 0x78 }

    /// Throw unless this is the positive response that `request` expects.
    func require(_ request: [UInt8]) throws {
        let requestSid = request.first ?? 0
        if data.isEmpty { throw UdsReject("The ECU returned an empty UDS response.", sid: requestSid, nrc: 0) }
        if negative {
            throw UdsReject(String(format: "The ECU rejected service 0x%02X with NRC 0x%02X.", sid, nrc), sid: sid, nrc: nrc)
        }
        let expected = UInt8((Int(requestSid) + 0x40) & 0xFF)
        if data[0] != expected {
            throw UdsReject(String(format: "Unexpected UDS response service 0x%02X; expected 0x%02X.", data[0], expected), sid: requestSid, nrc: 0)
        }
        try checkEcho(request)
    }

    private func checkEcho(_ request: [UInt8]) throws {
        guard let reqSid = request.first, let n = echoBytes[reqSid], n > 0 else { return }
        if request.count < 1 + n || data.count < 1 + n {
            throw UdsReject("The positive UDS response is too short to verify its echoed identifier.", sid: reqSid, nrc: 0)
        }
        for i in 0..<n where data[1 + i] != request[1 + i] {
            throw UdsReject("The positive UDS response echoes a different subfunction or identifier.", sid: reqSid, nrc: 0)
        }
    }
}

/// Last diagnostic response in `frames` routed from `src` to `dst` (mgu7/hsfz.py match_response).
func matchResponse(_ frames: [HsfzFrame], src: UInt8, dst: UInt8 = Enet.tester) -> UdsResponse? {
    var result: UdsResponse?
    for f in frames where f.type == Enet.typeDiag && f.src == src && f.dst == dst {
        result = UdsResponse(f.payload)
    }
    return result
}

/// Require a positive response to `request` from `src`, or throw (mgu7/hsfz.py require_response).
@discardableResult
func requireResponse(_ frames: [HsfzFrame], request: [UInt8], src: UInt8, dst: UInt8 = Enet.tester, allowMissing: Bool = false) throws -> UdsResponse? {
    let x = matchResponse(frames, src: src, dst: dst)
    if x == nil && !allowMissing {
        throw UdsReject(String(format: "The ECU returned no complete diagnostic response for service 0x%02X.", request.first ?? 0), sid: request.first ?? 0, nrc: 0)
    }
    if let x { try x.require(request) }
    return x
}

// MARK: - Receive timing profiles (mgu7/hsfz.py Profile + P_*)

struct EnetProfile {
    let name: String
    let overallMs: Int   // hard ceiling for the whole receive window
    let quietMs: Int     // idle gap after the last byte that marks the response complete
    let sliceMs: Int     // max single wait slice (hsfz.py stores this *1000 as "us")
    let sleepMs: Int     // optional pacing sleep each loop
    let requireComplete: Bool

    var overall: TimeInterval { Double(overallMs) / 1000.0 }
    var quiet: TimeInterval { Double(quietMs) / 1000.0 }
    var slice: TimeInterval { Double(sliceMs) / 1000.0 }

    static let main       = EnetProfile(name: "delphi-main",            overallMs: 8001,  quietMs: 251,  sliceMs: 100, sleepMs: 0, requireComplete: false)
    static let readIP     = EnetProfile(name: "delphi-read-ip",         overallMs: 2001,  quietMs: 201,  sliceMs: 50,  sleepMs: 0, requireComplete: false)
    static let advanced   = EnetProfile(name: "delphi-advanced",        overallMs: 10000, quietMs: 300,  sliceMs: 60,  sleepMs: 1, requireComplete: true)
    static let svk        = EnetProfile(name: "delphi-svk",             overallMs: 10000, quietMs: 300,  sliceMs: 60,  sleepMs: 0, requireComplete: false)
    static let istep      = EnetProfile(name: "delphi-istep",           overallMs: 5001,  quietMs: 301,  sliceMs: 50,  sleepMs: 0, requireComplete: false)
    static let fa         = EnetProfile(name: "delphi-fa",              overallMs: 6000,  quietMs: 1200, sliceMs: 100, sleepMs: 0, requireComplete: false)
    static let flashTail  = EnetProfile(name: "flash-functional-tail",  overallMs: 15000, quietMs: 251,  sliceMs: 100, sleepMs: 0, requireComplete: true)
    static let nbtClose   = EnetProfile(name: "nbt-ssh-close",          overallMs: 6001,  quietMs: 151,  sliceMs: 100, sleepMs: 0, requireComplete: false)
}

// MARK: - Streaming frame parser (generalises Core/HeadUnit.swift FrameReader)

/// Accumulates TCP bytes and yields every complete HSFZ frame, independent of which
/// UDS read is outstanding. Used by both the live client and the test fake-car.
struct HsfzParser {
    private(set) var buffer: [UInt8] = []

    mutating func feed(_ data: [UInt8]) { buffer.append(contentsOf: data) }

    /// Pull all complete frames currently buffered. A trailing partial frame is kept.
    mutating func drain() throws -> [HsfzFrame] {
        var frames: [HsfzFrame] = []
        var pos = 0
        while pos + 6 <= buffer.count {
            let total: Int
            do { total = try HsfzFrame.totalLength(buffer[pos..<(pos + 6)]) }
            catch { break } // wait for more bytes rather than fail a split header
            if total > buffer.count - pos { break }
            frames.append(try HsfzFrame.parse(buffer[pos..<(pos + total)]))
            pos += total
        }
        if pos > 0 { buffer.removeFirst(pos) }
        return frames
    }
}

// MARK: - Synchronous ENET client over NWConnection (mgu7/hsfz.py EnetClient)

final class EnetClient {
    let host: String
    let port: UInt16

    private let queue = DispatchQueue(label: "bimmhacks.pocket.enet")
    private let cond = NSCondition()
    private var connection: NWConnection?
    private var inbuf: [UInt8] = []
    private var lastRecv: TimeInterval = 0
    private var closed = false
    private var failure: String?
    private var ready = false
    private var localNetworkDenied = false

    init(host: String = Enet.defaultGatewayHost, port: UInt16 = Enet.port) {
        self.host = host
        self.port = port
    }

    var isConnected: Bool {
        cond.lock(); defer { cond.unlock() }
        return connection != nil && ready && !closed
    }

    private func monoNow() -> TimeInterval { Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000.0 }

    // MARK: connect / close

    /// Open the TCP connection and wait up to `timeout` for it to become ready.
    func connect(timeout: TimeInterval = 8.0) throws {
        close()
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw HsfzError("Invalid ENET port.") }
        let params = NWParameters.tcp
        if let tcp = params.defaultProtocolStack.transportProtocol as? NWProtocolTCP.Options {
            tcp.noDelay = true
            tcp.connectionTimeout = Int(timeout)
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)

        cond.lock()
        connection = conn
        inbuf = []
        closed = false
        failure = nil
        ready = false
        localNetworkDenied = false
        cond.unlock()

        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            self.cond.lock()
            switch state {
            case .ready:
                self.ready = true
            case .waiting(let error):
                self.noteLocalNetwork(error)
                self.failure = "The ENET gateway is unreachable: \(error.localizedDescription)"
            case .failed(let error):
                self.noteLocalNetwork(error)
                self.failure = "The ENET connection failed: \(error.localizedDescription)"
                self.closed = true
            case .cancelled:
                self.closed = true
            default:
                break
            }
            self.cond.signal()
            self.cond.unlock()
        }
        conn.start(queue: queue)

        let deadline = Date().addingTimeInterval(timeout)
        cond.lock()
        while !ready && failure == nil && !closed {
            if !cond.wait(until: deadline) { break }
        }
        let denied = localNetworkDenied
        let err = failure
        let ok = ready
        cond.unlock()

        if ok { pump(conn); return }
        close()
        if denied {
            throw HsfzError("Local Network access was denied. Allow it for Pocket in Settings, then retry.")
        }
        throw HsfzError(err ?? "No response from the ENET gateway. Check the address, ignition and Wi-Fi.")
    }

    func close() {
        cond.lock()
        let conn = connection
        connection = nil
        closed = true
        ready = false
        inbuf = []
        cond.signal()
        cond.unlock()
        conn?.cancel()
    }

    private func noteLocalNetwork(_ error: NWError) {
        if case let .posix(code) = error, code == .EPERM || code == .ECONNABORTED {
            localNetworkDenied = true
        }
    }

    // MARK: receive pump

    private func pump(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 262_144) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            self.cond.lock()
            let current = (self.connection === conn)
            if current {
                if let data, !data.isEmpty {
                    self.inbuf.append(contentsOf: data)
                    self.lastRecv = self.monoNow()
                }
                if error != nil { self.failure = "The ENET connection failed."; self.closed = true }
                if isComplete { self.closed = true }
            }
            self.cond.signal()
            self.cond.unlock()
            if current && error == nil && !isComplete { self.pump(conn) }
        }
    }

    private func send(_ frame: HsfzFrame) throws {
        cond.lock()
        guard let conn = connection, !closed else { cond.unlock(); throw HsfzError("The ENET gateway is not connected.") }
        cond.unlock()
        let bytes = try frame.raw()
        let sem = DispatchSemaphore(value: 0)
        var sendError: Error?
        conn.send(content: Data(bytes), completion: .contentProcessed { error in
            if let error { sendError = error }
            sem.signal()
        })
        if sem.wait(timeout: .now() + 5) == .timedOut { throw HsfzError("Timed out sending to the ENET gateway.") }
        if sendError != nil { throw HsfzError("The ENET connection failed while sending.") }
    }

    // MARK: receive window (mgu7/hsfz.py _receive)

    private func receive(_ profile: EnetProfile, requireData: Bool = true) throws -> [HsfzFrame] {
        var parser = HsfzParser()
        var frames: [HsfzFrame] = []
        var lastData: TimeInterval?
        let deadline = monoNow() + profile.overall
        var complete = false

        while true {
            let now = monoNow()
            if now >= deadline { break }
            if !frames.isEmpty, let last = lastData, now - last >= profile.quiet { complete = true; break }

            cond.lock()
            if connection == nil { cond.unlock(); throw HsfzError("The ENET connection was closed.") }
            // Wait for more bytes, bounded by the remaining budget and the slice.
            if inbuf.isEmpty && !closed {
                let remain = min(deadline - now, profile.slice)
                if remain > 0 { _ = cond.wait(until: Date().addingTimeInterval(remain)) }
            }
            let chunk = inbuf
            inbuf = []
            let wasClosed = closed
            cond.unlock()

            if !chunk.isEmpty {
                parser.feed(chunk)
                let fresh = try parser.drain()
                if !fresh.isEmpty { frames.append(contentsOf: fresh) }
                lastData = monoNow()
            } else if wasClosed {
                if frames.isEmpty { throw HsfzError("The ENET connection was closed.") }
                break
            }

            if profile.sleepMs > 0 { Thread.sleep(forTimeInterval: Double(profile.sleepMs) / 1000.0) }
        }

        if requireData && frames.isEmpty {
            throw HsfzError("No diagnostic response arrived within \(profile.overallMs) ms.")
        }
        if !frames.isEmpty && profile.requireComplete && !complete {
            throw HsfzError("The diagnostic response did not finish within the receive window.")
        }
        return frames
    }

    // MARK: request

    /// Send one UDS `request` to `dst` and collect the response frames within `profile`.
    /// Reconnects once and retries on a transport failure, mirroring EnetClient.request.
    @discardableResult
    func request(_ dst: UInt8, _ request: [UInt8], _ profile: EnetProfile) throws -> [HsfzFrame] {
        if request.isEmpty { throw HsfzError("A UDS request is required.") }
        let frames: [HsfzFrame]
        do {
            try send(HsfzFrame(Enet.typeDiag, Enet.tester, dst, request))
            frames = try receive(profile)
        } catch {
            // One reconnect-and-retry, as the Python client does on a reset.
            try connect()
            try send(HsfzFrame(Enet.typeDiag, Enet.tester, dst, request))
            frames = try receive(profile)
        }
        for f in frames where f.type == Enet.typeReject {
            throw HsfzError("The ENET gateway rejected the diagnostic frame.")
        }
        return frames
    }

    /// Fire-and-forget diagnostic frame (suppressed-response, e.g. tester-present).
    func sendSuppressed(_ dst: UInt8, _ request: [UInt8]) throws {
        try send(HsfzFrame(Enet.typeDiag, Enet.tester, dst, request))
    }
}
