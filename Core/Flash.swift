import Foundation
import CryptoKit

// Root / flash support for HU_MGU, ported from tools/idrive7-8-ssh-root/mgu7/flash.py.
//
// M4a (this file): the offline, verifiable core —
//   * BigUInt: a minimal fixed-work big-unsigned-integer with modular exponentiation,
//     for the SecurityOperands key (1024-bit raw RSA; Swift has no bignum).
//   * SecurityOperands: parses the 268-byte M7F1 blob and computes the programming-mode
//     SecurityAccess key payload (27 <level> ... ) exactly as flash.py does.
//   * FlashData: decodes the recorded flash material (the 13/14/15 hexdumps) into the
//     frame sequence + transfer parts, with the same boundary validation and contracts.
//
// The replay/execute state machine, preflight gates and enroll are the next sub-steps.
// HIGH bricking risk: nothing here touches a car, but the executor that will drive these
// frames must be bench-proven on the maintainer's own car before any customer use.

struct FlashError: LocalizedError { let message: String; var errorDescription: String? { message }; init(_ m: String) { message = m } }

// MARK: - BigUInt (little-endian 32-bit limbs)

struct BigUInt {
    private(set) var limbs: [UInt32]   // least-significant first, no trailing zero limbs

    init() { limbs = [] }
    private init(normalizing l: [UInt32]) { limbs = l; while limbs.last == 0 { limbs.removeLast() } }

    init(bigEndianBytes bytes: [UInt8]) {
        var l: [UInt32] = []
        var i = bytes.count
        while i > 0 {
            let lo = max(0, i - 4)
            var word: UInt32 = 0
            for j in lo..<i { word = (word << 8) | UInt32(bytes[j]) }
            l.append(word)
            i = lo
        }
        self.init(normalizing: l)
    }

    static let one = BigUInt(normalizing: [1])

    var isZero: Bool { limbs.isEmpty }

    var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    func bit(_ i: Int) -> Bool {
        let limb = i >> 5, off = i & 31
        guard limb < limbs.count else { return false }
        return (limbs[limb] >> UInt32(off)) & 1 == 1
    }

    static func compare(_ a: BigUInt, _ b: BigUInt) -> Int {
        if a.limbs.count != b.limbs.count { return a.limbs.count < b.limbs.count ? -1 : 1 }
        var i = a.limbs.count - 1
        while i >= 0 {
            if a.limbs[i] != b.limbs[i] { return a.limbs[i] < b.limbs[i] ? -1 : 1 }
            i -= 1
        }
        return 0
    }

    /// a - b, requires a >= b.
    static func subtract(_ a: BigUInt, _ b: BigUInt) -> BigUInt {
        var out: [UInt32] = []; out.reserveCapacity(a.limbs.count)
        var borrow: Int64 = 0
        for i in 0..<a.limbs.count {
            let av = Int64(a.limbs[i])
            let bv = i < b.limbs.count ? Int64(b.limbs[i]) : 0
            var diff = av - bv - borrow
            if diff < 0 { diff += 0x1_0000_0000; borrow = 1 } else { borrow = 0 }
            out.append(UInt32(diff))
        }
        return BigUInt(normalizing: out)
    }

    static func multiply(_ a: BigUInt, _ b: BigUInt) -> BigUInt {
        if a.isZero || b.isZero { return BigUInt() }
        var res = [UInt64](repeating: 0, count: a.limbs.count + b.limbs.count)
        for i in 0..<a.limbs.count {
            let ai = UInt64(a.limbs[i])
            var carry: UInt64 = 0
            for j in 0..<b.limbs.count {
                let cur = res[i + j] + ai * UInt64(b.limbs[j]) + carry
                res[i + j] = cur & 0xFFFF_FFFF
                carry = cur >> 32
            }
            res[i + b.limbs.count] += carry
        }
        return BigUInt(normalizing: res.map { UInt32($0) })
    }

    func shiftedLeftOne() -> BigUInt {
        var out: [UInt32] = []; out.reserveCapacity(limbs.count + 1)
        var carry: UInt32 = 0
        for limb in limbs {
            out.append((limb << 1) | carry)
            carry = limb >> 31
        }
        if carry != 0 { out.append(carry) }
        return BigUInt(normalizing: out)
    }

    /// x mod m via binary long division.
    static func mod(_ x: BigUInt, _ m: BigUInt) -> BigUInt {
        if compare(x, m) < 0 { return x }
        var r = BigUInt()
        var i = x.bitWidth - 1
        while i >= 0 {
            r = r.shiftedLeftOne()
            if x.bit(i) {
                if r.limbs.isEmpty { r = BigUInt(normalizing: [1]) } else { r.limbs[0] |= 1 }
            }
            if compare(r, m) >= 0 { r = subtract(r, m) }
            i -= 1
        }
        return r
    }

    static func modpow(_ base: BigUInt, _ exp: BigUInt, mod m: BigUInt) -> BigUInt {
        var result = mod(.one, m)
        let b = mod(base, m)
        var i = exp.bitWidth - 1
        while i >= 0 {
            result = mod(multiply(result, result), m)
            if exp.bit(i) { result = mod(multiply(result, b), m) }
            i -= 1
        }
        return result
    }

    /// Big-endian fixed-width bytes; throws if the value does not fit.
    func bytes(width: Int) throws -> [UInt8] {
        guard bitWidth <= width * 8 else { throw FlashError("The value exceeded its \(width)-byte field.") }
        var out = [UInt8](repeating: 0, count: width)
        for i in 0..<limbs.count {
            let limb = limbs[i]
            for b in 0..<4 {
                let idx = width - 1 - (i * 4 + b)
                if idx >= 0 { out[idx] = UInt8((limb >> UInt32(8 * b)) & 0xFF) }
            }
        }
        return out
    }
}

// MARK: - SecurityOperands (M7F1) — programming-mode SecurityAccess key

struct SecurityOperands {
    static let prefix: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x3F, 0x36]
    let exponent: BigUInt
    let modulus: BigUInt

    init(_ blob: [UInt8]) throws {
        guard blob.count == 268, Array(blob[0..<4]) == Array("M7F1".utf8) else {
            throw FlashError("The M7F1 security operands are unavailable.")
        }
        func le16(_ o: Int) -> Int { Int(blob[o]) | (Int(blob[o + 1]) << 8) }
        guard le16(4) == 1, le16(6) == 12, le16(8) == 128, le16(10) == 128 else {
            throw FlashError("The M7F1 security operands are unavailable.")
        }
        // Python reverses the little-endian field then reads little-endian, which equals
        // reading the original bytes big-endian.
        exponent = BigUInt(bigEndianBytes: Array(blob[12..<140]))
        modulus = BigUInt(bigEndianBytes: Array(blob[140..<268]))
        guard !exponent.isZero, !modulus.isZero else { throw FlashError("The M7F1 security operands are unavailable.") }
    }

    /// The 134-byte SecurityAccess sendKey payload (27 <level> 00 00 00 20 + 128 key bytes).
    func computeKeyPayload(seed: [UInt8], level: UInt8) throws -> [UInt8] {
        guard seed.count == 8 else { throw FlashError("The M7F1 seed must contain 8 bytes.") }
        let digest = Array(SHA256.hash(data: Data(Self.prefix + seed)))   // 32 bytes
        // value = int.from_bytes(digest, 'little') -> big-endian of the reversed digest.
        let value = BigUInt(bigEndianBytes: Array(digest.reversed()))
        let key = BigUInt.modpow(value, exponent, mod: modulus)
        let field = try key.bytes(width: 128)
        // words = field grouped into 4-byte little-word order, from the end to the start.
        var words: [UInt8] = []; words.reserveCapacity(128)
        var i = 124
        while i >= 0 { words.append(contentsOf: field[i..<(i + 4)]); i -= 4 }
        let payload: [UInt8] = [39, level, 0, 0, 0, 32] + words
        guard payload.count == 134 else { throw FlashError("The M7F1 key did not produce a full 1024-bit field.") }
        return payload
    }
}

// MARK: - Flash material (PFrame + FlashData)

/// A programming frame: a diagnostic HSFZ frame with UDS helpers (mgu7/flash.py PFrame).
struct PFrame: Equatable {
    let src: UInt8
    let dst: UInt8
    let payload: [UInt8]

    var sid: UInt8 { payload[0] }
    var sub: UInt8 { payload[1] }
    var isTransfer: Bool { sid == 0x36 }                    // TransferData
    var isFinish: Bool { sid == 0x37 }                      // RequestTransferExit
    var isEcuReset: Bool { sid == 0x11 && payload.count > 1 && sub == 0x01 }
    var isProgrammingSession: Bool { sid == 0x10 && payload.count > 1 && sub == 0x02 }
    var isSuppressedTesterPresent: Bool { sid == 0x3E && payload.count > 1 && sub == 0x80 }

    var kind: String {
        if isTransfer { return String(format: "Transfer data block %02X", payload.count > 1 ? sub : 0) }
        let labels: [UInt8: String] = [
            0x10: "Diagnostic session", 0x11: "ECU reset", 0x22: "Read identifier", 0x27: "Security access",
            0x28: "Communication control", 0x2E: "Write identifier", 0x31: "Routine control",
            0x34: "Request download", 0x37: "Finish transfer", 0x3E: "Tester present", 0x85: "DTC setting",
        ]
        return labels[sid] ?? "Unknown service"
    }
}

struct FlashPart: Equatable {
    let start: Int
    let end: Int
    let index: Int
    let count: Int
}

enum FlashContract {
    // name -> (variant, frameCount, padding, assetNumber, label)
    static let table: [String: (variant: Character, frames: Int, padding: Int, asset: String, label: String)] = [
        "id7":      ("A", 174, 0, "13", "MGU ID7 • BDC2 / BDC3"),
        "id8-bdc3": ("a", 173, 7, "14", "MGU ID8 • BDC3"),
        "id8-bcp":  ("B", 173, 9, "15", "MGU ID8 • BCP"),
    ]
}

struct FlashData {
    let name: String
    let vin: String
    let frames: [PFrame]
    let parts: [FlashPart]
    let padding: Int

    var variant: Character { FlashContract.table[name]!.variant }
    var label: String { FlashContract.table[name]!.label }
    var validated: Bool { frames.count == FlashContract.table[name]!.frames }
    var transferBytes: Int { parts.reduce(0) { $0 + $1.count } }

    func partAt(_ index: Int) -> Int {
        for p in parts where p.start <= index && index <= p.end { return p.index }
        return 0
    }

    static func build(name: String, vin rawVin: String, material: [UInt8]) throws -> FlashData {
        guard let contract = FlashContract.table[name] else { throw FlashError("Unsupported MGU flash contract.") }
        let vin = try normalizeVin(rawVin)
        if material.isEmpty { throw FlashError("The flash material image is required.") }
        let (frames, padding) = try parseMaterial(material, vin: vin)
        try validateBoundaries(frames, vin: vin)
        let parts = scanParts(frames)
        if frames.count != contract.frames || padding != contract.padding {
            throw FlashError("The \(contract.label) flash contract decoded \(frames.count) frames and \(padding) padding byte(s); expected \(contract.frames) frames and \(contract.padding) padding byte(s).")
        }
        return FlashData(name: name, vin: vin, frames: frames, parts: parts, padding: padding)
    }

    static func normalizeVin(_ vin: String) throws -> String {
        let v = vin.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard v.count == 17, v.allSatisfy({ "ABCDEFGHJKLMNPRSTUVWXYZ0123456789".contains($0) }) else {
            throw FlashError("A valid 17-character VIN (excluding I, O and Q) is required.")
        }
        return v
    }

    private static func decodeHex(_ text: [UInt8]) throws -> [UInt8] {
        if text.isEmpty { return [] }
        guard text.count % 2 == 0 else { throw FlashError("The flash material contains invalid hexadecimal data.") }
        var out: [UInt8] = []; out.reserveCapacity(text.count / 2)
        func nib(_ c: UInt8) throws -> UInt8 {
            switch c {
            case 0x30...0x39: return c - 0x30
            case 0x41...0x46: return c - 0x41 + 10
            default: throw FlashError("The flash material contains invalid hexadecimal data.")
            }
        }
        var i = 0
        while i < text.count { out.append(try nib(text[i]) << 4 | (try nib(text[i + 1]))); i += 2 }
        return out
    }

    private static func parseMaterial(_ material: [UInt8], vin: String) throws -> ([PFrame], Int) {
        var blob: [UInt8] = []
        var entries = 0
        let strip: Set<UInt8> = [0x0D, 0x20, 0x09, 0x0B, 0x0C]

        func flush(_ line: ArraySlice<UInt8>) throws {
            var s = Array(line)
            while let f = s.first, strip.contains(f) { s.removeFirst() }
            while let l = s.last, strip.contains(l) { s.removeLast() }
            blob.append(contentsOf: try decodeHex(s))
            if entries == 170 { blob.append(contentsOf: Array(vin.utf8)) }
            entries += 1
        }

        var start: Int? = nil
        var i = 0
        while i < material.count {
            if material[i] == 0x0A {
                if let s = start { try flush(material[s..<i]); start = nil }
                // a blank line (start==nil) is skipped, matching the Python's start-based loop
            } else if start == nil {
                start = i
            }
            i += 1
        }
        if let s = start { try flush(material[s..<material.count]) }
        if entries == 0 { throw FlashError("The flash material contains no data.") }

        var frames: [PFrame] = []
        var padding = 0
        var off = 0
        while off + 6 <= blob.count {
            let ln = Int(blob[off]) << 24 | Int(blob[off + 1]) << 16 | Int(blob[off + 2]) << 8 | Int(blob[off + 3])
            if blob[off + 4] == 0 && blob[off + 5] == 1 && ln >= 2 && off + 6 + ln <= blob.count {
                let src = blob[off + 6], dst = blob[off + 7]
                guard src == Enet.tester, dst == Enet.mgu || dst == Enet.gateway else {
                    throw FlashError(String(format: "The flash material contains a frame with an unexpected route 0x%02X->0x%02X.", src, dst))
                }
                frames.append(PFrame(src: src, dst: dst, payload: Array(blob[(off + 8)..<(off + 6 + ln)])))
                off += 6 + ln
            } else {
                off += 1
                padding += 1
            }
        }
        padding += blob.count - off
        return (frames, padding)
    }

    private static func validateBoundaries(_ frames: [PFrame], vin: String) throws {
        guard frames.count >= 5 else { throw FlashError("Flash contract is unexpectedly short.") }
        if frames[0].payload != [0x31, 0x03, 0xA0, 0xFD] ||
            frames[1].payload != [0x22, 0x80, 0x00] ||
            frames[frames.count - 1].payload != [0x11, 0x01] {
            throw FlashError("Flash contract boundary commands do not match the proven sequence.")
        }
        let vinFrame: [UInt8] = [0x2E, 0xF1, 0x90] + Array(vin.utf8)
        if frames.filter({ $0.payload == vinFrame }).count != 1 {
            throw FlashError("Flash contract must contain exactly one vehicle-identification write frame.")
        }
        if frames.filter({ $0.sid == 39 && $0.payload.count > 1 && $0.sub == 17 }).count != 2 {
            throw FlashError("Flash contract must contain two SecurityAccess seed requests.")
        }
    }

    private static func scanParts(_ frames: [PFrame]) -> [FlashPart] {
        var parts: [FlashPart] = []
        var start = -1
        var lastBn = -1
        var count = 0

        func close(_ end: Int) {
            if start >= 0 {
                parts.append(FlashPart(start: start, end: end, index: parts.count + 1, count: count))
                start = -1; lastBn = -1; count = 0
            }
        }
        for (i, f) in frames.enumerated() {
            if f.isTransfer {
                let bn = Int(f.sub)
                if start < 0 || (lastBn >= bn && !(lastBn == 255 && bn == 0)) {
                    close(i - 1)
                    start = i
                }
                lastBn = bn
                count += f.payload.count
            } else if f.isFinish {
                close(i)
            } else {
                close(i - 1)
            }
        }
        close(frames.count - 1)
        return parts
    }
}

// MARK: - Flash response predicates (mgu7/flash.py module helpers)

/// The gateway returned a frame that is not a diagnostic response — a transport-level
/// "target ECU not reachable" (e.g. HSFZ type 0x0043). A timeout is NOT this case.
func flashIsUnreachable(_ resp: FlashResponse) -> Bool {
    !resp.timeout && resp.frame != nil && resp.type != Enet.typeDiag
}

/// NRCs a DiagnosticSessionControl gets while the HU is still booting after a reset.
private let sessionRetryNrcs: Set<UInt8> = [0x22, 0x7E, 0x7F]

/// The response to a session-control (0x10) frame means the HU has not re-initialised yet.
func flashIsSessionNotReady(_ frame: PFrame, _ resp: FlashResponse) -> Bool {
    if frame.sid != 0x10 { return false }
    if resp.timeout { return true }
    guard let x = resp.payload else { return false }
    return x.negative && x.sid == 0x10 && sessionRetryNrcs.contains(x.nrc)
}

private func isSeedLevel(_ b: UInt8) -> Bool { b == 1 || b == 17 }
private func xIs7F(_ p: [UInt8]?, _ sid: UInt8, _ nrc: UInt8) -> Bool {
    guard let p else { return false }
    return p.count == 3 && p[0] == 0x7F && p[1] == sid && p[2] == nrc
}
private func xIsNegative(_ p: [UInt8]?) -> Bool {
    guard let p else { return false }
    return p.count >= 3 && p[0] == 0x7F
}
private func xIsPositive(_ p: [UInt8]?, _ requestSid: UInt8) -> Bool {
    guard let p, !p.isEmpty else { return false }
    if p[0] != 0x67 { return p[0] == UInt8((Int(requestSid) + 0x40) & 0xFF) }
    return true
}
private func matchesRdF08000(_ p: [UInt8]) -> Bool {
    p.count == 11 && p == [0x34, 0x00, 0x44, 0x00, 0xF0, 0x80, 0x00, 0x01, 0x33, 0x70, 0x00]
}
private func matchesRdF0A00xx(_ p: [UInt8], _ b2: UInt8) -> Bool {
    p.count == 11 && p == [0x34, 0x00, 0x44, 0x00, 0xF0, 0xA0, 0x00, 0x00, 0x00, 0x06, b2]
}
private func is22F186(_ p: [UInt8]?) -> Bool {
    guard let p else { return false }
    return p.count == 3 && p == [0x22, 0xF1, 0x86]
}
private func sameEndpoints(_ a: PFrame, _ b: PFrame) -> Bool { a.src == b.src && a.dst == b.dst }

// MARK: - Flash route / payload validation (mgu7/flash.py validate_route / validate_payload)

private let flashEchoBytes: [UInt8: Int] = [0x22: 2, 0x2E: 2, 0x31: 3]

func flashValidateRoute(_ response: FlashResponse, _ req: PFrame, _ context: String = "ECU response") throws {
    guard let frame = response.frame else { throw HsfzError("Flash frame: the \(context) was missing.") }
    if frame.type != Enet.typeDiag {
        throw HsfzError(String(format: "Flash frame: the %@ used HSFZ type 0x%04X.", context, frame.type))
    }
    let ok: Bool
    if req.dst != Enet.gateway {
        ok = frame.src == req.dst
    } else {
        if frame.src == 0 || frame.src == req.src {
            throw HsfzError(String(format: "Flash frame: the %@ came from unexpected HSFZ endpoint 0x%02X->0x%02X.", context, frame.src, frame.dst))
        }
        ok = frame.src != req.dst
    }
    if !(ok && frame.dst == req.src) {
        throw HsfzError(String(format: "Flash frame: the %@ came from unexpected HSFZ endpoint 0x%02X->0x%02X.", context, frame.src, frame.dst))
    }
}

func flashValidatePayload(_ responseData: [UInt8]?, _ requestPayload: [UInt8], _ context: String = "ECU response") throws {
    let reqSid = requestPayload[0]
    guard let data = responseData, !data.isEmpty else { throw UdsReject("The ECU returned an empty UDS response.", sid: reqSid, nrc: 0) }
    if data[0] == 0x7F {
        if data.count >= 3 {
            throw UdsReject(String(format: "The ECU rejected service 0x%02X with NRC 0x%02X.", data[1], data[2]), sid: data[1], nrc: data[2])
        }
        throw UdsReject("The negative UDS response was truncated.", sid: reqSid, nrc: 0)
    }
    let expected = UInt8((Int(reqSid) + 0x40) & 0xFF)
    if data[0] != expected {
        throw UdsReject(String(format: "Unexpected UDS response service 0x%02X; expected 0x%02X.", data[0], expected), sid: reqSid, nrc: 0)
    }
    guard let n = flashEchoBytes[reqSid], n > 0 else { return }
    if requestPayload.count < 1 + n || data.count < 1 + n {
        throw UdsReject("The positive UDS response is too short to verify its echoed identifier.", sid: reqSid, nrc: 0)
    }
    for i in 0..<n where data[1 + i] != requestPayload[1 + i] {
        throw UdsReject("The positive UDS response echoes a different subfunction or identifier.", sid: reqSid, nrc: 0)
    }
}

func flashExtractSeed(_ data: [UInt8]?, _ seedLevel: UInt8) -> [UInt8]? {
    guard let data, data.count >= 10, data[0] == 0x67, data[1] == seedLevel else { return nil }
    return Array(data[2..<10])
}

func flashDescribeResponse(_ response: FlashResponse, _ req: PFrame) -> String {
    guard let frame = response.frame else { return "the final HSFZ response was missing" }
    if frame.type != Enet.typeDiag {
        return String(format: "the final HSFZ frame used type 0x%04X from 0x%02X to 0x%02X", frame.type, frame.src, frame.dst)
    }
    let routeOk: Bool
    if req.dst != Enet.gateway {
        routeOk = frame.src == req.dst
    } else {
        routeOk = frame.src != 0 && frame.src != req.src && frame.src != req.dst
    }
    if !(routeOk && frame.dst == req.src) {
        return String(format: "the final diagnostic response used endpoint 0x%02X to 0x%02X instead of the requested route", frame.src, frame.dst)
    }
    let data = response.payload?.data ?? []
    if data.isEmpty { return "the final diagnostic response had an empty UDS payload" }
    if data[0] == 0x7F {
        if data.count >= 3 {
            return String(format: "the final UDS response was 7F %02X %02X (service 0x%02X, NRC 0x%02X)", data[1], data[2], data[1], data[2])
        }
        return "the final negative UDS response was truncated to \(data.count) byte(s)"
    }
    return String(format: "the final UDS response was unexpected or short (SID 0x%02X, %d byte(s))", data[0], data.count)
}

// MARK: - FlashResult

struct FlashResult {
    let variant: Character
    let vin: String
    let frames: Int
    let keys: Int
    let pendings: Int
    let resetSilences: Int
    let rule3422: Int
    let expectedCompat: Int
    let warnings: Int
    let legacyAdvances: Int

    func summary() -> String {
        "Flash sequence finished: \(frames) frames, \(keys) security responses, \(pendings) pending responses, \(warnings) response warning(s), including \(legacyAdvances) legacy-response advance(s). Expected compatibility response: \(expectedCompat)."
    }
}

// MARK: - FlashEngine (mgu7/flash.py FlashEngine.run)

typealias FlashProgress = (_ step: Int, _ count: Int, _ percent: Int, _ part: Int, _ kind: String, _ detail: String) -> Void

final class FlashEngine {
    private let client: EnetClient
    private let operands: SecurityOperands?
    private let gate: (() -> Bool)?
    private let responseTimeoutMs: Int
    private let testerPresentMs: Int
    private let hardResetMs: Int
    private let reachableWaitMs: Int
    private let reachablePollMs: Int

    init(client: EnetClient, operands: SecurityOperands?, gate: (() -> Bool)? = nil,
         responseTimeoutMs: Int = 15000, testerPresentMs: Int = 1050, hardResetMs: Int = 3500,
         reachableWaitMs: Int = 60000, reachablePollMs: Int = 2000) {
        self.client = client
        self.operands = operands
        self.gate = gate
        self.responseTimeoutMs = responseTimeoutMs
        self.testerPresentMs = testerPresentMs
        self.hardResetMs = hardResetMs
        self.reachableWaitMs = reachableWaitMs
        self.reachablePollMs = reachablePollMs
    }

    private func monoNow() -> TimeInterval { Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000.0 }

    private static func validatedData(_ data: FlashData) -> Bool { data.validated }

    static func isDfTailRoutine(_ data: FlashData, _ i: Int) -> Bool {
        let n = data.frames.count
        guard data.validated, i == n - 3 || i == n - 2 else { return false }
        let f = data.frames[i]
        guard f.sid == 0x31, f.payload.count > 1, f.sub == 1, f.dst == Enet.gateway else { return false }
        let expected: [UInt8] = (i == n - 3) ? [0x31, 0x01, 0x0F, 0x0C, 0x00] : [0x31, 0x01, 0x10, 0x0F]
        guard f.payload == expected else { return false }
        return isFinalReset(data, n - 1)
    }

    static func isFinalReset(_ data: FlashData, _ i: Int) -> Bool {
        let n = data.frames.count
        guard data.validated, i == n - 1 else { return false }
        let prev = data.frames[n - 2]
        let last = data.frames[i]
        return prev.src == Enet.tester && prev.dst == Enet.gateway && prev.payload == [0x31, 0x01, 0x10, 0x0F]
            && last.src == Enet.tester && last.dst == Enet.mgu && last.payload == [0x11, 0x01]
    }

    static func readinessProbeSilent(_ data: FlashData, _ i: Int) -> Bool {
        let frames = data.frames
        guard i >= 0, i + 1 < frames.count else { return false }
        let t2 = frames[i], t3 = frames[i + 1]
        guard is22F186(t2.payload), sameEndpoints(t2, t3), t2.payload.count == t3.payload.count else { return false }
        guard t2.payload == t3.payload else { return false }
        var j = i
        while j > 0 && sameEndpoints(frames[j - 1], t2) && is22F186(frames[j - 1].payload) { j -= 1 }
        if j == 0 { return false }
        let prev = frames[j - 1]
        if prev.isEcuReset && prev.src == t2.src { return prev.dst == t2.dst }
        return false
    }

    static func prepRoutineSilent(_ data: FlashData, _ i: Int) -> Bool {
        guard data.validated else { return false }
        let frames = data.frames
        let n = frames.count
        let num = data.variant == "A" ? 0 : -1
        let flag = data.variant == "B" && i == 46
        if i != 40 + num && !flag { return false }
        let num2 = flag ? 46 : 40 + num
        if num2 + 2 >= n { return false }
        let t2 = frames[num2], t3 = frames[num2 + 1], t4 = frames[num2 + 2]
        let trio = t2.src == Enet.tester && t2.dst == Enet.mgu && t2.payload == [0x31, 0x03, 0xA0, 0xFD]
            && t3.src == Enet.tester && t3.dst == Enet.mgu && t3.payload == [0x22, 0x80, 0x00]
            && t4.src == Enet.tester && t4.dst == Enet.mgu && t4.payload == [0x31, 0x01, 0xA6, 0x71]
        if !trio || flag { return trio }
        if 38 + num + 1 >= n { return false }
        let t5 = frames[38 + num], t6 = frames[39 + num]
        if t5.src == Enet.tester && t5.dst == Enet.mgu && t5.payload == [0x11, 0x01] && t6.src == Enet.tester && t6.dst == Enet.gateway {
            return t6.payload == [0x3E, 0x80]
        }
        return false
    }

    static func rule7F3422(_ data: FlashData, _ i: Int, _ prevPositive: Bool, _ payload: [UInt8]?) -> Bool {
        guard prevPositive, data.validated, i == 30, xIs7F(payload, 0x34, 0x22) else { return false }
        let frames = data.frames
        let n = frames.count
        guard i - 1 >= 0, i + 1 < n else { return false }
        let b2: UInt8 = data.variant == "A" ? 55 : 52
        let t2 = frames[i - 1], t3 = frames[i], t4 = frames[i + 1]
        guard t3.src == Enet.tester, t3.dst == Enet.mgu, sameEndpoints(t2, t3), sameEndpoints(t3, t4),
              matchesRdF08000(t2.payload), matchesRdF0A00xx(t3.payload, b2) else { return false }
        if t4.payload.count == 1402 && t4.payload[0] == 0x36 { return t4.payload[1] == 1 }
        return false
    }

    static func expectedCompat(_ data: FlashData, _ i: Int, _ payload: [UInt8]?, _ flag5: Bool) -> String? {
        if flag5 {
            return "Expected compatibility response: the exact protected nested RequestDownload returned 7F 34 22. The protected sequence advances without resending this frame."
        }
        let frames = data.frames
        guard data.validated, i >= 0, i < frames.count else { return nil }
        let f = frames[i]
        let flagA = data.variant == "A"
        let num = flagA ? 0 : -1
        var flag3 = false
        if flagA && i == 33 {
            flag3 = f.payload == [0x37] && xIs7F(payload, 0x37, 0x72)
        } else if i == 34 + num {
            flag3 = f.payload == [0x31, 0x01, 0x02, 0x02, 0x12, 0x40, 0x00, 0x04, 0x10, 0x00, 0x00, 0x00] && xIs7F(payload, 0x31, 0x22)
        } else if i == 35 + num {
            flag3 = f.payload == [0x31, 0x01, 0xFF, 0x01] && xIs7F(payload, 0x31, 0x22)
        } else if i == 0 || i == 40 + num || (data.variant == "B" && i == 46) {
            flag3 = f.payload == [0x31, 0x03, 0xA0, 0xFD] && xIs7F(payload, 0x31, 0x31)
        } else if i == 1 || i == 41 + num || (data.variant == "B" && i == 47) {
            flag3 = f.payload == [0x22, 0x80, 0x00] && xIs7F(payload, 0x22, 0x31)
        } else if i == 2 || i == 42 + num || (data.variant == "B" && i == 48) {
            flag3 = f.payload == [0x31, 0x01, 0xA6, 0x71] && xIs7F(payload, 0x31, 0x31)
        }
        if !flag3 { return nil }
        let desc: String
        if let payload, payload.count == 3, payload[0] == 0x7F {
            desc = String(format: "the final UDS response was 7F %02X %02X (service 0x%02X, NRC 0x%02X)", payload[1], payload[2], payload[1], payload[2])
        } else {
            desc = "the protected response matched this compatibility rule"
        }
        return "Expected compatibility response: \(desc). The protected sequence advances without resending this frame."
    }

    /// Execute the pinned flash sequence. `stopAfter` (0-based) runs only frames[0...stopAfter].
    @discardableResult
    func run(_ data: FlashData, progress: FlashProgress? = nil, stopAfter: Int? = nil) throws -> FlashResult {
        let report = progress ?? { _, _, _, _, _, _ in }
        let frames = data.frames
        var count = frames.count
        if let stop = stopAfter { count = max(0, min(count, stop + 1)) }

        let needsOperands = frames[0..<count].contains { $0.sid == 0x27 && $0.payload.count > 1 && isSeedLevel($0.sub) }
        if needsOperands && operands == nil {
            throw FlashError("Flash is locked because no supported M7F1 security operands were provided.")
        }
        if let gate, !gate() {
            throw FlashError("Flash is locked because the current connection has no freshly decoded supported BTLD 00003F36 SVK.")
        }

        var num = 0, keys = 0, pendings = 0, resetSilences = 0, rule3422 = 0, expectedCompatN = 0
        var warnings = 0, legacyAdvances = 0, consecutive3624 = 0
        var lastPositive = false
        let expectedKeys = frames[0..<count].filter { $0.sid == 0x27 && $0.payload.count > 1 && isSeedLevel($0.sub) }.count

        for i in 0..<count {
            let p = frames[i]
            let prevPositive = lastPositive
            lastPositive = false
            let human = i + 1
            let part = data.partAt(i)
            let percent = count > 0 ? Int(100.0 * Double(i) / Double(count)) : 0
            report(human, count, percent, part, p.kind, String(format: "TX 0x%02X -> 0x%02X - %d bytes", p.src, p.dst, p.payload.count))

            if p.isSuppressedTesterPresent {
                try client.sendSuppressed(p.dst, p.payload)
                num += 1
                Thread.sleep(forTimeInterval: Double(testerPresentMs) / 1000.0)
                report(human, count, percent, part, p.kind, "Sent with suppressed positive response; the required pause completed.")
                continue
            }

            func sendFrameOnce() throws -> FlashResponse {
                if FlashEngine.isDfTailRoutine(data, i) { return try client.awaitRoutine(p.payload) }
                if !FlashEngine.isFinalReset(data, i) { return try client.awaitOne(p.dst, p.payload, responseTimeoutMs) }
                return try client.awaitReset(p.dst, p.payload, responseTimeoutMs)
            }

            var v2 = try sendFrameOnce()

            if flashIsUnreachable(v2) {
                let deadline = monoNow() + Double(reachableWaitMs) / 1000.0
                var tries = 0
                while flashIsUnreachable(v2) && monoNow() < deadline {
                    tries += 1
                    report(human, count, percent, part, p.kind, String(format: "The MGU is not back on the bus yet (gateway HSFZ type 0x%02X); waiting and resending (attempt %d)...", v2.type, tries))
                    Thread.sleep(forTimeInterval: Double(reachablePollMs) / 1000.0)
                    v2 = try sendFrameOnce()
                }
                report(human, count, percent, part, p.kind, flashIsUnreachable(v2)
                    ? "The MGU did not come back on the bus after the reset; the unit may need a longer wait or a power cycle."
                    : "The MGU is back on the bus after \(tries) resend(s); continuing.")
            } else if flashIsSessionNotReady(p, v2) {
                let deadline = monoNow() + Double(reachableWaitMs) / 1000.0
                var tries = 0
                while flashIsSessionNotReady(p, v2) && monoNow() < deadline {
                    tries += 1
                    let detail = v2.timeout ? "no response" : String(format: "7F %02X %02X", p.sid, v2.payload?.nrc ?? 0)
                    report(human, count, percent, part, p.kind, "The HU has not re-entered the diagnostic session yet (\(detail)); waiting and resending (attempt \(tries))...")
                    Thread.sleep(forTimeInterval: Double(reachablePollMs) / 1000.0)
                    v2 = try sendFrameOnce()
                }
                if flashIsSessionNotReady(p, v2) {
                    if p.isProgrammingSession {
                        let detail = v2.timeout ? "no response" : String(format: "7F %02X %02X", p.sid, v2.payload?.nrc ?? 0)
                        throw FlashError("Flash frame \(human)/\(count): the head unit refused to enter programming mode (\(detail)) and did not recover. This is a vehicle-side programming precondition (most often low battery voltage — connect a charger or run the engine). The flash was stopped here, before SecurityAccess.")
                    }
                    report(human, count, percent, part, p.kind, "The HU did not re-enter the diagnostic session; it may need a longer wait or a power cycle.")
                } else {
                    report(human, count, percent, part, p.kind, "The HU re-entered the diagnostic session after \(tries) resend(s); continuing.")
                }
            }

            num += 1
            pendings += v2.pending
            let isSeed = p.sid == 0x27 && p.payload.count > 1 && isSeedLevel(p.sub)

            if v2.timeout {
                if isSeed { throw FlashError("Flash frame \(human)/\(count): SecurityAccess seed response timed out; the sequence was stopped.") }
                if p.isEcuReset {
                    resetSilences += 1; warnings += 1; legacyAdvances += 1
                    report(human, count, percent, part, p.kind, "The hard-reset response was not observed. The required reset pause will be applied.")
                    Thread.sleep(forTimeInterval: Double(hardResetMs) / 1000.0)
                } else if FlashEngine.readinessProbeSilent(data, i) {
                    expectedCompatN += 1
                    report(human, count, percent, part, p.kind, "Expected compatibility response: the read-only post-reset readiness probe was silent.")
                } else if FlashEngine.prepRoutineSilent(data, i) {
                    expectedCompatN += 1
                    report(human, count, percent, part, p.kind, "Expected compatibility response: the repeated post-reset preparation routine was silent.")
                } else {
                    warnings += 1; legacyAdvances += 1
                    report(human, count, percent, part, p.kind, "Legacy parity warning: the ECU response timed out after \(v2.pending) pending response(s); advancing without resending this frame.")
                    if p.isEcuReset { Thread.sleep(forTimeInterval: Double(hardResetMs) / 1000.0) }
                }
                continue
            }

            if isSeed {
                consecutive3624 = 0
                try flashValidateRoute(v2, p, "SecurityAccess seed response")
                try flashValidatePayload(v2.payload?.data, p.payload, "SecurityAccess seed response")
                guard let seed = flashExtractSeed(v2.payload?.data, p.sub) else {
                    throw FlashError("Flash frame \(human)/\(count): the ECU returned a short or unexpected SecurityAccess seed.")
                }
                let keyLevel = UInt8((Int(p.sub) & 0xFE) + 2)
                guard let operands else { throw FlashError("Flash is locked because no supported M7F1 security operands were provided.") }
                let keyPayload = try operands.computeKeyPayload(seed: seed, level: keyLevel)
                report(human, count, percent, part, p.kind, "Seed accepted; sending the locally calculated key.")
                let v3 = try client.awaitOne(p.dst, keyPayload, responseTimeoutMs)
                pendings += v3.pending
                if v3.timeout { throw FlashError("Flash frame \(human)/\(count): SecurityAccess key response timed out.") }
                try flashValidateRoute(v3, p, "SecurityAccess key response")
                try flashValidatePayload(v3.payload?.data, keyPayload, "SecurityAccess key response")
                keys += 1
                report(human, count, percent, part, p.kind, v2.pending == 0 ? "Positive response received." : "Positive response received after \(v2.pending) pending response(s).")
                lastPositive = true
                continue
            }

            var ex: Error?
            do {
                try flashValidateRoute(v2, p)
                try flashValidatePayload(v2.payload?.data, p.payload)
            } catch { ex = error }

            if ex != nil {
                let flag4 = xIs7F(v2.payload?.data, 0x36, 0x24)
                if flag4 { consecutive3624 += 1 }
                else if xIsNegative(v2.payload?.data) { consecutive3624 = 0 }
                else if xIsPositive(v2.payload?.data, p.sid) { consecutive3624 = 0 }
                let flag5 = rule3422 == 0 && FlashEngine.rule7F3422(data, i, prevPositive, v2.payload?.data)
                if flag5 { rule3422 += 1 }
                if let compat = FlashEngine.expectedCompat(data, i, v2.payload?.data, flag5) {
                    expectedCompatN += 1
                    report(human, count, percent, part, p.kind, compat)
                    if p.isEcuReset { Thread.sleep(forTimeInterval: Double(hardResetMs) / 1000.0) }
                    continue
                }
                warnings += 1; legacyAdvances += 1
                var text = "Legacy parity warning: \(flashDescribeResponse(v2, p)); advancing without resending this frame."
                if flag4 { text += " Consecutive service 0x36 / NRC 0x24 count: \(consecutive3624)/10." }
                report(human, count, percent, part, p.kind, text)
                if consecutive3624 >= 10 {
                    throw UdsReject("Flash frame \(human)/\(count): the stop limit was reached after 10 consecutive service 0x36 / NRC 0x24 responses.", sid: 0x36, nrc: 0x24)
                }
                if p.isEcuReset { Thread.sleep(forTimeInterval: Double(hardResetMs) / 1000.0) }
            } else {
                consecutive3624 = 0
                report(human, count, percent, part, p.kind, v2.pending == 0 ? "Positive response received." : "Positive response received after \(v2.pending) pending response(s).")
                lastPositive = true
                if p.isEcuReset { Thread.sleep(forTimeInterval: Double(hardResetMs) / 1000.0) }
            }
        }

        if num != count || keys != expectedKeys {
            throw FlashError("The flash sequence did not complete every required frame and SecurityAccess exchange (\(num)/\(count) frames, \(keys)/\(expectedKeys) keys).")
        }
        return FlashResult(variant: data.variant, vin: data.vin, frames: num, keys: keys, pendings: pendings,
                           resetSilences: resetSilences, rule3422: rule3422, expectedCompat: expectedCompatN,
                           warnings: warnings, legacyAdvances: legacyAdvances)
    }
}
