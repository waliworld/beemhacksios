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

    static func modpow(_ base: BigUInt, _ exp: BigUInt, _ mod m: BigUInt) -> BigUInt {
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
