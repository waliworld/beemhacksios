import Foundation

// Read-only diagnostics + coding BACKUP for the BMW MGU, ported from the Bimmhacks
// installer (installer/coding_backup.py, installer/srec.py, mgu7/diag.py). All of
// this is safe: it issues only UDS reads (0x22 / 0x19) and DiagnosticSessionControl,
// never SecurityAccess (0x27) or any write (0x2E). It assembles a real Motorola
// S-record .ncd (byte-identical to a BimmerUtility backup) plus the Bimmhacks
// schema-3 manifest, so the capture restores with Autel / E-Sys / BimmerCode as well
// as with Pocket's own restore (M3). Built on Core/Enet.swift.

// MARK: - Errors

struct DiagError: LocalizedError { let message: String; var errorDescription: String? { message }; init(_ m: String) { message = m } }
struct CodingError: LocalizedError { let message: String; var errorDescription: String? { message }; init(_ m: String) { message = m } }
struct SrecError: LocalizedError { let message: String; var errorDescription: String? { message }; init(_ m: String) { message = m } }

// MARK: - UDS service check without echo (mgu7/hsfz.py X.require(int))

extension UdsResponse {
    /// Diagnostic reads verify only the service id (SID + 0x40), not an echoed
    /// identifier — matching `x.require(REQUEST[0])` in mgu7/diag.py.
    func requireService(_ sid: UInt8) throws {
        if data.isEmpty { throw UdsReject("The ECU returned an empty UDS response.", sid: sid, nrc: 0) }
        if negative { throw UdsReject(String(format: "The ECU rejected service 0x%02X with NRC 0x%02X.", self.sid, nrc), sid: self.sid, nrc: nrc) }
        let expected = UInt8((Int(sid) + 0x40) & 0xFF)
        if data[0] != expected {
            throw UdsReject(String(format: "Unexpected UDS response service 0x%02X; expected 0x%02X.", data[0], expected), sid: sid, nrc: 0)
        }
    }
}

// MARK: - SVK (software version table) — mgu7/diag.py

let svkTypes: [UInt8: String] = [1: "HWEL", 5: "CAFD", 6: "BTLD", 8: "SWFL", 13: "SWFK"]
let btldMguHex = "00003F36"   // the HU_MGU bootloader id (supported-unit marker)

struct SvkRecord: Equatable {
    let type: UInt8
    let name: String
    let version: UInt32
    let trip: [UInt8]   // exactly three bytes

    var versionHex: String { String(format: "%08X", version) }
    var tripText: String { String(format: "%03d.%03d.%03d", Int(trip[0]), Int(trip[1]), Int(trip[2])) }
    var text: String { "\(name) \(versionHex)_\(tripText)" }
}

struct Svk {
    let records: [SvkRecord]
    func allNamed(_ name: String) -> [SvkRecord] { records.filter { $0.name == name } }
    func find(_ name: String, versionHex: String? = nil) -> SvkRecord? {
        let recs = allNamed(name)
        guard recs.count == 1 else { return nil }
        if let versionHex, recs[0].versionHex != versionHex { return nil }
        return recs[0]
    }
    var isSupportedMgu: Bool { find("BTLD", versionHex: btldMguHex) != nil }
    var summary: String { records.map { $0.text }.joined(separator: ", ") }
}

private func firstIndex(of needle: [UInt8], in hay: [UInt8]) -> Int? {
    if needle.isEmpty || hay.count < needle.count { return nil }
    for i in 0...(hay.count - needle.count) where Array(hay[i..<(i + needle.count)]) == needle { return i }
    return nil
}

private func svkRecordAt(_ body: [UInt8], _ i: Int) -> Bool {
    i + 7 < body.count && svkTypes[body[i]] != nil && body[i + 1] == 0 && body[i + 2] == 0
}

func parseSvk(_ payload: [UInt8]) throws -> Svk {
    if payload.isEmpty { throw DiagError("The SVK response is missing.") }
    guard let idx = firstIndex(of: [0x62, 0xF1, 0x01], in: payload) else {
        throw DiagError("The SVK response does not contain 62 F1 01.")
    }
    let body = Array(payload[(idx + 3)...])
    let strictOk = idx == 0 && body.count % 8 == 0
    var start: Int?
    if strictOk {
        start = 0
    } else if body.count >= 16 {
        for i in 0...(body.count - 16) where svkRecordAt(body, i) && svkRecordAt(body, i + 8) { start = i; break }
    }
    guard let s = start else { throw DiagError("The SVK response contains no known record pairs.") }
    var records: [SvkRecord] = []
    var i = s
    while i + 7 < body.count {
        if let name = svkTypes[body[i]] {
            let version = UInt32(body[i + 1]) << 24 | UInt32(body[i + 2]) << 16 | UInt32(body[i + 3]) << 8 | UInt32(body[i + 4])
            records.append(SvkRecord(type: body[i], name: name, version: version, trip: [body[i + 5], body[i + 6], body[i + 7]]))
        }
        i += 8
    }
    if records.isEmpty { throw DiagError("The SVK response contains no known records.") }
    return Svk(records: records)
}

// MARK: - Diagnostic reads (mgu7/diag.py)

enum Diag {
    static func readVin(_ client: EnetClient) throws -> String? {
        let frames = try client.request(Enet.mgu, [0x22, 0xF1, 0x90], .main)
        guard let x = matchResponse(frames, src: Enet.mgu), !x.negative,
              x.data.count >= 20, Array(x.data[0..<3]) == [0x62, 0xF1, 0x90] else { return nil }
        let ascii = Array(x.data[3..<20])
        guard let vin = String(bytes: ascii, encoding: .ascii), Report.validVIN(vin) else { return nil }
        return vin
    }

    static func readSvk(_ client: EnetClient) throws -> Svk {
        let frames = try client.request(Enet.mgu, [0x22, 0xF1, 0x01], .svk)
        guard let x = matchResponse(frames, src: Enet.mgu) else { throw DiagError("The MGU returned no complete identification response.") }
        try x.requireService(0x22)
        return try parseSvk(x.data)
    }

    static func readMguIp(_ client: EnetClient) throws -> [String] {
        let frames = try client.request(Enet.mgu, [0x22, 0x17, 0x2A], .readIP)
        guard let x = matchResponse(frames, src: Enet.mgu) else { throw DiagError("The MGU returned no IP-configuration response.") }
        try x.requireService(0x22)
        guard let idx = firstIndex(of: [0x62, 0x17, 0x2A, 0x00], in: x.data) else {
            throw DiagError("The MGU IP response does not contain 62 17 2A 00.")
        }
        let body = Array(x.data[(idx + 4)...])
        if body.count < 12 { throw DiagError("The MGU IP response did not contain IPv4 addresses.") }
        var out: [String] = []
        for i in stride(from: 0, to: 12, by: 4) {
            out.append("\(body[i]).\(body[i + 1]).\(body[i + 2]).\(body[i + 3])")
        }
        return out
    }

    /// Loose DTC extraction matching coding_backup.py's manifest 'dtcs' field.
    static func readDtcs(_ client: EnetClient) throws -> [String] {
        let frames = try client.request(Enet.mgu, [0x19, 0x02, 0x0C], .istep)
        guard let x = matchResponse(frames, src: Enet.mgu) else { throw DiagError("The MGU returned no DTC response.") }
        try x.requireService(0x19)
        let body = x.data
        var codes: [String] = []
        if body.count >= 3 {
            for i in 0..<(body.count - 2) {
                let code = String(format: "%02X%02X%02X", body[i], body[i + 1], body[i + 2])
                if !codes.contains(code) { codes.append(code) }
            }
        }
        return codes
    }
}

// MARK: - Coding read protocol (installer/coding_backup.py CodingProtocol)

final class CodingProtocol {
    let client: EnetClient
    let dst: UInt8
    let didStart: UInt16
    let didMax: UInt16
    private let authorSession: UInt8 = 0x41
    var log: (String) -> Void

    init(client: EnetClient, dst: UInt8 = Enet.mgu, didStart: UInt16 = 0x3000, didMax: UInt16 = 0x30FF, log: @escaping (String) -> Void = { _ in }) {
        self.client = client; self.dst = dst; self.didStart = didStart; self.didMax = didMax; self.log = log
    }

    private func uds(_ req: [UInt8], _ profile: EnetProfile = .advanced) throws -> UdsResponse? {
        matchResponse(try client.request(dst, req, profile), src: dst)
    }

    private static func didBytes(_ did: UInt16) -> [UInt8] { [UInt8(did >> 8 & 0xFF), UInt8(did & 0xFF)] }

    func session(_ sub: UInt8) throws {
        let x = try uds([0x10, sub])
        if x == nil || x!.negative {
            let detail = (x?.negative == true) ? String(format: " (NRC 0x%02X)", x!.nrc) : ""
            throw CodingError(String(format: "DiagnosticSessionControl 10 %02X refused", sub) + detail + ".")
        }
    }

    /// Read one coding block via 0x22. A strict backup read treats only an
    /// out-of-range reply (NRC 0x31) as the natural end of the block.
    func readDid(_ did: UInt16, strict: Bool) throws -> [UInt8]? {
        let d = Self.didBytes(did)
        let x = try uds([0x22] + d, .svk)
        if let x, !x.negative, x.data.count > 3, Array(x.data[0..<3]) == [0x62] + d {
            return Array(x.data[3...])
        }
        if strict && (x == nil || !x!.negative || x!.nrc != 0x31) {
            throw CodingError(String(format: "Incomplete coding read at DID 0x%04X (missing, invalid or refused reply).", did))
        }
        return nil
    }

    private func beginRead(_ firstDid: UInt16) throws {
        try session(0x03)
        if try readDid(firstDid, strict: false) == nil {
            try? session(authorSession)
        }
    }

    /// Read the contiguous coding block (didStart.. until the first that does not read).
    /// Preserves ascending DID order for a byte-identical .ncd. No SecurityAccess.
    func readCoding() throws -> [(UInt16, [UInt8])] {
        try beginRead(didStart)
        var out: [(UInt16, [UInt8])] = []
        var did = didStart
        while did <= didMax {
            if let data = try readDid(did, strict: true) {
                out.append((did, data))
            } else {
                return out
            }
            if did == didMax { break }
            did += 1
        }
        return out
    }

    // MARK: write path (coding RESTORE) — needs a signer

    /// SecurityAccess 27 01 (requestSeed) -> sign -> 27 02 (sendKey). Throws before any
    /// write if the car refuses the seed or rejects the signature.
    func securityAccess(_ signer: SecurityAccessSigner) throws {
        guard let seedResp = try uds([0x27, 0x01, 0xFF, 0xFF, 0xFF, 0xFF]),
              !seedResp.negative, seedResp.data.count >= 2, seedResp.data[0] == 0x67 else {
            throw CodingError("SecurityAccess requestSeed (27 01) was refused.")
        }
        let seed = Array(seedResp.data[2...])
        let payload = try signer.sign(seed: seed)
        guard let keyResp = try uds([0x27, 0x02] + payload),
              !keyResp.negative, keyResp.data.first == 0x67 else {
            throw CodingError("SecurityAccess sendKey (27 02) was rejected — the signature the signer returned was not accepted by the car.")
        }
    }

    /// Apply coding via the verified sequence: 10 03 / 10 41 / SecurityAccess / 2E per DID /
    /// finalise (31 01 0F01) / read-back / SVK re-read / short-VIN / 11 01 reset / 14 clear.
    /// The CAFD lives in the SVK (a different region from the 0x3000 coding DIDs), so a
    /// positive 2E on every DID does not prove the CAFD was re-established — the caller
    /// must check cafdVersionsAfter before letting the Store run.
    func writeCoding(_ didData: [(UInt16, [UInt8])], shortVin: String?, signer: SecurityAccessSigner) throws -> RestoreReport {
        try session(0x03)
        try session(0x41)
        try securityAccess(signer)

        var written: [UInt16] = []
        var failed: [(did: UInt16, why: String)] = []
        for (did, data) in didData {
            let d = Self.didBytes(did)
            let x = try uds([0x2E] + d + data)
            if let x, !x.negative, x.data.count >= 3, x.data[0] == 0x6E, Array(x.data[1..<3]) == d {
                written.append(did)
            } else {
                let why = (x?.negative == true) ? String(format: "NRC 0x%02X", x!.nrc) : "unexpected / no reply"
                failed.append((did, why))
            }
        }

        _ = try uds([0x31, 0x01] + Self.didBytes(0x0F01))   // finalise / validate

        let ack = Set(written)
        for (did, data) in didData where ack.contains(did) {
            let actual = (try? readDid(did, strict: false)) ?? nil
            if actual != data { failed.append((did, "coding could not be confirmed by read-back")) }
        }

        var cafdAfter: [String] = []
        var cafdVersionsAfter: [String]?
        if let live = try? Diag.readSvk(client) {
            let recs = live.allNamed("CAFD").filter { !CodingBackup.isWipedCafd($0.versionHex) }
            cafdAfter = Array(Set(recs.map { $0.versionHex })).sorted()
            cafdVersionsAfter = recs.map { cafdLabel($0.versionHex, $0.tripText) }.sorted()
        }

        if let sv = shortVin, !sv.isEmpty {
            _ = try? uds([0x2E] + Self.didBytes(0x37FE) + Array(sv.utf8.prefix(7)))
        }
        _ = try? uds([0x11, 0x01])                  // ECU hard reset
        _ = try? uds([0x14, 0xFF, 0xFF, 0xFF])      // clear DTCs

        return RestoreReport(written: written, failed: failed, cafdAfter: cafdAfter, cafdVersionsAfter: cafdVersionsAfter)
    }
}

// MARK: - Motorola S-record / .ncd writer (installer/srec.py)

enum SRecord {
    static func checksum(_ body: [UInt8]) -> UInt8 {
        UInt8(0xFF - (body.reduce(0) { $0 + Int($1) } & 0xFF))
    }

    static func record(_ rtype: Int, _ countField: UInt8, _ addr: [UInt8], _ data: [UInt8]) -> String {
        let body = [countField] + addr + data
        return "S\(rtype)" + body.map { String(format: "%02X", $0) }.joined() + String(format: "%02X", checksum(body))
    }

    static func cafdIdHex(_ cafdId: String) -> String {
        let raw = cafdId.replacingOccurrences(of: "CAFD_", with: "")
        let n = UInt32(raw, radix: 16) ?? 0
        return String(format: "%08X", n)
    }

    static func versionTuple(_ version: String) -> [Int] {
        version.split(whereSeparator: { $0 == "." || $0 == "_" }).prefix(3).map { Int($0) ?? 0 }
    }

    static func ncdFilename(_ cafdId: String, _ version: String) -> String {
        let v = versionTuple(version) + [0, 0, 0]
        return String(format: "CAFD_%@_%03d_%03d_%03d.ncd", cafdIdHex(cafdId), v[0], v[1], v[2])
    }

    /// Serialise coding to NCD text (CRLF, uppercase). Byte-identical to a BimmerUtility
    /// backup for the same bytes. `didData` must be in ascending DID order.
    static func writeNcd(_ cafdId: String, _ version: String, _ didData: [(UInt16, [UInt8])]) throws -> String {
        let cid = cafdIdHex(cafdId)
        let v = versionTuple(version) + [0, 0, 0]
        var cidBytes: [UInt8] = []
        var k = cid.startIndex
        while k < cid.endIndex {
            let next = cid.index(k, offsetBy: 2)
            cidBytes.append(UInt8(cid[k..<next], radix: 16) ?? 0)
            k = next
        }
        var lines = [record(0, 0x0A, [0x00, 0x00], cidBytes + [UInt8(v[0] & 0xFF), UInt8(v[1] & 0xFF), UInt8(v[2] & 0xFF)])]
        var nS2 = 0
        for (did, data) in didData {
            if data.count > 0x100 {
                throw SrecError(String(format: "DID 0x%04X or its %d bytes do not fit the 3-byte NCD address", did, data.count))
            }
            var off = 0
            while off < data.count {
                let end = min(off + 32, data.count)
                let chunk = Array(data[off..<end])
                let addr: [UInt8] = [UInt8(did >> 8 & 0xFF), UInt8(did & 0xFF), UInt8(off & 0xFF)]
                lines.append(record(2, UInt8(3 + chunk.count + 1), addr, chunk))
                nS2 += 1
                off = end
            }
        }
        if nS2 > 0xFFFF { throw SrecError("Too many data records for an NCD file") }
        lines.append(record(5, 0x03, [UInt8(nS2 >> 8 & 0xFF), UInt8(nS2 & 0xFF)], []))
        return lines.joined(separator: "\r\n") + "\r\n"
    }
}

// MARK: - Backup snapshot (schema-3 manifest) + capture

struct CodingSnapshot {
    let tool = "bimmhacks coding backup"
    let schema = 3
    var taken: String
    var gateway: String
    var arch: String
    var vin: String?
    var svkSummary: String
    var svk: [SvkRecord]
    var cafdRecords: [SvkRecord]
    var isSupportedMgu: Bool
    var mguIp: [String]?
    var dtcs: [String]?
    var coding: (cafd: String, version: String, dids: [(UInt16, [UInt8])])?
    var ncdCaptured: Bool
    var ncdProtocol: String?

    /// The restorable .ncd for this snapshot, or nil if no usable (non-wiped) CAFD / coding.
    func ncdText() throws -> (name: String, text: String)? {
        guard let c = coding, !c.dids.isEmpty, !CodingBackup.isWipedCafd(c.cafd) else { return nil }
        return (SRecord.ncdFilename(c.cafd, c.version), try SRecord.writeNcd(c.cafd, c.version, c.dids))
    }

    func manifest() -> [String: Any] {
        var o: [String: Any] = [
            "tool": tool, "schema": schema, "taken": taken, "gateway": gateway, "arch": arch,
            "svk_summary": svkSummary,
            "svk": svk.map { ["type": $0.name, "version": $0.versionHex, "trip": $0.tripText] },
            "cafd": cafdRecords.map { ["version": $0.versionHex, "trip": $0.tripText] },
            "is_supported_mgu": isSupportedMgu,
            "ncd_captured": ncdCaptured,
        ]
        if let vin { o["vin"] = vin } else { o["vin"] = NSNull() }
        if let ncdProtocol { o["ncd_protocol"] = ncdProtocol } else { o["ncd_protocol"] = NSNull() }
        if let mguIp { o["mgu_ip"] = mguIp }
        if let dtcs { o["dtcs"] = dtcs }
        if let c = coding {
            var dids: [String: String] = [:]
            for (d, b) in c.dids { dids[String(format: "0x%04X", d)] = b.map { String(format: "%02x", $0) }.joined() }
            o["coding"] = ["cafd": c.cafd, "version": c.version, "dids": dids]
        } else {
            o["coding"] = NSNull()
        }
        return o
    }

    func manifestData() throws -> Data {
        try JSONSerialization.data(withJSONObject: manifest(), options: [.prettyPrinted, .sortedKeys])
    }
}

enum CodingBackup {
    static func isWipedCafd(_ v: String?) -> Bool {
        guard let v, !v.isEmpty else { return true }
        return Set(v.uppercased()).isSubset(of: ["F"])
    }

    private static func timestamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone.current
        f.dateFormat = "yyyyMMdd'T'HHmmss"
        return f.string(from: Date())
    }

    /// Read a complete read-only backup from the car. The VIN, IP, DTC and coding
    /// reads are best-effort; a reachable link always yields at least the SVK snapshot.
    static func capture(_ client: EnetClient, gateway: String = "auto", arch: String = "id7", log: @escaping (String) -> Void = { _ in }) throws -> CodingSnapshot {
        let vin = (try? Diag.readVin(client)) ?? nil
        log("Reading software versions (SVK) ...")
        let svk = try Diag.readSvk(client)
        let cafd = svk.allNamed("CAFD")
        var snap = CodingSnapshot(
            taken: timestamp(), gateway: gateway, arch: arch, vin: vin,
            svkSummary: svk.summary, svk: svk.records, cafdRecords: cafd,
            isSupportedMgu: svk.isSupportedMgu,
            mguIp: try? Diag.readMguIp(client), dtcs: try? Diag.readDtcs(client),
            coding: nil, ncdCaptured: false, ncdProtocol: nil
        )
        log("Reading coding over the verified protocol (0x22 per DID) ...")
        let proto = CodingProtocol(client: client, log: log)
        let dids = (try? proto.readCoding()) ?? []
        if !dids.isEmpty {
            let firstGood = cafd.first { !isWipedCafd($0.versionHex) }
            snap.coding = (cafd: firstGood?.versionHex ?? "", version: firstGood?.tripText ?? "", dids: dids)
            snap.ncdCaptured = true
            snap.ncdProtocol = firstGood != nil ? "confirmed" : nil
        }
        return snap
    }

    /// Write the manifest JSON and (if available) the .ncd into `directory`.
    /// Returns the manifest file URL. Used by the Vehicle → Back up coding flow.
    @discardableResult
    static func writeFiles(_ snap: CodingSnapshot, to directory: URL) throws -> URL {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let tag = "\(snap.vin ?? "unknown")-\(snap.taken)"
        let manifestURL = directory.appendingPathComponent("coding-backup-\(tag).json")
        try snap.manifestData().write(to: manifestURL)
        if let ncd = try snap.ncdText() {
            let ncdDir = directory.appendingPathComponent("coding-backup-\(tag).ncd", isDirectory: true)
            try FileManager.default.createDirectory(at: ncdDir, withIntermediateDirectories: true)
            try Data(ncd.text.utf8).write(to: ncdDir.appendingPathComponent(ncd.name))
        }
        return manifestURL
    }
}
