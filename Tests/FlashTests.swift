import XCTest
@testable import PocketCore

/// Coverage for M4a (Core/Flash.swift): the big-integer modexp and SecurityOperands key
/// against Python vectors, and the flash material parser against the real recorded
/// material (Resources/flash/*). No car is touched.
final class FlashTests: XCTestCase {

    /// Repo-root-relative asset (the checkout has Resources/flash on disk in CI).
    private func asset(_ name: String) throws -> [UInt8] {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()   // Tests/
            .deletingLastPathComponent()   // repo root
        return [UInt8](try Data(contentsOf: root.appendingPathComponent("Resources/flash/\(name)")))
    }

    private func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

    // MARK: BigUInt

    func testModPowSmallVector() throws {
        // pow(0xDEADBEEF, 0x10001, 0xFFFFFFFFFFFFFFC5) == 0x92cb439f64e425ca
        let base = BigUInt(bigEndianBytes: [0xDE, 0xAD, 0xBE, 0xEF])
        let exp = BigUInt(bigEndianBytes: [0x01, 0x00, 0x01])
        let mod = BigUInt(bigEndianBytes: [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC5])
        let r = BigUInt.modpow(base, exp, mod: mod)
        XCTAssertEqual(hex(try r.bytes(width: 8)), "92cb439f64e425ca")
    }

    func testBigUIntBytesRoundTrip() throws {
        let b: [UInt8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x00, 0xFF]
        XCTAssertEqual(try BigUInt(bigEndianBytes: b).bytes(width: 10), b)
        XCTAssertThrowsError(try BigUInt(bigEndianBytes: [0x01, 0x00]).bytes(width: 1))   // overflow
    }

    // MARK: SecurityOperands (real M7F1 blob)

    func testSecurityOperandsKeyVector() throws {
        let ops = try SecurityOperands(try asset("07_M7F1.bin"))
        let payload = try ops.computeKeyPayload(seed: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08], level: 2)
        // Vector generated from flash.py SecurityOperands.compute_key_payload on the same blob.
        let expected = "270200000020aab455d2f8e26030a31c9d0661f264ed0777c1b34aecff64a10da0fe555c680e70df4a409f620d1120e9328a2c59fe11b8e434b0a070d3a7caeff59692089385d0799f570e6424dbffd8f22644001090bd0897d4a8ff97fcb5c9e8c84d1886cb5227cace56337a5f96a8a19f8b01abba50a8d4d9b429de68de32151f02c610b1"
        XCTAssertEqual(payload.count, 134)
        XCTAssertEqual(hex(payload), expected)
    }

    func testSecurityOperandsRejectsBadBlob() {
        XCTAssertThrowsError(try SecurityOperands([UInt8](repeating: 0, count: 268)))   // wrong magic
        XCTAssertThrowsError(try SecurityOperands([UInt8](repeating: 0, count: 10)))    // wrong size
    }

    // MARK: FlashData (real recorded material)

    func testFlashContractID7() throws {
        let data = try FlashData.build(name: "id7", vin: "WBA12345678901234", material: try asset("13_HEXDUMP.txt"))
        XCTAssertEqual(data.frames.count, 174)
        XCTAssertEqual(data.padding, 0)
        XCTAssertTrue(data.validated)
        XCTAssertEqual(data.variant, "A")
        XCTAssertEqual(data.frames.first?.payload, [0x31, 0x03, 0xA0, 0xFD])
        XCTAssertEqual(data.frames.last?.payload, [0x11, 0x01])
        XCTAssertFalse(data.parts.isEmpty)
        XCTAssertGreaterThan(data.transferBytes, 0)
        // exactly one VIN-write frame carrying the VIN we passed
        let vinFrame: [UInt8] = [0x2E, 0xF1, 0x90] + Array("WBA12345678901234".utf8)
        XCTAssertEqual(data.frames.filter { $0.payload == vinFrame }.count, 1)
    }

    func testFlashContractsID8() throws {
        let bdc3 = try FlashData.build(name: "id8-bdc3", vin: "WBA12345678901234", material: try asset("14_HEXDUMP.txt"))
        XCTAssertEqual(bdc3.frames.count, 173)
        XCTAssertEqual(bdc3.padding, 7)
        let bcp = try FlashData.build(name: "id8-bcp", vin: "WBA12345678901234", material: try asset("15_HEXDUMP.txt"))
        XCTAssertEqual(bcp.frames.count, 173)
        XCTAssertEqual(bcp.padding, 9)
    }

    func testFlashRejectsBadVin() {
        XCTAssertThrowsError(try FlashData.build(name: "id7", vin: "SHORT", material: [0x00]))
        XCTAssertThrowsError(try FlashData.build(name: "nope", vin: "WBA12345678901234", material: [0x00]))
    }
}
