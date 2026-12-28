import XCTest
import CryptoKit
@testable import PocketCore

/// Coverage for M5a (Core/Tar.swift + Core/Ssh.swift): the ustar builder against a byte
/// vector from mgu-install.js tgz(), a tar round-trip, shell quoting, and the SSHTransport
/// protocol driven through a recording fake.
final class SshTests: XCTestCase {

    private func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

    private let entries: [Tar.Entry] = [
        Tar.Entry(name: "mgu-deploy.sh", data: Array("#!/bin/sh\necho hi\n".utf8), mode: 0o755),
        Tar.Entry(name: "components/mgu-store@1.2.3.tgz", data: Array(0...9), mode: 0o644),
    ]

    func testTarVector() throws {
        let tar = try Tar.build(entries, mtime: 1_700_000_000)
        XCTAssertEqual(tar.count, 3072)
        // Matches the uncompressed ustar bytes mgu-install.js tgz() produces for these entries.
        XCTAssertEqual(hex(Array(SHA256.hash(data: Data(tar)))),
                       "15020445af9b61c2eed5f2b10a87a59a03643d5425209aec45e6e7322389b89c")
    }

    func testTarRoundTrip() throws {
        let tar = try Tar.build(entries, mtime: 1_700_000_000)
        XCTAssertEqual(Tar.parse(tar), entries)
    }

    func testTarRejectsLongName() {
        XCTAssertThrowsError(try Tar.build([Tar.Entry(name: String(repeating: "x", count: 101), data: [])]))
    }

    func testShQuote() {
        XCTAssertEqual(shQuote("plain"), "'plain'")
        XCTAssertEqual(shQuote("a'b"), "'a'\\''b'")
        XCTAssertEqual(shQuote("rm -rf /x && echo"), "'rm -rf /x && echo'")
    }

    func testFakeTransport() throws {
        let fake = FakeSSH()
        fake.scripted["uname"] = SSHExecResult(status: 0, stdout: Array("Linux\n".utf8))
        let r = try fake.run("uname")
        XCTAssertTrue(r.ok)
        XCTAssertEqual(r.stdoutText, "Linux\n")
        _ = try fake.exec("tar -xf -", input: [1, 2, 3], capture: false)
        XCTAssertEqual(fake.commands, ["uname", "tar -xf -"])
        XCTAssertEqual(fake.lastInput, [1, 2, 3])
    }
}

/// Recording in-memory SSHTransport for tests.
final class FakeSSH: SSHTransport {
    var commands: [String] = []
    var lastInput: [UInt8] = []
    var scripted: [String: SSHExecResult] = [:]
    var defaultStatus: Int32 = 0    // status returned for commands with no scripted result
    private(set) var connected = false

    func connect() throws { connected = true }
    func close() { connected = false }

    func exec(_ command: String, input: [UInt8], capture: Bool) throws -> SSHExecResult {
        commands.append(command)
        lastInput = input
        return scripted[command] ?? SSHExecResult(status: defaultStatus, stdout: [])
    }
}
