import XCTest
import CryptoKit
@testable import PocketCore

/// Coverage for M5b (Core/Gzip.swift + Core/Store.swift): gunzip against a vector, catalog
/// parsing/validation, deploy-tool extraction from a real artifact, kit assembly, the coding
/// gate, and the full first-install over a fake SSH transport.
final class StoreTests: XCTestCase {

    private func sha256(_ b: [UInt8]) -> String { SHA256.hash(data: Data(b)).map { String(format: "%02x", $0) }.joined() }
    private func b64(_ s: String) -> [UInt8] { [UInt8](Data(base64Encoded: s)!) }

    // gzip of ("hello gzip world\n" * 4), 68 bytes.
    private let gzipVector = "H4sIAAAAAAAC/8tIzcnJV0ivyixQKM8vyknhyiBdAACFj/zKRAAAAA=="
    // A real mgu-deploy@1.0.0.tgz: component.json + files/mgu-deploy.sh.
    private let deployTgz = "H4sIAAAAAAAC/+3TvW7DIBQFYM95CpeubYz5TfoqVQcwUDuKjVWcoYry7sUeWiVSx1iqer4FdLmC4XKa2I9x8MO0PaQ4FHdBMyXEsma3K2VMf++Xep3beVHSYgWnNJmP/HzxP51J58hLSfr307Pz4zF+kqeShO7oUy6/nslopva6YZvauSe1hkk1H9laSaMVt7XjvGGsaYIWkjlqrBU7b2jQVnIt97mNs31wgdOdUIJq4YQNdr6tj87Pd2kpyeXtUsA6lklXV8O9S/7zXH/NP+XsJv+1UMj/Kh4fKtsNVWo3vmlj+fMRNsgGAAAAAAAAAAAAAAAAAAAAwF/wBesheHgAKAAA"
    private let deployScriptSHA = "b165a763b1d33c22ccf7452d0abb48ea0f7b5375965a329fdf308464074d4bfb"

    func testGunzip() throws {
        let plain = try Gzip.gunzip(b64(gzipVector))
        XCTAssertEqual(plain.count, 68)
        XCTAssertEqual(sha256(plain), "011104d881d4d96a155ad12d50ed7b52d212aaf97e7ebf6fb8d8478fa7cbc9cc")
        XCTAssertEqual(String(decoding: plain, as: UTF8.self), String(repeating: "hello gzip world\n", count: 4))
    }

    func testCatalogParse() throws {
        let json = """
        { "schema": 2, "commit": "abc",
          "components": [
            { "id": "mgu-deploy", "kind": "tool", "version": "1.0.0",
              "artifact": { "name": "mgu-deploy@1.0.0.tgz", "sha256": "\(String(repeating: "a", count: 64))", "size": 10 } },
            { "id": "mgu-render", "kind": "app", "version": "2.3.4", "optional": true,
              "artifact": { "name": "mgu-render@2.3.4.tgz", "sha256": "\(String(repeating: "b", count: 64))", "size": 99 } }
          ] }
        """
        let (commit, comps) = try Catalog.parse(Array(json.utf8))
        XCTAssertEqual(commit, "abc")
        XCTAssertEqual(comps.count, 2)
        XCTAssertEqual(comps[0].id, "mgu-deploy")
        XCTAssertFalse(comps[0].optional)
        XCTAssertTrue(comps[1].optional)
        XCTAssertEqual(comps[1].artifact.size, 99)
    }

    func testCatalogRejectsBad() {
        // artifact name does not match <id>@<version>.tgz
        let bad = """
        { "schema": 1, "components": [
          { "id": "x", "kind": "app", "version": "1.0.0",
            "artifact": { "name": "wrong.tgz", "sha256": "\(String(repeating: "a", count: 64))", "size": 1 } } ] }
        """
        XCTAssertThrowsError(try Catalog.parse(Array(bad.utf8)))
        XCTAssertThrowsError(try Catalog.parse(Array("{\"schema\":3,\"components\":[]}".utf8)))
    }

    func testDeployToolFiles() throws {
        let files = try Store.deployToolFiles(b64(deployTgz))
        let byName = Dictionary(files.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        XCTAssertNotNil(byName["component.json"])
        guard let script = byName["mgu-deploy.sh"] else { return XCTFail("mgu-deploy.sh missing") }
        XCTAssertEqual(script.mode, 0o755)
        XCTAssertEqual(sha256(script.data), deployScriptSHA)
    }

    private func entry(_ id: String, _ version: String, optional: Bool = false) -> CatalogEntry {
        CatalogEntry(id: id, kind: id == "mgu-deploy" ? "tool" : "app", version: version, optional: optional,
                     artifact: CatalogArtifact(name: "\(id)@\(version).tgz", sha256: String(repeating: "a", count: 64), size: 1))
    }

    private func components() -> [StoreComponent] {
        [StoreComponent(entry: entry("mgu-deploy", "1.0.0"), data: b64(deployTgz)),
         StoreComponent(entry: entry("mgu-store", "2.0.0"), data: Array("store".utf8)),
         StoreComponent(entry: entry("mgu-render", "1.0.0", optional: true), data: Array("render".utf8)),
         StoreComponent(entry: entry("mgu-uplink", "1.0.0", optional: true), data: Array("uplink".utf8))]
    }

    func testInstallRendererOnly() throws {
        let fake = FakeSSH()
        fake.scripted[Store.codingCheck] = SSHExecResult(status: 0, stdout: Array("ok\n".utf8))
        let outcome = try Store.install(fake, components: components(),
                                        options: Store.InstallOptions(renderer: true, uplink: false, stageTag: 7),
                                        mtime: 1_700_000_000)
        XCTAssertEqual(outcome, .installed)

        // The second command is the staged install; its kit is the stdin.
        XCTAssertEqual(fake.commands.count, 2)
        XCTAssertTrue(fake.commands[1].contains("/var/opt/mgu-deploy-kit-7"))
        XCTAssertTrue(fake.commands[1].contains("tar -xf - -C"))

        let kit = Tar.parse(fake.lastInput)
        let names = Set(kit.map { $0.name })
        XCTAssertTrue(names.contains("mgu-deploy.sh"))        // deploy tool laid out loose
        XCTAssertTrue(names.contains("component.json"))
        XCTAssertTrue(names.contains("run.sh"))
        XCTAssertTrue(names.contains("sources.json"))
        XCTAssertTrue(names.contains("artifacts/mgu-deploy@1.0.0.tgz"))
        XCTAssertTrue(names.contains("artifacts/mgu-store@2.0.0.tgz"))
        XCTAssertTrue(names.contains("with/mgu-render@1.0.0.tgz"))   // chosen optional -> with/
        XCTAssertFalse(names.contains("with/mgu-uplink@1.0.0.tgz"))  // uplink:false -> excluded
        XCTAssertFalse(names.contains("artifacts/mgu-uplink@1.0.0.tgz"))

        let runSh = kit.first { $0.name == "run.sh" }
        XCTAssertEqual(runSh?.mode, 0o755)
    }

    func testCodingGateBlocks() throws {
        let fake = FakeSSH()
        fake.scripted[Store.codingCheck] = SSHExecResult(status: 0, stdout: Array("invalid\n".utf8))
        let blocked = try Store.install(fake, components: components(), mtime: 0)
        XCTAssertEqual(blocked, .codingBlocked("it is not valid"))
        XCTAssertEqual(fake.commands, [Store.codingCheck])   // nothing pushed

        // --force-coding goes ahead.
        let fake2 = FakeSSH()
        fake2.scripted[Store.codingCheck] = SSHExecResult(status: 0, stdout: Array("invalid\n".utf8))
        let forced = try Store.install(fake2, components: components(),
                                       options: Store.InstallOptions(forceCoding: true), mtime: 0)
        XCTAssertEqual(forced, .installed)
    }

    func testInstallFailurePropagates() throws {
        let fake = FakeSSH()
        fake.scripted[Store.codingCheck] = SSHExecResult(status: 0, stdout: Array("ok\n".utf8))
        fake.defaultStatus = 2   // the big install command (unscripted) returns 2
        let outcome = try Store.install(fake, components: components(), mtime: 0)
        XCTAssertEqual(outcome, .failed(2))
    }
}
