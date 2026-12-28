import Foundation
import CryptoKit

// On-car App Store install, ported from tools/mgu-store/mgu-install.js (GPL-3) firstInstall().
//
// The installer pre-stages components while online (Core fetch layer, M5c), then on the car's
// Wi-Fi builds a kit archive (the deploy tool's files loose + every component artifact + a
// run.sh + the updater sources) and pipes it into `tar -xf -` on the rooted head unit, where
// run.sh drives mgu-deploy.sh to install everything. Everything here runs against the
// SSHTransport protocol so it is exercised in CI with a fake transport.

struct StoreError: LocalizedError { let message: String; var errorDescription: String? { message }; init(_ m: String) { message = m } }

struct CatalogArtifact: Equatable {
    let name: String
    let sha256: String
    let size: Int
}

struct CatalogEntry: Equatable {
    let id: String
    let kind: String          // "app" | "tool"
    let version: String
    let optional: Bool
    let artifact: CatalogArtifact
}

/// A component with its artifact bytes already fetched (online pre-stage) or read from a folder.
struct StoreComponent {
    let entry: CatalogEntry
    let data: [UInt8]
}

enum Catalog {
    static func matches(_ pattern: String, _ s: String) -> Bool {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return false }
        return re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
    }
    static let idPattern = "^[a-z0-9][a-z0-9_-]{0,63}$"
    static let semverPattern = "^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$"
    static let shaPattern = "^[0-9a-f]{64}$"

    /// Parse and validate a catalog.json (schema 1 or 2) exactly as mgu-install.js parseCatalog does.
    static func parse(_ data: [UInt8], what: String = "catalog.json") throws -> (commit: String?, components: [CatalogEntry]) {
        guard let obj = (try? JSONSerialization.jsonObject(with: Data(data))) as? [String: Any] else {
            throw StoreError("\(what) is not JSON")
        }
        let schema = obj["schema"] as? Int
        guard schema == 1 || schema == 2, let comps = obj["components"] as? [[String: Any]] else {
            throw StoreError("\(what): schema is not 1 or 2")
        }
        var seen = Set<String>()
        var out: [CatalogEntry] = []
        for e in comps {
            guard let id = e["id"] as? String, matches(idPattern, id),
                  let kind = e["kind"] as? String, kind == "app" || kind == "tool",
                  let version = e["version"] as? String, matches(semverPattern, version),
                  let a = e["artifact"] as? [String: Any],
                  let name = a["name"] as? String, name == "\(id)@\(version).tgz",
                  let sha = a["sha256"] as? String, matches(shaPattern, sha),
                  let size = a["size"] as? Int, size > 0,
                  !seen.contains(id)
            else { throw StoreError("\(what): entry \(e["id"] as? String ?? "?") is malformed") }
            seen.insert(id)
            out.append(CatalogEntry(id: id, kind: kind, version: version,
                                    optional: (e["optional"] as? Bool) ?? false,
                                    artifact: CatalogArtifact(name: name, sha256: sha, size: size)))
        }
        return (obj["commit"] as? String, out)
    }
}

enum Store {
    static let storeRepo = "robertnisipeanu/mgu-store"
    static let deployPath = "/var/opt/mgu-deploy/mgu-deploy.sh"
    static let renderID = "mgu-render"
    static let uplinkID = "mgu-uplink"

    /// On the unit, in the staging folder: install every artifact (deploy tool among them), seed
    /// the updater sources, then each WITH component on its own so one it refuses (exit 2) is left
    /// out and the rest stays. (mgu-install.js RUN_SH.)
    static let runSh = """
    set -e
    S=$(cd "$(dirname "$0")" && pwd)
    set --
    for f in "$S"/artifacts/*.tgz; do set -- "$@" --artifact "$f"; done
    sh "$S/mgu-deploy.sh" install "$@" --skip-older --yes
    sh "$S/mgu-deploy.sh" updater-sources < "$S/sources.json"
    for f in "$S"/with/*.tgz; do
        [ -e "$f" ] || continue
        sh "$S/mgu-deploy.sh" install --artifact "$f" --skip-older --yes || { st=$?; [ $st -eq 2 ] || exit $st; echo "first-install: $(basename "$f") left out" >&2; }
    done

    """

    /// Read-only on the unit: prints "invalid" / "default" when the head unit's coding keeps the
    /// app manager from starting, else "ok". (mgu-install.js CODING_CHECK — one line, no double
    /// quote or backslash.)
    static let codingCheck = "/usr/bin/node -e 'var fs = require(`fs`), b = null, f, why = null, nul = String.fromCharCode(0);"
        + " try { b = fs.readFileSync(`/dev/shm/rawcodingdata`); } catch (e) {}"
        + " if (b && b.length === 0x1030) { f = b[0x28]; why = !(f & 8) ? `invalid` : f & 6 ? `default` : null; }"
        + " var manager = why && fs.readdirSync(`/proc`).some(function (p) {"
        + " var a; try { a = fs.readFileSync(`/proc/` + p + `/cmdline`, `utf8`).split(nul); } catch (e) { return false; }"
        + " return (a[0] === `node` || a[0].slice(-5) === `/node`) && a.slice(1).some(function (s) {"
        + " return s.indexOf(`oap-mainapp`) >= 0 && s.indexOf(`/src/main`) >= 0 && s.slice(-3) === `.js`; }); });"
        + " console.log(why && !manager ? why : `ok`);'"

    /// The updater's sources first-install seeds when it has none (mgu-install.js SOURCES).
    static let sourcesJSON = """
    {
      "schema": 1,
      "sources": [
        {
          "id": "mgu-store",
          "type": "github",
          "repo": "robertnisipeanu/mgu-store",
          "builtin": true
        },
        {
          "id": "idrive7-apps",
          "type": "github",
          "repo": "cauliflowermossgrape/idrive7-apps",
          "channel": "branch"
        },
        {
          "id": "idrive-apps",
          "type": "github",
          "repo": "robertnisipeanu/idrive-apps",
          "channel": "releases"
        },
        {
          "id": "car-apps",
          "type": "github",
          "repo": "IterioDev/car-apps",
          "channel": "tags"
        }
      ]
    }

    """

    private static func sha256Hex(_ b: [UInt8]) -> String {
        SHA256.hash(data: Data(b)).map { String(format: "%02x", $0) }.joined()
    }

    /// The deploy tool's own files from its artifact: component.json (its manifest) and
    /// files/<path>, each checked against the manifest. (mgu-install.js deployToolFiles.)
    static func deployToolFiles(_ artifact: [UInt8]) throws -> [Tar.Entry] {
        let members = Dictionary(Tar.parse(try Gzip.gunzip(artifact)).map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        guard let cjData = members["component.json"]?.data,
              let cj = (try? JSONSerialization.jsonObject(with: Data(cjData))) as? [String: Any],
              cj["id"] as? String == "mgu-deploy",
              let files = cj["files"] as? [[String: Any]] else {
            throw StoreError("the mgu-deploy artifact has no deploy tool manifest")
        }
        var out: [Tar.Entry] = []
        for f in files {
            guard let pathName = f["path"] as? String, !pathName.contains("/"),
                  let sha = f["sha256"] as? String,
                  let modeStr = f["mode"] as? String, let mode = UInt16(modeStr, radix: 8),
                  let m = members["files/\(pathName)"], sha256Hex(m.data) == sha else {
                throw StoreError("the mgu-deploy artifact's \(f["path"] as? String ?? "?") does not match its manifest")
            }
            out.append(Tar.Entry(name: pathName, data: m.data, mode: mode))
        }
        out.append(Tar.Entry(name: "component.json", data: cjData, mode: 0o644))
        return out
    }

    /// Assemble the kit archive: the deploy tool's files loose + every component under
    /// with/ (the optional WITH ones) or artifacts/ + run.sh + sources.json.
    static func buildKit(components: [StoreComponent], withIds: Set<String>, mtime: Int) throws -> [UInt8] {
        guard let deploy = components.first(where: { $0.entry.id == "mgu-deploy" }) else {
            throw StoreError("the catalog has no mgu-deploy")
        }
        var entries = try deployToolFiles(deploy.data)
        for c in components {
            let dir = withIds.contains(c.entry.id) ? "with" : "artifacts"
            entries.append(Tar.Entry(name: "\(dir)/\(c.entry.artifact.name)", data: c.data, mode: 0o644))
        }
        entries.append(Tar.Entry(name: "run.sh", data: Array(runSh.utf8), mode: 0o755))
        entries.append(Tar.Entry(name: "sources.json", data: Array(sourcesJSON.utf8), mode: 0o644))
        return try Tar.build(entries, mtime: mtime)
    }

    struct CodingStatus: Equatable { let ok: Bool; let why: String? }

    /// Stops before anything reaches the unit when its coding keeps MainApp from starting; a
    /// check that cannot run lets the install go on. (mgu-install.js checkCoding.)
    static func checkCoding(_ ssh: SSHTransport) throws -> CodingStatus {
        let r = try ssh.exec(codingCheck, input: [], capture: true)
        guard r.status == 0 else { return CodingStatus(ok: true, why: nil) }
        switch r.stdoutText.trimmingCharacters(in: .whitespacesAndNewlines) {
        case "default": return CodingStatus(ok: false, why: "it holds default values")
        case "invalid": return CodingStatus(ok: false, why: "it is not valid")
        default: return CodingStatus(ok: true, why: nil)
        }
    }

    struct InstallOptions {
        var renderer = true
        var uplink = true
        var forceCoding = false
        var stageTag = 0
        init(renderer: Bool = true, uplink: Bool = true, forceCoding: Bool = false, stageTag: Int = 0) {
            self.renderer = renderer; self.uplink = uplink; self.forceCoding = forceCoding; self.stageTag = stageTag
        }
    }

    enum InstallOutcome: Equatable {
        case installed
        case codingBlocked(String)
        case failed(Int32)
    }

    /// Run the first-install on the rooted head unit over SSH. `components` are the pre-fetched
    /// catalog components; `mtime` stamps the kit (use the current Unix time on device).
    static func install(_ ssh: SSHTransport,
                        components: [StoreComponent],
                        options: InstallOptions = InstallOptions(),
                        mtime: Int,
                        log: ((String) -> Void)? = nil) throws -> InstallOutcome {
        let coding = try checkCoding(ssh)
        if !coding.ok, !options.forceCoding {
            return .codingBlocked(coding.why ?? "the head unit's coding did not pass the check")
        }
        if !coding.ok {
            log?("Continuing anyway (force-coding): the coding check did not pass.")
        }

        var wantedIDs = Set<String>()
        if options.renderer { wantedIDs.insert(renderID) }
        if options.uplink { wantedIDs.insert(uplinkID) }
        let chosen = components.filter { !$0.entry.optional || wantedIDs.contains($0.entry.id) }
        guard chosen.contains(where: { $0.entry.id == "mgu-deploy" }) else {
            throw StoreError("the catalog has no mgu-deploy")
        }
        let withIds = Set(chosen.filter { $0.entry.optional && wantedIDs.contains($0.entry.id) }.map { $0.entry.id })

        let kit = try buildKit(components: chosen, withIds: withIds, mtime: mtime)
        let stage = "/var/opt/mgu-deploy-kit-\(options.stageTag)"
        let q = shQuote(stage)
        let cmd = "rm -rf \(q) && umask 077 && mkdir -p \(q) && tar -xf - -C \(q) && "
            + "{ sh \(q)/run.sh; st=$?; rm -rf \(q); exit $st; }"
        log?("installing \(chosen.count) component(s)")
        let r = try ssh.exec(cmd, input: kit, capture: true)
        if r.status != 0 {
            log?("first-install: the install on the unit ended with status \(r.status)")
            return .failed(r.status)
        }
        return .installed
    }
}
