import Foundation
import CryptoKit

// Fetches the MGU Store catalog from GitHub, the same source the desktop installer and the
// Store's own updater read (tools/mgu-store/mgu-install.js parseCatalog), and downloads each
// component's artifact, verifying it against the catalog's own recorded sha256 and size
// before it is ever used — never trust a download past what the signed catalog said it was.

enum CatalogFetchError: LocalizedError {
    case http(Int, String)
    case badJSON(String)
    case missingAsset(String)
    case checksumMismatch(String)

    var errorDescription: String? {
        switch self {
        case .http(let code, let what): return "\(what): the server returned HTTP \(code)."
        case .badJSON(let what): return "\(what): the response was not valid JSON."
        case .missingAsset(let name): return "The release has no asset named \(name)."
        case .checksumMismatch(let name): return "\(name) did not match the catalog's recorded checksum. Not installed."
        }
    }
}

enum CatalogFetch {
    /// GitHub's own public releases API, unauthenticated — the same `releases/tags/<tag>` shape
    /// Beem-Net and apps-archive already publish a "catalog" release under.
    static func releaseURL(owner: String, repo: String, tag: String) -> URL {
        URL(string: "https://api.github.com/repos/\(owner)/\(repo)/releases/tags/\(tag)")!
    }

    private struct Asset: Decodable { let name: String; let browser_download_url: String }
    private struct Release: Decodable { let assets: [Asset] }

    private static func assetURL(_ assets: [Asset], named name: String) throws -> URL {
        guard let asset = assets.first(where: { $0.name == name }), let url = URL(string: asset.browser_download_url) else {
            throw CatalogFetchError.missingAsset(name)
        }
        return url
    }

    private static func get(_ url: URL, what: String, session: URLSession) async throws -> [UInt8] {
        let (data, response) = try await session.data(from: url)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? -1
            throw CatalogFetchError.http(code, what)
        }
        return [UInt8](data)
    }

    /// Fetch catalog.json for `owner/repo`'s `tag` release and parse it (Store.swift's Catalog.parse).
    static func fetchCatalog(owner: String, repo: String, tag: String = "catalog",
                             session: URLSession = .shared) async throws -> (commit: String?, components: [CatalogEntry]) {
        let release: Release
        do {
            let bytes = try await get(releaseURL(owner: owner, repo: repo, tag: tag), what: "\(owner)/\(repo) release", session: session)
            release = try JSONDecoder().decode(Release.self, from: Data(bytes))
        } catch is DecodingError {
            throw CatalogFetchError.badJSON("\(owner)/\(repo) release")
        }
        let catalogURL = try assetURL(release.assets, named: "catalog.json")
        let catalogBytes = try await get(catalogURL, what: "catalog.json", session: session)
        return try Catalog.parse(catalogBytes)
    }

    /// Download and checksum-verify the chosen catalog entries' artifacts, by their recorded
    /// `artifact.name` — looked up as a release asset of the same owner/repo/tag.
    static func fetchComponents(owner: String, repo: String, tag: String = "catalog",
                                entries: [CatalogEntry], session: URLSession = .shared) async throws -> [StoreComponent] {
        let release: Release
        let bytes = try await get(releaseURL(owner: owner, repo: repo, tag: tag), what: "\(owner)/\(repo) release", session: session)
        release = try JSONDecoder().decode(Release.self, from: Data(bytes))
        var out: [StoreComponent] = []
        for entry in entries {
            let url = try assetURL(release.assets, named: entry.artifact.name)
            let data = try await get(url, what: entry.artifact.name, session: session)
            guard data.count == entry.artifact.size else { throw CatalogFetchError.checksumMismatch(entry.artifact.name) }
            let digest = SHA256.hash(data: Data(data)).map { String(format: "%02x", $0) }.joined()
            guard digest == entry.artifact.sha256 else { throw CatalogFetchError.checksumMismatch(entry.artifact.name) }
            out.append(StoreComponent(entry: entry, data: data))
        }
        return out
    }
}
