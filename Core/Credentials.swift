import Foundation

// On-device credentials for the privileged flows (root enrollment, Store install over SSH,
// coding restore, ECU flash). Matches the existing coding-signer pattern in Signer.swift
// (CodingSigner.credentialURL): every credential here is
//
//   * never bundled in the IPA, never committed, never placed in CI;
//   * loaded at runtime from an uncommitted file under Application Support/Bimmhacks/;
//   * imported by the person using their own Files picker — Pocket never asks for one in
//     a text field, never logs one, never sends one anywhere.
//
// A client build that has not imported a given credential simply cannot run the flow that
// needs it; every call site checks `PocketCredential.isPresent` before offering the action.

enum PocketCredential: String, CaseIterable, Identifiable {
    case codingSigner          // mgu-sign-key.pem — SecurityAccess (27 02) for coding writes (Signer.swift)
    case sshRootKey            // ssh-root-key.pem — root login to the enrolled head unit (Store install)
    case enrollmentKey         // enrollment-key.pem — PKCS#8 key the enrollment certificate is issued to
    case pmoCertificate        // pmo-cert.pem — the PMO intermediate CA certificate (Enroll.swift)
    case pmoKey                // pmo-key.pem — the PMO intermediate CA private key, signs the enrollment cert
    case flashOperands         // flash-operands.bin — the 268-byte M7F1 SecurityAccess key material

    var id: String { rawValue }

    var filename: String {
        switch self {
        case .codingSigner: return "mgu-sign-key.pem"
        case .sshRootKey: return "ssh-root-key.pem"
        case .enrollmentKey: return "enrollment-key.pem"
        case .pmoCertificate: return "pmo-cert.pem"
        case .pmoKey: return "pmo-key.pem"
        case .flashOperands: return "flash-operands.bin"
        }
    }

    var title: String {
        switch self {
        case .codingSigner: return "Coding signer key"
        case .sshRootKey: return "SSH root key"
        case .enrollmentKey: return "Enrollment key"
        case .pmoCertificate: return "PMO certificate"
        case .pmoKey: return "PMO intermediate key"
        case .flashOperands: return "Flash security operands"
        }
    }

    var explanation: String {
        switch self {
        case .codingSigner: return "Signs coding writes (SecurityAccess 27 02). Without it, Restore refuses."
        case .sshRootKey: return "Logs in as root to an already-enrolled head unit for Store install."
        case .enrollmentKey: return "The private key the SSH enrollment certificate is issued to."
        case .pmoCertificate: return "The PMO intermediate CA certificate used to sign enrollment."
        case .pmoKey: return "The PMO intermediate CA private key. Keep this off every other device."
        case .flashOperands: return "The M7F1 security-operand blob (268 bytes) used to flash the MGU."
        }
    }
}

enum PocketCredentialStore {
    /// Application Support/Bimmhacks/<file> — never bundled, git-ignored, per credential.
    static func url(for credential: PocketCredential, fileManager: FileManager = .default) -> URL? {
        guard let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        return base.appendingPathComponent("Bimmhacks").appendingPathComponent(credential.filename)
    }

    static func isPresent(_ credential: PocketCredential, fileManager: FileManager = .default) -> Bool {
        guard let url = url(for: credential, fileManager: fileManager) else { return false }
        return fileManager.fileExists(atPath: url.path)
    }

    static func text(_ credential: PocketCredential, fileManager: FileManager = .default) -> String? {
        guard let url = url(for: credential, fileManager: fileManager) else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    static func bytes(_ credential: PocketCredential, fileManager: FileManager = .default) -> [UInt8]? {
        guard let url = url(for: credential, fileManager: fileManager) else { return nil }
        guard let data = try? Data(contentsOf: url) else { return nil }
        return [UInt8](data)
    }

    /// Import the file at `source` (from a document picker, already security-scoped by the
    /// caller) as `credential`. Stored 0600, excluded from backups and from iTunes/Finder file
    /// sharing, since it never needs to leave the device.
    static func importFile(from source: URL, as credential: PocketCredential, fileManager: FileManager = .default) throws {
        guard let destination = url(for: credential, fileManager: fileManager) else {
            throw StoreError("No Application Support directory is available on this device.")
        }
        let data = try Data(contentsOf: source)
        guard !data.isEmpty else { throw StoreError("\(credential.title): the chosen file is empty.") }
        try fileManager.createDirectory(at: destination.deletingLastPathComponent(),
                                        withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
        if fileManager.fileExists(atPath: destination.path) { try fileManager.removeItem(at: destination) }
        fileManager.createFile(atPath: destination.path, contents: data,
                               attributes: [.posixPermissions: 0o600,
                                            .protectionKey: FileProtectionType.complete])
        var excluded = URL(fileURLWithPath: destination.path)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? excluded.setResourceValues(values)
    }

    static func remove(_ credential: PocketCredential, fileManager: FileManager = .default) {
        guard let url = url(for: credential, fileManager: fileManager) else { return }
        try? fileManager.removeItem(at: url)
    }
}
