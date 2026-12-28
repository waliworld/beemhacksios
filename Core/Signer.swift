import Foundation
import Security

// SecurityAccess (27 02) signer for HU_MGU coding writes, ported from the Bimmhacks
// reference signer (installer/signer/mgu-sign + bench_key.py).
//
// The 27 02 payload is the fixed 4-byte prefix 00 00 00 20 followed by a 128-byte
// RSA-1024 signature (PKCS#1 v1.5 over SHA-256 of the 8-byte SecurityAccess seed) —
// exactly what bench_key.sign produces, and what SecKeyCreateSignature with
// .rsaSignatureMessagePKCS1v15SHA256 produces, so the two interoperate.
//
// PERSONAL-BUILD-ONLY credential model (matching the desktop's on-machine key):
//   * No signing credential is ever bundled in the IPA or committed or placed in CI.
//   * CodingSigner.configured() loads an RSA private key at runtime from an
//     uncommitted on-device file (Application Support/Bimmhacks/mgu-sign-key.pem).
//   * A client build has no such file, so configured() returns nil and coding RESTORE
//     refuses with a clear message (the .ncd stays restorable with Autel / E-Sys).
//   * A real BMW head unit rejects a bench signature, so the bench path can never
//     code a real car; it exists only so the fake-car tests prove the sign/verify path.

let securityAccessPrefix: [UInt8] = [0x00, 0x00, 0x00, 0x20]
let securityAccessSigLen = 128   // RSA-1024 signature -> 132-byte payload with the prefix

struct SignerError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
    init(_ m: String) { message = m }
}

/// Produces the full 27 02 payload (prefix + signature) over an 8-byte seed.
protocol SecurityAccessSigner {
    func sign(seed: [UInt8]) throws -> [UInt8]
}

/// RSA signer over a SecKey. Works for both the maintainer's real credential (loaded
/// from PEM/DER) and the throwaway bench key used in tests.
final class RSASigner: SecurityAccessSigner {
    private let privateKey: SecKey
    init(privateKey: SecKey) { self.privateKey = privateKey }

    func sign(seed: [UInt8]) throws -> [UInt8] {
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(privateKey, .rsaSignatureMessagePKCS1v15SHA256, Data(seed) as CFData, &err) as Data? else {
            throw SignerError("Could not sign the SecurityAccess seed: \(cfErrorText(err)).")
        }
        let bytes = [UInt8](sig)
        guard bytes.count == securityAccessSigLen else {
            throw SignerError("The signer produced \(bytes.count) bytes; HU_MGU needs a \(securityAccessSigLen)-byte RSA-1024 signature.")
        }
        return securityAccessPrefix + bytes
    }

    /// The PKCS#1 RSAPrivateKey DER (what Security emits/accepts for RSA private keys).
    func externalDER() throws -> [UInt8] {
        var err: Unmanaged<CFError>?
        guard let der = SecKeyCopyExternalRepresentation(privateKey, &err) as Data? else {
            throw SignerError("Could not export the key: \(cfErrorText(err)).")
        }
        return [UInt8](der)
    }

    /// Build from a PKCS#1 RSA private key in DER form.
    static func fromDER(_ der: [UInt8]) throws -> RSASigner {
        var err: Unmanaged<CFError>?
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        guard let key = SecKeyCreateWithData(Data(der) as CFData, attrs as CFDictionary, &err) else {
            throw SignerError("The coding credential is not a usable RSA private key: \(cfErrorText(err)).")
        }
        return RSASigner(privateKey: key)
    }

    /// Build from a PEM file. Accepts a PKCS#1 "RSA PRIVATE KEY" body (base64 of DER).
    static func fromPEM(_ pem: String) throws -> RSASigner {
        try fromDER(pkcs1DER(fromPEM: pem))
    }
}

/// Throwaway RSA-1024 bench key for tests (installer/signer/bench_key.py). A real head
/// unit rejects its signatures; a fake car that trusts its public key verifies them.
enum BenchKey {
    static func generate() throws -> (signer: RSASigner, publicKey: SecKey) {
        var err: Unmanaged<CFError>?
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 1024,
        ]
        guard let priv = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            throw SignerError("Could not generate a bench key: \(cfErrorText(err)).")
        }
        guard let pub = SecKeyCopyPublicKey(priv) else { throw SignerError("Could not derive the bench public key.") }
        return (RSASigner(privateKey: priv), pub)
    }

    /// Verify a 27 02 payload against a public key, as a bench/fake car would.
    static func verify(seed: [UInt8], payload: [UInt8], publicKey: SecKey) -> Bool {
        guard payload.count == securityAccessPrefix.count + securityAccessSigLen,
              Array(payload.prefix(securityAccessPrefix.count)) == securityAccessPrefix else { return false }
        let sig = Array(payload.dropFirst(securityAccessPrefix.count))
        var err: Unmanaged<CFError>?
        return SecKeyVerifySignature(publicKey, .rsaSignatureMessagePKCS1v15SHA256, Data(seed) as CFData, Data(sig) as CFData, &err)
    }
}

/// Runtime gate: resolve the signer from the maintainer's uncommitted on-device
/// credential, or nil on a client build that has none.
enum CodingSigner {
    static func configured(fileManager: FileManager = .default) -> SecurityAccessSigner? {
        guard let url = credentialURL(fileManager),
              fileManager.fileExists(atPath: url.path),
              let pem = try? String(contentsOf: url, encoding: .utf8),
              let signer = try? RSASigner.fromPEM(pem) else { return nil }
        return signer
    }

    /// Application Support/Bimmhacks/mgu-sign-key.pem — never bundled, git-ignored.
    static func credentialURL(_ fm: FileManager) -> URL? {
        guard let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        return base.appendingPathComponent("Bimmhacks/mgu-sign-key.pem")
    }
}

func pkcs1DER(fromPEM pem: String) throws -> [UInt8] {
    let body = pem.split(whereSeparator: { $0 == "\n" || $0 == "\r" })
        .filter { !$0.hasPrefix("-----") }
        .joined()
    guard let data = Data(base64Encoded: body) else { throw SignerError("The credential PEM is not valid base64.") }
    return [UInt8](data)
}

func cfErrorText(_ e: Unmanaged<CFError>?) -> String {
    guard let e else { return "unknown error" }
    return (e.takeRetainedValue() as Error).localizedDescription
}
