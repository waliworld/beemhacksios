import Foundation
import Security
import CryptoKit

// MGU SSH enrollment, ported from tools/idrive7-8-ssh-root/mgu7/enroll.py.
//
// Enrollment activates the head unit's debug SSH access: read a one-time challenge from
// RoutineControl 0xA671, build an X.509 certificate that binds the enrollment key to that
// challenge and is signed by the bundled PMO intermediate key, then install it with
// RoutineControl 0xA0FD. Status byte 0x00 means debug mode (port 22) is up.
//
// The certificate DER is fully deterministic (fixed serial, fixed validity, no nonce), so
// the Swift build is asserted byte-for-byte against the Python enroll.py output in tests.
// This is the diagnostic half of root; the SSH login that uses it is M5.

struct EnrollError: LocalizedError { let message: String; var errorDescription: String? { message }; init(_ m: String) { message = m } }

// MARK: - DER building (enroll.py _tlv / _seq / _int / ...)

enum DER {
    static let oidRSA: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]
    static let oidSha256Rsa: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]
    static let nullTLV: [UInt8] = [0x05, 0x00]

    static func len(_ n: Int) -> [UInt8] {
        if n < 128 { return [UInt8(n)] }
        var tmp: [UInt8] = []
        var v = n
        while v > 0 { tmp.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return [UInt8(0x80 | tmp.count)] + tmp
    }
    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] { [tag] + len(content.count) + content }
    static func seq(_ parts: [[UInt8]]) -> [UInt8] { tlv(0x30, parts.flatMap { $0 }) }
    static func set(_ parts: [[UInt8]]) -> [UInt8] { tlv(0x31, parts.flatMap { $0 }) }
    static func oid(_ raw: [UInt8]) -> [UInt8] { tlv(0x06, raw) }
    static func octetString(_ c: [UInt8]) -> [UInt8] { tlv(0x04, c) }
    static func bitString(_ c: [UInt8]) -> [UInt8] { tlv(0x03, [0x00] + c) }
    static func utc(_ t: String) -> [UInt8] { tlv(0x17, Array(t.utf8)) }

    /// enroll.py _int: strip leading zeros, re-add one if the high bit is set.
    static func intFromContent(_ content: [UInt8]) -> [UInt8] {
        var v = content
        while v.count > 1 && v[0] == 0 { v.removeFirst() }
        if v.isEmpty { v = [0x00] }
        if v[0] & 0x80 != 0 { v = [0x00] + v }
        return tlv(0x02, v)
    }

    static func attr(_ oidBytes: [UInt8], _ valueTag: UInt8, _ text: String) -> [UInt8] {
        set([seq([oid(oidBytes), tlv(valueTag, Array(text.utf8))])])
    }

    // Minimal reader: the TLV at `off`, returning (tag, contentStart, contentEnd).
    static func readTLV(_ b: [UInt8], _ off: Int) throws -> (tag: UInt8, start: Int, end: Int) {
        guard off + 1 < b.count else { throw EnrollError("DER: truncated.") }
        let tag = b[off]
        var i = off + 1
        let first = b[i]; i += 1
        var length = 0
        if first < 0x80 { length = Int(first) } else {
            let n = Int(first & 0x7F)
            guard n >= 1, n <= 4, i + n <= b.count else { throw EnrollError("DER: bad length.") }
            for _ in 0..<n { length = (length << 8) | Int(b[i]); i += 1 }
        }
        let end = i + length
        guard end <= b.count else { throw EnrollError("DER: content overruns.") }
        return (tag, i, end)
    }

    /// Unwrap a PKCS#8 PrivateKeyInfo to its inner PKCS#1 RSAPrivateKey DER.
    static func pkcs1FromPkcs8(_ der: [UInt8]) throws -> [UInt8] {
        let seq = try readTLV(der, 0)
        guard seq.tag == 0x30 else { throw EnrollError("PKCS8: not a SEQUENCE.") }
        let version = try readTLV(der, seq.start)
        let alg = try readTLV(der, version.end)
        let pk = try readTLV(der, alg.end)
        guard pk.tag == 0x04 else { throw EnrollError("PKCS8: no privateKey OCTET STRING.") }
        return Array(der[pk.start..<pk.end])
    }

    /// Split a PKCS#1 RSAPublicKey (SEQUENCE { modulus, publicExponent }) into its two
    /// canonical INTEGER TLVs.
    static func rsaPublicComponents(_ der: [UInt8]) throws -> (nTLV: [UInt8], eTLV: [UInt8]) {
        let seq = try readTLV(der, 0)
        guard seq.tag == 0x30 else { throw EnrollError("RSA public: not a SEQUENCE.") }
        let nt = try readTLV(der, seq.start)
        let et = try readTLV(der, nt.end)
        guard nt.tag == 0x02, et.tag == 0x02 else { throw EnrollError("RSA public: expected two INTEGERs.") }
        return (Array(der[seq.start..<nt.end]), Array(der[nt.end..<et.end]))
    }
}

// MARK: - RSA material (enroll.py RsaKeyPair)

struct RsaMaterial {
    let privateKey: SecKey
    let nTLV: [UInt8]
    let eTLV: [UInt8]

    private static func makeKey(_ der: [UInt8]) throws -> SecKey {
        var err: Unmanaged<CFError>?
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ]
        guard let k = SecKeyCreateWithData(Data(der) as CFData, attrs as CFDictionary, &err) else {
            throw EnrollError("Not a usable RSA private key: \(cfErrorText(err)).")
        }
        return k
    }

    static func fromPrivateDER(_ der: [UInt8]) throws -> RsaMaterial {
        let priv = try makeKey(der)
        guard let pub = SecKeyCopyPublicKey(priv) else { throw EnrollError("Could not derive the RSA public key.") }
        var err: Unmanaged<CFError>?
        guard let ext = SecKeyCopyExternalRepresentation(pub, &err) as Data? else {
            throw EnrollError("Could not export the RSA public key: \(cfErrorText(err)).")
        }
        let (n, e) = try DER.rsaPublicComponents([UInt8](ext))
        return RsaMaterial(privateKey: priv, nTLV: n, eTLV: e)
    }

    static func fromPkcs1PEM(_ pem: String) throws -> RsaMaterial { try fromPrivateDER(pkcs1DER(fromPEM: pem)) }
    static func fromPkcs8PEM(_ pem: String) throws -> RsaMaterial { try fromPrivateDER(DER.pkcs1FromPkcs8(pkcs1DER(fromPEM: pem))) }

    func signPkcs1Sha256(_ message: [UInt8]) throws -> [UInt8] {
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(privateKey, .rsaSignatureMessagePKCS1v15SHA256, Data(message) as CFData, &err) as Data? else {
            throw EnrollError("The PMO signer failed: \(cfErrorText(err)).")
        }
        return [UInt8](sig)
    }

    var pubSeq: [UInt8] { DER.seq([nTLV, eTLV]) }
    func spkiDER() -> [UInt8] { DER.seq([DER.seq([DER.oid(DER.oidRSA), DER.nullTLV]), DER.bitString(pubSeq)]) }
}

// MARK: - Certificate (enroll.py build_certificate)

struct EnrolledCertificate {
    let der: [UInt8]
    let pem: String
}

enum Enroll {
    static let routineChallenge: [UInt8] = [0x31, 0x01, 0xA6, 0x71]
    static let routineInstall: [UInt8] = [0x31, 0x01, 0xA0, 0xFD]
    static let didReadback: [UInt8] = [0x22, 0x17, 0x2A]
    static let routineStatusOK: UInt8 = 0x00
    static let issuerCN = "PMOIntermediateCA UID=3939fa9a-c199-450a-9d6b-5e2341ad3641"

    static func isHexChallenge(_ s: String) -> Bool {
        s.count == 64 && s.allSatisfy { "0123456789ABCDEF".contains($0) }
    }

    static func build(challenge: String, enrollmentKeyPem: String, pmoCertPem: String, pmoKeyPem: String) throws -> EnrolledCertificate {
        guard isHexChallenge(challenge) else {
            throw EnrollError("A 64-character uppercase hexadecimal challenge identity is required.")
        }
        guard pmoCertPem.contains("-----BEGIN CERTIFICATE-----") else {
            throw EnrollError("The value is not a supported CERTIFICATE PEM.")
        }
        let ek = try RsaMaterial.fromPkcs8PEM(enrollmentKeyPem)
        let pk = try RsaMaterial.fromPkcs1PEM(pmoKeyPem)

        let algId = DER.seq([DER.oid(DER.oidSha256Rsa), DER.nullTLV])
        let ski = Array(Insecure.SHA1.hash(data: Data(DER.seq([ek.nTLV, ek.eTLV]))))
        let aki = Array(Insecure.SHA1.hash(data: Data(DER.seq([pk.nTLV, pk.eTLV]))))

        let c: [UInt8] = [0x55, 0x04, 0x06], st: [UInt8] = [0x55, 0x04, 0x08], l: [UInt8] = [0x55, 0x04, 0x07]
        let o: [UInt8] = [0x55, 0x04, 0x0A], ou: [UInt8] = [0x55, 0x04, 0x0B], cn: [UInt8] = [0x55, 0x04, 0x03]
        let issuer = DER.seq([
            DER.attr(c, 19, "DE"), DER.attr(st, 19, "Bavaria"), DER.attr(l, 19, "Vehicle"),
            DER.attr(o, 19, "BMW AG"), DER.attr(ou, 19, "Head Unit"), DER.attr(cn, 19, issuerCN),
        ])
        let subject = DER.seq([
            DER.attr(c, 19, "DE"), DER.attr(st, 12, "Bavaria"), DER.attr(l, 12, "Vehicle"),
            DER.attr(o, 12, "BMW AG"), DER.attr(ou, 12, "Head Unit"), DER.attr(cn, 12, challenge),
        ])
        let validity = DER.seq([DER.utc("700101000100Z"), DER.utc("380930235900Z")])
        let spki = DER.seq([DER.seq([DER.oid(DER.oidRSA), DER.nullTLV]), DER.bitString(DER.seq([ek.nTLV, ek.eTLV]))])
        let extensions = DER.tlv(0xA3, DER.seq([
            DER.seq([DER.oid([0x55, 0x1D, 0x13]), DER.octetString(DER.seq([]))]),
            DER.seq([DER.oid([0x55, 0x1D, 0x0F]), DER.tlv(0x01, [0xFF]), DER.octetString([0x03, 0x02, 0x05, 0xE0])]),
            DER.seq([DER.oid([0x55, 0x1D, 0x25]), DER.octetString([0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])]),
            DER.seq([DER.oid([0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x42, 0x01, 0x01]), DER.octetString([0x03, 0x02, 0x07, 0x80])]),
            DER.seq([DER.oid([0x55, 0x1D, 0x0E]), DER.octetString(DER.octetString(ski))]),
            DER.seq([DER.oid([0x55, 0x1D, 0x23]), DER.octetString(DER.seq([DER.tlv(0x80, aki)]))]),
        ]))
        let tbs = DER.seq([
            DER.tlv(0xA0, DER.intFromContent([0x02])), DER.intFromContent([0x01, 0xA9]),
            algId, issuer, validity, subject, spki, extensions,
        ])
        let signature = try pk.signPkcs1Sha256(tbs)
        guard signature.count == 256 else { throw EnrollError("The PMO signer did not return a 2048-bit signature.") }
        let certDER = DER.seq([tbs, algId, DER.bitString(signature)])
        return EnrolledCertificate(der: certDER, pem: pemEncode(certDER, "CERTIFICATE"))
    }

    static func pemEncode(_ der: [UInt8], _ label: String) -> String {
        let b64 = Data(der).base64EncodedString()
        var lines: [String] = []
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let end = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<end])); idx = end
        }
        return "-----BEGIN \(label)-----\r\n" + lines.joined(separator: "\r\n") + "\r\n-----END \(label)-----\r\n"
    }

    /// CRLF-normalise a PEM body the way enroll.py build_install_request does.
    static func crlf(_ b: [UInt8]) -> [UInt8] {
        var unix: [UInt8] = []
        var i = 0
        while i < b.count {
            if b[i] == 0x0D && i + 1 < b.count && b[i + 1] == 0x0A { unix.append(0x0A); i += 2 } else { unix.append(b[i]); i += 1 }
        }
        var out: [UInt8] = []
        for ch in unix { if ch == 0x0A { out.append(0x0D); out.append(0x0A) } else { out.append(ch) } }
        return out
    }

    static func buildInstallRequest(cert: EnrolledCertificate, pmoCertPem: String) -> [UInt8] {
        routineInstall + crlf(Array(cert.pem.utf8)) + crlf(Array(pmoCertPem.utf8))
    }

    static func extractChallengeText(_ payload: [UInt8]) throws -> String {
        let s = String(decoding: payload, as: UTF8.self).uppercased()
        let hex = s.filter { "0123456789ABCDEF".contains($0) }
        guard hex.count >= 64 else { throw EnrollError("The enrollment challenge was not decoded from the A6 71 response.") }
        return String(hex.suffix(64))
    }

    // MARK: diagnostic steps

    static func readChallenge(_ client: EnetClient, dst: UInt8 = Enet.mgu) throws -> String {
        let raw = try client.request(dst, routineChallenge, .advanced)
        guard let x = try requireResponse(raw, request: routineChallenge, src: dst) else {
            throw EnrollError("The ECU returned no enrollment challenge.")
        }
        return try extractChallengeText(x.data)
    }

    /// Install the certificate (RoutineControl 0xA0FD) and return the status byte
    /// (0x00 = debug SSH activated; any other value is a rejection).
    static func installCertificate(_ client: EnetClient, cert: EnrolledCertificate, pmoCertPem: String, dst: UInt8 = Enet.mgu) throws -> UInt8 {
        let request = buildInstallRequest(cert: cert, pmoCertPem: pmoCertPem)
        let raw = try client.request(dst, request, .advanced)
        guard let x = try requireResponse(raw, request: request, src: dst) else {
            throw EnrollError("The ECU returned no install response.")
        }
        let data = x.data
        guard data.count >= 5, Array(data[1..<4]) == Array(routineInstall[1..<4]) else {
            throw EnrollError("The A0 FD install reply was not a routine status.")
        }
        return data[4]
    }

    /// Confirm enrollment by reading 22 17 2A, resending on a transient busyRepeatRequest.
    /// Never throws — a readback that never clears is a non-fatal warning.
    @discardableResult
    static func readbackCertificateAddress(_ client: EnetClient, dst: UInt8 = Enet.mgu, retries: Int = 5, backoff: TimeInterval = 0.3) -> Bool {
        for attempt in 0..<retries {
            guard let raw = try? client.request(dst, didReadback, .advanced) else { return false }
            let x = matchResponse(raw, src: dst)
            if let x, !x.negative {
                return (try? x.require(didReadback)) != nil
            }
            if let x, x.negative, x.nrc == 0x21, attempt + 1 < retries {
                Thread.sleep(forTimeInterval: backoff); continue
            }
            return false
        }
        return false
    }
}
