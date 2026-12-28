import Foundation

// Minimal ustar tar, ported from tools/mgu-store/mgu-install.js tgz()/untgz(). The Store
// installer builds a kit archive of the deploy tool + component artifacts and pipes it into
// `tar -xf -` on the head unit. The component artifacts are already gzip-compressed, so the
// outer archive is plain (uncompressed) tar — functionally identical to the box's `tar -xzf`
// without needing a gzip encoder on the phone.

enum Tar {
    struct Entry: Equatable {
        let name: String
        let data: [UInt8]
        let mode: UInt16
        init(name: String, data: [UInt8], mode: UInt16 = 0o644) { self.name = name; self.data = data; self.mode = mode }
    }

    /// A ustar archive (owner 0:0, regular files), byte-for-byte as mgu-install.js tgz builds
    /// before gzip. `mtime` is a Unix timestamp.
    static func build(_ entries: [Entry], mtime: Int = 0) throws -> [UInt8] {
        var out: [UInt8] = []
        for e in entries {
            let nb = Array(e.name.utf8)
            guard nb.count <= 100 else { throw SSHError("tar: name over 100 bytes: \(e.name)") }
            var h = [UInt8](repeating: 0, count: 512)
            for (i, b) in nb.enumerated() { h[i] = b }

            // "%0*o\0": octal padded to len-1 digits then a NUL.
            func octal(_ v: Int, _ off: Int, _ len: Int) {
                var s = String(v, radix: 8)
                while s.count < len - 1 { s = "0" + s }
                let bytes = Array(s.utf8) + [0]
                for (i, b) in bytes.enumerated() where off + i < 512 { h[off + i] = b }
            }
            octal(Int(e.mode) & 0o7777, 100, 8)
            octal(0, 108, 8)   // uid
            octal(0, 116, 8)   // gid
            octal(e.data.count, 124, 12)
            octal(mtime, 136, 12)
            for i in 148..<156 { h[i] = 0x20 }          // checksum field = spaces while summing
            h[156] = UInt8(ascii: "0")                  // type: regular file
            let magic = Array("ustar\u{0}".utf8)        // "ustar\0"
            for (i, b) in magic.enumerated() { h[257 + i] = b }
            h[263] = UInt8(ascii: "0"); h[264] = UInt8(ascii: "0")   // version "00"

            let sum = h.reduce(0) { $0 + Int($1) }
            var cs = String(sum, radix: 8)
            while cs.count < 6 { cs = "0" + cs }
            let csBytes = Array(cs.utf8) + [0, 0x20]     // "%06o\0 "
            for (i, b) in csBytes.enumerated() { h[148 + i] = b }

            out += h
            out += e.data
            out += [UInt8](repeating: 0, count: (512 - (e.data.count % 512)) % 512)
        }
        out += [UInt8](repeating: 0, count: 1024)        // two zero blocks terminate the archive
        return out
    }

    /// The regular files of a plain ustar archive (names up to 100 bytes; "./" prefixes
    /// dropped). pax/GNU long-name extensions are not needed for the kits we build.
    static func parse(_ tar: [UInt8]) -> [Entry] {
        func str(_ slice: ArraySlice<UInt8>) -> String {
            String(decoding: slice.prefix { $0 != 0 }, as: UTF8.self)
        }
        var out: [Entry] = []
        var off = 0
        while off + 512 <= tar.count {
            let header = tar[off..<(off + 512)]
            if header.allSatisfy({ $0 == 0 }) { break }
            let size = Int(str(tar[(off + 124)..<(off + 136)]).trimmingCharacters(in: .whitespaces), radix: 8) ?? 0
            let type = tar[off + 156]
            var name = str(tar[off..<(off + 100)])
            while name.hasPrefix("./") { name.removeFirst(2) }
            let mode = UInt16(str(tar[(off + 100)..<(off + 108)]).trimmingCharacters(in: .whitespaces), radix: 8) ?? 0o644
            let dataStart = off + 512
            let dataEnd = min(dataStart + size, tar.count)
            let data = Array(tar[dataStart..<dataEnd])
            off = dataStart + ((size + 511) / 512) * 512
            if (type == UInt8(ascii: "0") || type == 0), !name.isEmpty {
                out.append(Entry(name: name, data: data, mode: mode))
            }
        }
        return out
    }
}
