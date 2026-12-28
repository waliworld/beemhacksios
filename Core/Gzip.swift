import Foundation
import Compression

// gzip decompression for the Store installer. mgu-install.js lays the deploy tool's own files
// loose in the kit (RUN_SH runs `$S/mgu-deploy.sh`), so the client must unpack the gzipped
// `mgu-deploy` artifact. The other component artifacts stay compressed and are extracted by
// the deploy tool on the car, so only decompression is needed here, not an encoder.
//
// Apple's Compression framework decodes the raw DEFLATE body; the gzip (RFC 1952) header and
// trailer are stripped manually.

enum Gzip {
    static func gunzip(_ input: [UInt8]) throws -> [UInt8] {
        guard input.count >= 18, input[0] == 0x1f, input[1] == 0x8b else {
            throw SSHError("gunzip: not a gzip stream")
        }
        guard input[2] == 0x08 else { throw SSHError("gunzip: unsupported compression method") }
        let flg = input[3]
        var off = 10
        func skipZeroTerminated() throws {
            while off < input.count, input[off] != 0 { off += 1 }
            off += 1
            guard off <= input.count else { throw SSHError("gunzip: truncated header") }
        }
        if flg & 0x04 != 0 {   // FEXTRA
            guard off + 2 <= input.count else { throw SSHError("gunzip: truncated FEXTRA") }
            let xlen = Int(input[off]) | (Int(input[off + 1]) << 8)
            off += 2 + xlen
        }
        if flg & 0x08 != 0 { try skipZeroTerminated() }   // FNAME
        if flg & 0x10 != 0 { try skipZeroTerminated() }   // FCOMMENT
        if flg & 0x02 != 0 { off += 2 }                   // FHCRC
        guard off + 8 <= input.count else { throw SSHError("gunzip: truncated stream") }

        // ISIZE: uncompressed size mod 2^32 (little-endian) in the trailer.
        let n = input.count
        let isize = Int(input[n - 4]) | (Int(input[n - 3]) << 8) | (Int(input[n - 2]) << 16) | (Int(input[n - 1]) << 24)
        let deflate = Array(input[off..<(n - 8)])

        let capacity = max(isize, 1)
        var dst = [UInt8](repeating: 0, count: capacity)
        let written = deflate.withUnsafeBufferPointer { src -> Int in
            dst.withUnsafeMutableBufferPointer { out in
                compression_decode_buffer(out.baseAddress!, capacity, src.baseAddress!, deflate.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written > 0 || isize == 0 else { throw SSHError("gunzip: inflate failed") }
        if written < dst.count { dst.removeLast(dst.count - written) }
        return dst
    }
}
