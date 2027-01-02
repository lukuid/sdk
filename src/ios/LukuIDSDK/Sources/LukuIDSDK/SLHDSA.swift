// SPDX-License-Identifier: Apache-2.0
// Pure-Swift FIPS 205 (SLH-DSA) implementation for archive sealing:
// - SLH-DSA-SHA2-192f (OID 2.16.840.1.101.3.4.3.23, pk=48 B, sk=96 B, sig=35664 B)
// - SLH-DSA-SHAKE-128f (OID 2.16.840.1.101.3.4.3.27, pk=32 B, sk=64 B, sig=17088 B)
// Uses CryptoKit (SHA256, SHA512, HMAC<SHA512>) and a self-contained FIPS 202 SHAKE256 sponge.

import CryptoKit
import Foundation
import Security

enum SLHDSAVariant: Sendable {
    case sha2_192f
    case shake_128f

    var name: String {
        switch self {
        case .sha2_192f: return "SLH-DSA-SHA2-192f"
        case .shake_128f: return "SLH-DSA-SHAKE-128f"
        }
    }

    var n: Int { self == .sha2_192f ? 24 : 16 }
    var h: Int { 66 }
    var d: Int { 22 }
    var hp: Int { 3 }
    var a: Int { self == .sha2_192f ? 8 : 6 }
    var k: Int { 33 }
    var m: Int { self == .sha2_192f ? 42 : 34 }
    var len1: Int { 2 * n }
    var len2: Int { 3 }
    var wlen: Int { len1 + len2 }
    var isShake: Bool { self == .shake_128f }
    var publicKeyBytes: Int { 2 * n }
    var secretKeyBytes: Int { 4 * n }
    var seedBytes: Int { 3 * n }
    var signatureBytes: Int { self == .sha2_192f ? 35664 : 17088 }
}

enum SLHDSA {
    private static let rc: [UInt64] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ]
    private static let rho: [UInt64] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14]
    private static let pi: [Int] = [0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4]

    private static let typeWotsHash: UInt32 = 0
    private static let typeWotsPk: UInt32 = 1
    private static let typeTree: UInt32 = 2
    private static let typeForsTree: UInt32 = 3
    private static let typeForsRoots: UInt32 = 4
    private static let typeWotsPrf: UInt32 = 5
    private static let typeForsPrf: UInt32 = 6

    private static func rotl(_ x: UInt64, _ n: UInt64) -> UInt64 {
        n == 0 ? x : ((x << n) | (x >> (64 - n)))
    }

    private static func keccakF1600(_ st: inout [UInt64]) {
        var c = [UInt64](repeating: 0, count: 5)
        var d = [UInt64](repeating: 0, count: 5)
        var b = [UInt64](repeating: 0, count: 25)
        for round in 0..<24 {
            for x in 0..<5 {
                c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20]
            }
            for x in 0..<5 {
                d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1)
            }
            for i in 0..<25 { st[i] ^= d[i % 5] }
            for i in 0..<25 { b[pi[i]] = rotl(st[i], rho[i]) }
            for y in stride(from: 0, to: 25, by: 5) {
                for x in 0..<5 {
                    st[y + x] = b[y + x] ^ ((~b[y + (x + 1) % 5]) & b[y + (x + 2) % 5])
                }
            }
            st[0] ^= rc[round]
        }
    }

    private static func shake256(_ data: [UInt8], outLen: Int) -> [UInt8] {
        let rate = 136
        var st = [UInt64](repeating: 0, count: 25)
        var buf = data
        buf.append(0x1F)
        while buf.count % rate != 0 { buf.append(0) }
        buf[buf.count - 1] ^= 0x80
        var off = 0
        while off < buf.count {
            for i in 0..<(rate / 8) {
                let base = off + i * 8
                var lane: UInt64 = 0
                for j in 0..<8 { lane |= UInt64(buf[base + j]) << (8 * j) }
                st[i] ^= lane
            }
            keccakF1600(&st)
            off += rate
        }
        var out: [UInt8] = []
        out.reserveCapacity(outLen + rate)
        while out.count < outLen {
            for i in 0..<(rate / 8) {
                var lane = st[i]
                for _ in 0..<8 {
                    out.append(UInt8(lane & 0xFF))
                    lane >>= 8
                }
            }
            if out.count < outLen { keccakF1600(&st) }
        }
        return Array(out.prefix(outLen))
    }

    private static func mgf1Sha512(_ seed: [UInt8], length: Int) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(length + 64)
        var ctr: UInt32 = 0
        while out.count < length {
            var input = seed
            input.append(UInt8((ctr >> 24) & 0xFF))
            input.append(UInt8((ctr >> 16) & 0xFF))
            input.append(UInt8((ctr >> 8) & 0xFF))
            input.append(UInt8(ctr & 0xFF))
            out.append(contentsOf: SHA512.hash(data: input))
            ctr &+= 1
        }
        return Array(out.prefix(length))
    }

    private static func adrsCompressed(_ a: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(22)
        out.append(a[3])
        out.append(contentsOf: a[8..<16])
        out.append(a[19])
        out.append(contentsOf: a[20..<32])
        return out
    }

    private static func writeBE32(_ a: inout [UInt8], _ offset: Int, _ val: UInt32) {
        a[offset] = UInt8((val >> 24) & 0xFF)
        a[offset + 1] = UInt8((val >> 16) & 0xFF)
        a[offset + 2] = UInt8((val >> 8) & 0xFF)
        a[offset + 3] = UInt8(val & 0xFF)
    }

    private static func readBE32(_ a: [UInt8], _ offset: Int) -> UInt32 {
        (UInt32(a[offset]) << 24) | (UInt32(a[offset + 1]) << 16) | (UInt32(a[offset + 2]) << 8) | UInt32(a[offset + 3])
    }

    private static func setLayer(_ a: inout [UInt8], _ layer: UInt32) { writeBE32(&a, 0, layer) }
    private static func setTree(_ a: inout [UInt8], _ tree: UInt64) {
        for i in 4..<8 { a[i] = 0 }
        for i in 0..<8 { a[8 + i] = UInt8((tree >> (56 - 8 * i)) & 0xFF) }
    }
    private static func setTypeClear(_ a: inout [UInt8], _ type: UInt32) {
        writeBE32(&a, 16, type)
        for i in 20..<32 { a[i] = 0 }
    }
    private static func setKP(_ a: inout [UInt8], _ kp: UInt32) { writeBE32(&a, 20, kp) }
    private static func setChain(_ a: inout [UInt8], _ c: UInt32) { writeBE32(&a, 24, c) }
    private static func setHash(_ a: inout [UInt8], _ h: UInt32) { writeBE32(&a, 28, h) }
    private static func setTreeHeight(_ a: inout [UInt8], _ th: UInt32) { writeBE32(&a, 24, th) }
    private static func setTreeIndex(_ a: inout [UInt8], _ ti: UInt32) { writeBE32(&a, 28, ti) }

    private static func prf(_ p: SLHDSAVariant, _ pkSeed: [UInt8], _ skSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        if p.isShake {
            return shake256(pkSeed + adrs + skSeed, outLen: p.n)
        }
        var buf = pkSeed
        buf.append(contentsOf: [UInt8](repeating: 0, count: 64 - p.n))
        buf.append(contentsOf: adrsCompressed(adrs))
        buf.append(contentsOf: skSeed)
        return Array(SHA256.hash(data: buf).prefix(p.n))
    }

    private static func f(_ p: SLHDSAVariant, _ pkSeed: [UInt8], _ adrs: [UInt8], _ m1: [UInt8]) -> [UInt8] {
        if p.isShake {
            return shake256(pkSeed + adrs + m1, outLen: p.n)
        }
        var buf = pkSeed
        buf.append(contentsOf: [UInt8](repeating: 0, count: 64 - p.n))
        buf.append(contentsOf: adrsCompressed(adrs))
        buf.append(contentsOf: m1)
        return Array(SHA256.hash(data: buf).prefix(p.n))
    }

    private static func hFn(_ p: SLHDSAVariant, _ pkSeed: [UInt8], _ adrs: [UInt8], _ m2: [UInt8]) -> [UInt8] {
        if p.isShake {
            return shake256(pkSeed + adrs + m2, outLen: p.n)
        }
        var buf = pkSeed
        buf.append(contentsOf: [UInt8](repeating: 0, count: 128 - p.n))
        buf.append(contentsOf: adrsCompressed(adrs))
        buf.append(contentsOf: m2)
        return Array(SHA512.hash(data: buf).prefix(p.n))
    }

    private static func tL(_ p: SLHDSAVariant, _ pkSeed: [UInt8], _ adrs: [UInt8], _ ml: [UInt8]) -> [UInt8] {
        hFn(p, pkSeed, adrs, ml)
    }

    private static func prfMsg(_ p: SLHDSAVariant, _ skPrf: [UInt8], _ optRand: [UInt8], _ msg: [UInt8]) -> [UInt8] {
        if p.isShake {
            return shake256(skPrf + optRand + msg, outLen: p.n)
        }
        let mac = HMAC<SHA512>.authenticationCode(for: optRand + msg, using: SymmetricKey(data: skPrf))
        return Array(mac.prefix(p.n))
    }

    private static func hMsg(_ p: SLHDSAVariant, _ r: [UInt8], _ pkSeed: [UInt8], _ pkRoot: [UInt8], _ msg: [UInt8]) -> [UInt8] {
        if p.isShake {
            return shake256(r + pkSeed + pkRoot + msg, outLen: p.m)
        }
        let digest = Array(SHA512.hash(data: r + pkSeed + pkRoot + msg))
        return mgf1Sha512(r + pkSeed + digest, length: p.m)
    }

    private static func chain(_ p: SLHDSAVariant, _ x: [UInt8], _ start: Int, _ steps: Int, _ pkSeed: [UInt8], _ adrs: inout [UInt8]) -> [UInt8] {
        var tmp = x
        for j in start..<(start + steps) {
            setHash(&adrs, UInt32(j))
            tmp = f(p, pkSeed, adrs, tmp)
        }
        return tmp
    }

    private static func base2b(_ x: [UInt8], _ b: Int, _ outLen: Int) -> [Int] {
        var out: [Int] = []
        out.reserveCapacity(outLen)
        var bits = 0
        var total = 0
        var idx = 0
        let mask = (1 << b) - 1
        for _ in 0..<outLen {
            while bits < b {
                total = (total << 8) | Int(x[idx])
                idx += 1
                bits += 8
            }
            bits -= b
            out.append((total >> bits) & mask)
        }
        return out
    }

    private static func wotsMsgDigits(_ p: SLHDSAVariant, _ msg: [UInt8]) -> [Int] {
        var digits = base2b(msg, 4, p.len1)
        var csum = 0
        for d in digits { csum += 15 - d }
        csum <<= 4
        digits.append(contentsOf: base2b([UInt8((csum >> 8) & 0xFF), UInt8(csum & 0xFF)], 4, p.len2))
        return digits
    }

    private static func wotsPkGen(_ p: SLHDSAVariant, _ skSeed: [UInt8], _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        let kp = readBE32(adrs, 20)
        var skAdrs = adrs
        setTypeClear(&skAdrs, typeWotsPrf)
        setKP(&skAdrs, kp)
        var cAdrs = adrs
        var tmp: [UInt8] = []
        tmp.reserveCapacity(p.wlen * p.n)
        for i in 0..<p.wlen {
            setChain(&skAdrs, UInt32(i))
            let sk = prf(p, pkSeed, skSeed, skAdrs)
            setChain(&cAdrs, UInt32(i))
            tmp.append(contentsOf: chain(p, sk, 0, 15, pkSeed, &cAdrs))
        }
        var pkAdrs = adrs
        setTypeClear(&pkAdrs, typeWotsPk)
        setKP(&pkAdrs, kp)
        return tL(p, pkSeed, pkAdrs, tmp)
    }

    private static func wotsSign(_ p: SLHDSAVariant, _ msg: [UInt8], _ skSeed: [UInt8], _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        let digits = wotsMsgDigits(p, msg)
        let kp = readBE32(adrs, 20)
        var skAdrs = adrs
        setTypeClear(&skAdrs, typeWotsPrf)
        setKP(&skAdrs, kp)
        var cAdrs = adrs
        var sig: [UInt8] = []
        sig.reserveCapacity(p.wlen * p.n)
        for (i, d) in digits.enumerated() {
            setChain(&skAdrs, UInt32(i))
            let sk = prf(p, pkSeed, skSeed, skAdrs)
            setChain(&cAdrs, UInt32(i))
            sig.append(contentsOf: chain(p, sk, 0, d, pkSeed, &cAdrs))
        }
        return sig
    }

    private static func wotsPkFromSig(_ p: SLHDSAVariant, _ sig: ArraySlice<UInt8>, _ msg: [UInt8], _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        let digits = wotsMsgDigits(p, msg)
        let base = sig.startIndex
        var cAdrs = adrs
        var tmp: [UInt8] = []
        tmp.reserveCapacity(p.wlen * p.n)
        for (i, d) in digits.enumerated() {
            setChain(&cAdrs, UInt32(i))
            let chunk = Array(sig[(base + i * p.n)..<(base + (i + 1) * p.n)])
            tmp.append(contentsOf: chain(p, chunk, d, 15 - d, pkSeed, &cAdrs))
        }
        var pkAdrs = adrs
        setTypeClear(&pkAdrs, typeWotsPk)
        setKP(&pkAdrs, readBE32(adrs, 20))
        return tL(p, pkSeed, pkAdrs, tmp)
    }

    private static func xmssNode(_ p: SLHDSAVariant, _ skSeed: [UInt8], _ i: UInt32, _ z: UInt32, _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        if z == 0 {
            var a = adrs
            setTypeClear(&a, typeWotsHash)
            setKP(&a, i)
            return wotsPkGen(p, skSeed, pkSeed, a)
        }
        let left = xmssNode(p, skSeed, 2 * i, z - 1, pkSeed, adrs)
        let right = xmssNode(p, skSeed, 2 * i + 1, z - 1, pkSeed, adrs)
        var a = adrs
        setTypeClear(&a, typeTree)
        setTreeHeight(&a, z)
        setTreeIndex(&a, i)
        return hFn(p, pkSeed, a, left + right)
    }

    private static func xmssSign(_ p: SLHDSAVariant, _ msg: [UInt8], _ skSeed: [UInt8], _ idx: UInt32, _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        var auth: [UInt8] = []
        auth.reserveCapacity(p.hp * p.n)
        for j in 0..<UInt32(p.hp) {
            auth.append(contentsOf: xmssNode(p, skSeed, (idx >> j) ^ 1, j, pkSeed, adrs))
        }
        var a = adrs
        setTypeClear(&a, typeWotsHash)
        setKP(&a, idx)
        return wotsSign(p, msg, skSeed, pkSeed, a) + auth
    }

    private static func xmssPkFromSig(_ p: SLHDSAVariant, _ idx: UInt32, _ sig: ArraySlice<UInt8>, _ msg: [UInt8], _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        var a = adrs
        setTypeClear(&a, typeWotsHash)
        setKP(&a, idx)
        let wotsSz = p.wlen * p.n
        let base = sig.startIndex
        var node = wotsPkFromSig(p, sig[base..<(base + wotsSz)], msg, pkSeed, a)
        var tAdrs = adrs
        setTypeClear(&tAdrs, typeTree)
        for k in 0..<p.hp {
            let authK = Array(sig[(base + wotsSz + k * p.n)..<(base + wotsSz + (k + 1) * p.n)])
            setTreeHeight(&tAdrs, UInt32(k + 1))
            setTreeIndex(&tAdrs, idx >> UInt32(k + 1))
            if ((idx >> UInt32(k)) & 1) == 0 {
                node = hFn(p, pkSeed, tAdrs, node + authK)
            } else {
                node = hFn(p, pkSeed, tAdrs, authK + node)
            }
        }
        return node
    }

    private static func forsSkGen(_ p: SLHDSAVariant, _ skSeed: [UInt8], _ pkSeed: [UInt8], _ adrs: [UInt8], _ idx: UInt32) -> [UInt8] {
        var a = adrs
        setTypeClear(&a, typeForsPrf)
        setKP(&a, readBE32(adrs, 20))
        setTreeIndex(&a, idx)
        return prf(p, pkSeed, skSeed, a)
    }

    private static func forsNode(_ p: SLHDSAVariant, _ skSeed: [UInt8], _ i: UInt32, _ z: UInt32, _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        if z == 0 {
            let sk = forsSkGen(p, skSeed, pkSeed, adrs, i)
            var a = adrs
            setTreeHeight(&a, 0)
            setTreeIndex(&a, i)
            return f(p, pkSeed, a, sk)
        }
        let left = forsNode(p, skSeed, 2 * i, z - 1, pkSeed, adrs)
        let right = forsNode(p, skSeed, 2 * i + 1, z - 1, pkSeed, adrs)
        var a = adrs
        setTreeHeight(&a, z)
        setTreeIndex(&a, i)
        return hFn(p, pkSeed, a, left + right)
    }

    private static func forsSign(_ p: SLHDSAVariant, _ md: [UInt8], _ skSeed: [UInt8], _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        let indices = base2b(md, p.a, p.k)
        var sig: [UInt8] = []
        sig.reserveCapacity(p.k * (1 + p.a) * p.n)
        for (i, idx) in indices.enumerated() {
            let uIdx = UInt32(idx)
            let ui = UInt32(i)
            sig.append(contentsOf: forsSkGen(p, skSeed, pkSeed, adrs, (ui << UInt32(p.a)) + uIdx))
            for j in 0..<p.a {
                let s = (uIdx >> UInt32(j)) ^ 1
                sig.append(contentsOf: forsNode(p, skSeed, (ui << UInt32(p.a - j)) + s, UInt32(j), pkSeed, adrs))
            }
        }
        return sig
    }

    private static func forsPkFromSig(_ p: SLHDSAVariant, _ sig: ArraySlice<UInt8>, _ md: [UInt8], _ pkSeed: [UInt8], _ adrs: [UInt8]) -> [UInt8] {
        let indices = base2b(md, p.a, p.k)
        let step = (p.a + 1) * p.n
        let base = sig.startIndex
        var roots: [UInt8] = []
        roots.reserveCapacity(p.k * p.n)
        var a = adrs
        for (i, idx) in indices.enumerated() {
            let off = base + i * step
            let sk = Array(sig[off..<(off + p.n)])
            let uIdx = UInt32(idx)
            let ui = UInt32(i)
            setTreeHeight(&a, 0)
            setTreeIndex(&a, (ui << UInt32(p.a)) + uIdx)
            var node = f(p, pkSeed, a, sk)
            for j in 0..<p.a {
                let authJ = Array(sig[(off + (j + 1) * p.n)..<(off + (j + 2) * p.n)])
                setTreeHeight(&a, UInt32(j + 1))
                setTreeIndex(&a, ((ui << UInt32(p.a)) + uIdx) >> UInt32(j + 1))
                if ((uIdx >> UInt32(j)) & 1) == 0 {
                    node = hFn(p, pkSeed, a, node + authJ)
                } else {
                    node = hFn(p, pkSeed, a, authJ + node)
                }
            }
            roots.append(contentsOf: node)
        }
        var rAdrs = adrs
        setTypeClear(&rAdrs, typeForsRoots)
        setKP(&rAdrs, readBE32(adrs, 20))
        return tL(p, pkSeed, rAdrs, roots)
    }

    private static func parseDigest(_ p: SLHDSAVariant, _ digest: [UInt8]) -> (md: [UInt8], idxTree: UInt64, idxLeaf: UInt32) {
        let mdLen = (p.k * p.a + 7) / 8
        let treeBits = p.h - p.hp
        let treeLen = (treeBits + 7) / 8
        let leafLen = (p.hp + 7) / 8
        let md = Array(digest[0..<mdLen])
        var idxTree: UInt64 = 0
        for b in digest[mdLen..<(mdLen + treeLen)] { idxTree = (idxTree << 8) | UInt64(b) }
        idxTree &= (UInt64(1) << UInt64(treeBits)) - 1
        var idxLeaf: UInt32 = 0
        for b in digest[(mdLen + treeLen)..<(mdLen + treeLen + leafLen)] { idxLeaf = (idxLeaf << 8) | UInt32(b) }
        idxLeaf &= (UInt32(1) << UInt32(p.hp)) - 1
        return (md, idxTree, idxLeaf)
    }

    private static func randomBytes(_ count: Int) throws -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = bytes.withUnsafeMutableBytes { ptr in
            SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw NSError(domain: "lukuid.slhdsa", code: -1, userInfo: [NSLocalizedDescriptionKey: "Secure randomness unavailable"])
        }
        return bytes
    }

    static func generateKeyPair(_ p: SLHDSAVariant, seed: Data? = nil) throws -> (publicKey: Data, secretKey: Data) {
        let seedBytes: [UInt8]
        if let seed {
            guard seed.count == p.seedBytes else {
                throw NSError(domain: "lukuid.slhdsa", code: -1, userInfo: [NSLocalizedDescriptionKey: "\(p.name) seed must be \(p.seedBytes) bytes"])
            }
            seedBytes = Array(seed)
        } else {
            seedBytes = try randomBytes(p.seedBytes)
        }
        let skSeed = Array(seedBytes[0..<p.n])
        let skPrf = Array(seedBytes[p.n..<(2 * p.n)])
        let pkSeed = Array(seedBytes[(2 * p.n)..<(3 * p.n)])
        var adrs = [UInt8](repeating: 0, count: 32)
        setLayer(&adrs, UInt32(p.d - 1))
        let pkRoot = xmssNode(p, skSeed, 0, UInt32(p.hp), pkSeed, adrs)
        return (Data(pkSeed + pkRoot), Data(skSeed + skPrf + pkSeed + pkRoot))
    }

    static func sign(_ p: SLHDSAVariant, secretKey: Data, message: Data, deterministic: Bool = false) throws -> Data {
        guard secretKey.count == p.secretKeyBytes else {
            throw NSError(domain: "lukuid.slhdsa", code: -1, userInfo: [NSLocalizedDescriptionKey: "Invalid \(p.name) secret key size"])
        }
        let sk = Array(secretKey)
        let skSeed = Array(sk[0..<p.n])
        let skPrf = Array(sk[p.n..<(2 * p.n)])
        let pkSeed = Array(sk[(2 * p.n)..<(3 * p.n)])
        let pkRoot = Array(sk[(3 * p.n)..<(4 * p.n)])
        let mPrime = [UInt8(0x00), UInt8(0x00)] + Array(message)
        let optRand = deterministic ? pkSeed : try randomBytes(p.n)
        let r = prfMsg(p, skPrf, optRand, mPrime)
        let digest = hMsg(p, r, pkSeed, pkRoot, mPrime)
        let (md, idxTree, idxLeaf) = parseDigest(p, digest)
        var adrs = [UInt8](repeating: 0, count: 32)
        setTree(&adrs, idxTree)
        setTypeClear(&adrs, typeForsTree)
        setKP(&adrs, idxLeaf)
        let sigFors = forsSign(p, md, skSeed, pkSeed, adrs)
        let pkFors = forsPkFromSig(p, sigFors[...], md, pkSeed, adrs)
        var htSig: [UInt8] = []
        htSig.reserveCapacity(p.d * (p.wlen + p.hp) * p.n)
        var cur = pkFors
        var tIdx = idxTree
        var lIdx = idxLeaf
        for layer in 0..<p.d {
            var ladrs = [UInt8](repeating: 0, count: 32)
            setLayer(&ladrs, UInt32(layer))
            setTree(&ladrs, tIdx)
            let s = xmssSign(p, cur, skSeed, lIdx, pkSeed, ladrs)
            htSig.append(contentsOf: s)
            if layer < p.d - 1 {
                cur = xmssPkFromSig(p, lIdx, s[...], cur, pkSeed, ladrs)
                lIdx = UInt32(tIdx & ((UInt64(1) << UInt64(p.hp)) - 1))
                tIdx >>= UInt64(p.hp)
            }
        }
        return Data(r + sigFors + htSig)
    }

    static func verify(_ p: SLHDSAVariant, publicKey: Data, signature: Data, message: Data) -> Bool {
        guard publicKey.count == p.publicKeyBytes, signature.count == p.signatureBytes else { return false }
        let pk = Array(publicKey)
        let sig = Array(signature)
        let pkSeed = Array(pk[0..<p.n])
        let pkRoot = Array(pk[p.n..<(2 * p.n)])
        let mPrime = [UInt8(0x00), UInt8(0x00)] + Array(message)
        let r = Array(sig[0..<p.n])
        let forsLen = p.k * (1 + p.a) * p.n
        let sigFors = sig[p.n..<(p.n + forsLen)]
        let sigHtStart = p.n + forsLen
        let digest = hMsg(p, r, pkSeed, pkRoot, mPrime)
        let (md, idxTree, idxLeaf) = parseDigest(p, digest)
        var adrs = [UInt8](repeating: 0, count: 32)
        setTree(&adrs, idxTree)
        setTypeClear(&adrs, typeForsTree)
        setKP(&adrs, idxLeaf)
        var cur = forsPkFromSig(p, sigFors, md, pkSeed, adrs)
        let xmssLen = (p.wlen + p.hp) * p.n
        var tIdx = idxTree
        var lIdx = idxLeaf
        for layer in 0..<p.d {
            var ladrs = [UInt8](repeating: 0, count: 32)
            setLayer(&ladrs, UInt32(layer))
            setTree(&ladrs, tIdx)
            let start = sigHtStart + layer * xmssLen
            cur = xmssPkFromSig(p, lIdx, sig[start..<(start + xmssLen)], cur, pkSeed, ladrs)
            lIdx = UInt32(tIdx & ((UInt64(1) << UInt64(p.hp)) - 1))
            tIdx >>= UInt64(p.hp)
        }
        return cur == pkRoot
    }
}
