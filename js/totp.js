/* FLMLAB — Generatore TOTP (RFC 6238 / RFC 4226)
 * Implementazione pura in JavaScript (Base32 + HMAC-SHA-1 / SHA-256 / SHA-512)
 * Nessuna dipendenza esterna: funziona anche offline e su file://.
 * Autore: FerdinandoLM
 */
(function (global) {
    'use strict';

    var BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    function decodeBase32(input) {
        var cleaned = String(input || '').toUpperCase().replace(/[\s-]+/g, '').replace(/=+$/, '');
        if (!cleaned.length) {
            return null;
        }
        var bits = 0;
        var value = 0;
        var out = [];
        for (var i = 0; i < cleaned.length; i++) {
            var idx = BASE32_ALPHABET.indexOf(cleaned.charAt(i));
            if (idx === -1) {
                return null;
            }
            value = (value << 5) | idx;
            bits += 5;
            if (bits >= 8) {
                out.push((value >>> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        if (!out.length) {
            return null;
        }
        return new Uint8Array(out);
    }

    function encodeBase32(bytes) {
        var out = '';
        var bits = 0;
        var value = 0;
        for (var i = 0; i < bytes.length; i++) {
            value = (value << 8) | bytes[i];
            bits += 8;
            while (bits >= 5) {
                out += BASE32_ALPHABET.charAt((value >>> (bits - 5)) & 31);
                bits -= 5;
            }
        }
        if (bits > 0) {
            out += BASE32_ALPHABET.charAt((value << (5 - bits)) & 31);
        }
        return out;
    }

    function generateRandomSecret(byteLength) {
        var len = byteLength || 20;
        var bytes = new Uint8Array(len);
        if (global.crypto && typeof global.crypto.getRandomValues === 'function') {
            global.crypto.getRandomValues(bytes);
        } else {
            for (var i = 0; i < len; i++) {
                bytes[i] = Math.floor(Math.random() * 256);
            }
        }
        return encodeBase32(bytes);
    }

    /* ---------- SHA-1 (FIPS 180-4) ---------- */
    function rotl32(x, n) {
        return ((x << n) | (x >>> (32 - n))) >>> 0;
    }

    function rotr32(x, n) {
        return ((x >>> n) | (x << (32 - n))) >>> 0;
    }

    function sha1(msg) {
        var msgLen = msg.length;
        var bitLenHi = Math.floor((msgLen * 8) / 0x100000000);
        var bitLenLo = (msgLen * 8) >>> 0;
        var paddedLen = ((msgLen + 9 + 63) >> 6) << 6;
        var buf = new Uint8Array(paddedLen);
        buf.set(msg);
        buf[msgLen] = 0x80;
        var view = new DataView(buf.buffer);
        view.setUint32(paddedLen - 8, bitLenHi, false);
        view.setUint32(paddedLen - 4, bitLenLo, false);

        var h0 = 0x67452301;
        var h1 = 0xefcdab89;
        var h2 = 0x98badcfe;
        var h3 = 0x10325476;
        var h4 = 0xc3d2e1f0;
        var w = new Uint32Array(80);

        for (var offset = 0; offset < paddedLen; offset += 64) {
            var i;
            for (i = 0; i < 16; i++) {
                w[i] = view.getUint32(offset + i * 4, false);
            }
            for (i = 16; i < 80; i++) {
                w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
            }
            var a = h0, b = h1, c = h2, d = h3, e = h4;
            for (i = 0; i < 80; i++) {
                var f, k;
                if (i < 20) {
                    f = (b & c) | ((~b) & d);
                    k = 0x5a827999;
                } else if (i < 40) {
                    f = b ^ c ^ d;
                    k = 0x6ed9eba1;
                } else if (i < 60) {
                    f = (b & c) | (b & d) | (c & d);
                    k = 0x8f1bbcdc;
                } else {
                    f = b ^ c ^ d;
                    k = 0xca62c1d6;
                }
                var temp = (rotl32(a, 5) + f + e + k + w[i]) >>> 0;
                e = d;
                d = c;
                c = rotl32(b, 30);
                b = a;
                a = temp;
            }
            h0 = (h0 + a) >>> 0;
            h1 = (h1 + b) >>> 0;
            h2 = (h2 + c) >>> 0;
            h3 = (h3 + d) >>> 0;
            h4 = (h4 + e) >>> 0;
        }

        var out = new Uint8Array(20);
        var ov = new DataView(out.buffer);
        ov.setUint32(0, h0, false);
        ov.setUint32(4, h1, false);
        ov.setUint32(8, h2, false);
        ov.setUint32(12, h3, false);
        ov.setUint32(16, h4, false);
        return out;
    }

    /* ---------- SHA-256 (FIPS 180-4) ---------- */
    var SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);

    function sha256(msg) {
        var msgLen = msg.length;
        var bitLenHi = Math.floor((msgLen * 8) / 0x100000000);
        var bitLenLo = (msgLen * 8) >>> 0;
        var paddedLen = ((msgLen + 9 + 63) >> 6) << 6;
        var buf = new Uint8Array(paddedLen);
        buf.set(msg);
        buf[msgLen] = 0x80;
        var view = new DataView(buf.buffer);
        view.setUint32(paddedLen - 8, bitLenHi, false);
        view.setUint32(paddedLen - 4, bitLenLo, false);

        var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
        var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
        var w = new Uint32Array(64);

        for (var offset = 0; offset < paddedLen; offset += 64) {
            var i;
            for (i = 0; i < 16; i++) {
                w[i] = view.getUint32(offset + i * 4, false);
            }
            for (i = 16; i < 64; i++) {
                var s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                var s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }
            var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
            for (i = 0; i < 64; i++) {
                var S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
                var ch = (e & f) ^ ((~e) & g);
                var temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
                var S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
                var maj = (a & b) ^ (a & c) ^ (b & c);
                var temp2 = (S0 + maj) >>> 0;

                h = g; g = f; f = e;
                e = (d + temp1) >>> 0;
                d = c; c = b; b = a;
                a = (temp1 + temp2) >>> 0;
            }
            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
            h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
        }

        var out = new Uint8Array(32);
        var ov = new DataView(out.buffer);
        ov.setUint32(0, h0, false); ov.setUint32(4, h1, false);
        ov.setUint32(8, h2, false); ov.setUint32(12, h3, false);
        ov.setUint32(16, h4, false); ov.setUint32(20, h5, false);
        ov.setUint32(24, h6, false); ov.setUint32(28, h7, false);
        return out;
    }

    /* ---------- SHA-512 (FIPS 180-4, usando coppie 32-bit per massima compatibilità) ---------- */
    var SHA512_K_HI = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        0xca273ece, 0xd186b8c7, 0xeada7dd6, 0xf57d4f7f, 0x06f067aa, 0x0a637dc5, 0x113f9804, 0x1b710b35,
        0x28db77f5, 0x32caab7b, 0x3c9ebe0a, 0x431d67c4, 0x4cc5d4be, 0x597f299c, 0x5fcb6fab, 0x6c44198c
    ]);
    var SHA512_K_LO = new Uint32Array([
        0xd728ae22, 0x23ef65cd, 0xec4d3b2f, 0x8189dbbc, 0xf348b538, 0xb605d019, 0xaf194f9b, 0xda6d8118,
        0xa3030242, 0x45706fbe, 0x4ee4b28c, 0xd5ffb4e2, 0xf27b896f, 0x3b1696b1, 0x25c71235, 0xcf692694,
        0x9ef14ad2, 0x384f25e3, 0x8b8cd5b5, 0x77ac9c65, 0x592b0275, 0x6ea6e483, 0xbd41fbd4, 0x831153b5,
        0xee66dfab, 0x2db43210, 0x98fb213f, 0xbeef0ee4, 0x3da88fc2, 0x930aa725, 0xe003826f, 0x0a0e6e70,
        0x46d22ffc, 0x5c26c926, 0x5ac42aed, 0x9d95b3df, 0x8baf63de, 0x3c77b2a8, 0x47edaee6, 0x1482353b,
        0x4cf10364, 0xbc423001, 0xd0f89791, 0x0654be30, 0xd6ef5218, 0x5565a910, 0x5771202a, 0x32bbd1b8,
        0xb8d2d0c8, 0x5141ab53, 0xdf8eeb99, 0xe19b48a8, 0xc5c95a63, 0xe3418acb, 0x7763e373, 0xd6b2b8a3,
        0x5defb2fc, 0x43172f60, 0xa1f0ab72, 0x1a6439ec, 0x23631e28, 0xde82bde9, 0xb2c67915, 0xe372532b,
        0xea26619c, 0x21c0c207, 0xcde0eb1e, 0xee6ed178, 0x72176fba, 0xa2c898a6, 0xbef90dae, 0x131c471b,
        0x23047d84, 0x40c72493, 0x15c9bebc, 0x9c100d4c, 0xcb3e42b6, 0xfc657e2a, 0x3ad6faec, 0x4a475817
    ]);

    function rotr64Hi(hi, lo, n) {
        return n < 32
            ? ((hi >>> n) | (lo << (32 - n))) >>> 0
            : ((lo >>> (n - 32)) | (hi << (64 - n))) >>> 0;
    }

    function rotr64Lo(hi, lo, n) {
        return n < 32
            ? ((lo >>> n) | (hi << (32 - n))) >>> 0
            : ((hi >>> (n - 32)) | (lo << (64 - n))) >>> 0;
    }

    function shr64Hi(hi, lo, n) {
        return n < 32 ? (hi >>> n) : 0;
    }

    function shr64Lo(hi, lo, n) {
        return n < 32 ? (((lo >>> n) | (hi << (32 - n))) >>> 0) : (hi >>> (n - 32));
    }

    function sha512(msg) {
        var msgLen = msg.length;
        var bitLenHi = Math.floor((msgLen * 8) / 0x100000000);
        var bitLenLo = (msgLen * 8) >>> 0;
        var paddedLen = ((msgLen + 17 + 127) >> 7) << 7;
        var buf = new Uint8Array(paddedLen);
        buf.set(msg);
        buf[msgLen] = 0x80;
        var view = new DataView(buf.buffer);
        view.setUint32(paddedLen - 8, bitLenHi, false);
        view.setUint32(paddedLen - 4, bitLenLo, false);

        var hHi = new Uint32Array([
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]);
        var hLo = new Uint32Array([
            0xf3bcc908, 0x84caa73b, 0xfe94f82b, 0x5f1d36f1,
            0xade682d1, 0x2b3e6c1f, 0xfb41bd6b, 0x137e2179
        ]);
        var wHi = new Uint32Array(80);
        var wLo = new Uint32Array(80);

        for (var offset = 0; offset < paddedLen; offset += 128) {
            var i;
            for (i = 0; i < 16; i++) {
                wHi[i] = view.getUint32(offset + i * 8, false);
                wLo[i] = view.getUint32(offset + i * 8 + 4, false);
            }
            for (i = 16; i < 80; i++) {
                var xHi = wHi[i - 15], xLo = wLo[i - 15];
                var s0Hi = (rotr64Hi(xHi, xLo, 1) ^ rotr64Hi(xHi, xLo, 8) ^ shr64Hi(xHi, xLo, 7)) >>> 0;
                var s0Lo = (rotr64Lo(xHi, xLo, 1) ^ rotr64Lo(xHi, xLo, 8) ^ shr64Lo(xHi, xLo, 7)) >>> 0;

                var yHi = wHi[i - 2], yLo = wLo[i - 2];
                var s1Hi = (rotr64Hi(yHi, yLo, 19) ^ rotr64Hi(yHi, yLo, 61) ^ shr64Hi(yHi, yLo, 6)) >>> 0;
                var s1Lo = (rotr64Lo(yHi, yLo, 19) ^ rotr64Lo(yHi, yLo, 61) ^ shr64Lo(yHi, yLo, 6)) >>> 0;

                var loSum = wLo[i - 16] + s0Lo + wLo[i - 7] + s1Lo;
                var carry = Math.floor(loSum / 0x100000000);
                wLo[i] = loSum >>> 0;
                wHi[i] = (wHi[i - 16] + s0Hi + wHi[i - 7] + s1Hi + carry) >>> 0;
            }

            var aHi = hHi[0], aLo = hLo[0];
            var bHi = hHi[1], bLo = hLo[1];
            var cHi = hHi[2], cLo = hLo[2];
            var dHi = hHi[3], dLo = hLo[3];
            var eHi = hHi[4], eLo = hLo[4];
            var fHi = hHi[5], fLo = hLo[5];
            var gHi = hHi[6], gLo = hLo[6];
            var hhHi = hHi[7], hhLo = hLo[7];

            for (i = 0; i < 80; i++) {
                var S1Hi = (rotr64Hi(eHi, eLo, 14) ^ rotr64Hi(eHi, eLo, 18) ^ rotr64Hi(eHi, eLo, 41)) >>> 0;
                var S1Lo = (rotr64Lo(eHi, eLo, 14) ^ rotr64Lo(eHi, eLo, 18) ^ rotr64Lo(eHi, eLo, 41)) >>> 0;
                var chHi = ((eHi & fHi) ^ ((~eHi) & gHi)) >>> 0;
                var chLo = ((eLo & fLo) ^ ((~eLo) & gLo)) >>> 0;

                var t1LoFull = hhLo + S1Lo + chLo + SHA512_K_LO[i] + wLo[i];
                var t1Carry = Math.floor(t1LoFull / 0x100000000);
                var t1Lo = t1LoFull >>> 0;
                var t1Hi = (hhHi + S1Hi + chHi + SHA512_K_HI[i] + wHi[i] + t1Carry) >>> 0;

                var S0Hi = (rotr64Hi(aHi, aLo, 28) ^ rotr64Hi(aHi, aLo, 34) ^ rotr64Hi(aHi, aLo, 39)) >>> 0;
                var S0Lo = (rotr64Lo(aHi, aLo, 28) ^ rotr64Lo(aHi, aLo, 34) ^ rotr64Lo(aHi, aLo, 39)) >>> 0;
                var majHi = ((aHi & bHi) ^ (aHi & cHi) ^ (bHi & cHi)) >>> 0;
                var majLo = ((aLo & bLo) ^ (aLo & cLo) ^ (bLo & cLo)) >>> 0;

                var t2LoFull = S0Lo + majLo;
                var t2Carry = Math.floor(t2LoFull / 0x100000000);
                var t2Lo = t2LoFull >>> 0;
                var t2Hi = (S0Hi + majHi + t2Carry) >>> 0;

                hhHi = gHi; hhLo = gLo;
                gHi = fHi; gLo = fLo;
                fHi = eHi; fLo = eLo;

                var newELoFull = dLo + t1Lo;
                eLo = newELoFull >>> 0;
                eHi = (dHi + t1Hi + Math.floor(newELoFull / 0x100000000)) >>> 0;

                dHi = cHi; dLo = cLo;
                cHi = bHi; cLo = bLo;
                bHi = aHi; bLo = aLo;

                var newALoFull = t1Lo + t2Lo;
                aLo = newALoFull >>> 0;
                aHi = (t1Hi + t2Hi + Math.floor(newALoFull / 0x100000000)) >>> 0;
            }

            var valsHi = [aHi, bHi, cHi, dHi, eHi, fHi, gHi, hhHi];
            var valsLo = [aLo, bLo, cLo, dLo, eLo, fLo, gLo, hhLo];
            for (i = 0; i < 8; i++) {
                var sumLo = hLo[i] + valsLo[i];
                hLo[i] = sumLo >>> 0;
                hHi[i] = (hHi[i] + valsHi[i] + Math.floor(sumLo / 0x100000000)) >>> 0;
            }
        }

        var out = new Uint8Array(64);
        var ov = new DataView(out.buffer);
        for (var j = 0; j < 8; j++) {
            ov.setUint32(j * 8, hHi[j], false);
            ov.setUint32(j * 8 + 4, hLo[j], false);
        }
        return out;
    }

    var ALGORITHMS = {
        'SHA-1': { hash: sha1, blockSize: 64 },
        'SHA-256': { hash: sha256, blockSize: 64 },
        'SHA-512': { hash: sha512, blockSize: 128 }
    };

    function hmac(algorithm, keyBytes, messageBytes) {
        var spec = ALGORITHMS[algorithm];
        if (!spec) {
            throw new Error('Algoritmo non supportato: ' + algorithm);
        }
        var blockSize = spec.blockSize;
        var hashFn = spec.hash;
        var key = keyBytes.length > blockSize ? hashFn(keyBytes) : keyBytes;

        var iPad = new Uint8Array(blockSize + messageBytes.length);
        var oPad = new Uint8Array(blockSize + (algorithm === 'SHA-1' ? 20 : algorithm === 'SHA-256' ? 32 : 64));

        for (var i = 0; i < blockSize; i++) {
            var k = i < key.length ? key[i] : 0;
            iPad[i] = k ^ 0x36;
            oPad[i] = k ^ 0x5c;
        }
        iPad.set(messageBytes, blockSize);
        var innerHash = hashFn(iPad);
        oPad.set(innerHash, blockSize);
        return hashFn(oPad);
    }

    function generateTOTP(secretBase32, options) {
        var opts = options || {};
        var digits = opts.digits != null ? opts.digits : 6;
        var period = opts.period != null ? opts.period : 30;
        var algorithm = opts.algorithm || 'SHA-1';
        var timestampMs = opts.timestamp != null ? opts.timestamp : Date.now();

        var keyBytes = decodeBase32(secretBase32);
        if (!keyBytes) {
            return null;
        }

        var counter = Math.floor(timestampMs / 1000 / period);
        var counterBytes = new Uint8Array(8);
        var hi = Math.floor(counter / 0x100000000);
        var lo = counter >>> 0;
        var cv = new DataView(counterBytes.buffer);
        cv.setUint32(0, hi, false);
        cv.setUint32(4, lo, false);

        var digest = hmac(algorithm, keyBytes, counterBytes);
        var offset = digest[digest.length - 1] & 0x0f;
        var binary =
            ((digest[offset] & 0x7f) << 24) |
            ((digest[offset + 1] & 0xff) << 16) |
            ((digest[offset + 2] & 0xff) << 8) |
            (digest[offset + 3] & 0xff);

        var mod = Math.pow(10, digits);
        var code = String(binary % mod);
        while (code.length < digits) {
            code = '0' + code;
        }
        return code;
    }

    global.FLMTotp = {
        decodeBase32: decodeBase32,
        encodeBase32: encodeBase32,
        generateRandomSecret: generateRandomSecret,
        generateTOTP: generateTOTP
    };
})(typeof window !== 'undefined' ? window : globalThis);
