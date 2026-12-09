/*!
 * decrypt-core.js: 브라우저/Node 공용 순수 JavaScript 복호화 엔진
 * 외부 라이브러리·네트워크 없이 동작합니다. (WebCrypto가 있으면 해시·PBKDF2에만 사용, 없으면 순수 JS)
 *
 * 블록 암호: AES, ARIA, SEED, SM4, Camellia, 3DES, DES, Blowfish, IDEA
 * 모드: ECB, CBC, CFB, CFB8, OFB, CTR, GCM, CCM, KW(RFC 3394)
 * 스트림/AEAD: ChaCha20, ChaCha20-Poly1305, XChaCha20-Poly1305, RC4
 * RSA: OAEP(SHA-1/256/384/512), PKCS#1 v1.5 / PKCS#1·PKCS#8·암호화된 PKCS#8(PBES2) 개인키
 *
 * License: MIT
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.DecryptCore = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  class DecryptError extends Error {}
  const fail = (msg) => { throw new DecryptError(msg); };

  // ============================================================ 바이트 유틸
  const u8 = (n) => new Uint8Array(n);
  const fromHex = (h) => {
    const s = h.replace(/^0x/i, "");
    const out = u8(s.length >> 1);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  };
  const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const fromB64 = (s) => {
    let t = s.replace(/-/g, "+").replace(/_/g, "/");
    while (t.length % 4) t += "=";
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t)) throw new Error("bad base64");
    const clean = t.replace(/=+$/, "");
    const out = u8(Math.floor((clean.length * 3) / 4));
    let bits = 0, acc = 0, j = 0;
    for (const ch of clean) {
      acc = (acc << 6) | B64.indexOf(ch); bits += 6;
      if (bits >= 8) { bits -= 8; out[j++] = (acc >> bits) & 255; }
    }
    return out.subarray(0, j);
  };
  const toB64 = (b) => {
    let s = "";
    for (let i = 0; i < b.length; i += 3) {
      const n = (b[i] << 16) | ((b[i + 1] || 0) << 8) | (b[i + 2] || 0);
      s += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + (i + 1 < b.length ? B64[(n >> 6) & 63] : "=") + (i + 2 < b.length ? B64[n & 63] : "=");
    }
    return s;
  };
  const utf8 = (s) => new TextEncoder().encode(s);
  const utf8dec = (b, fatal = true) => new TextDecoder("utf-8", { fatal }).decode(b);
  const concat = (...arrs) => {
    const out = u8(arrs.reduce((n, a) => n + a.length, 0));
    let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  };
  const xor = (a, b) => { const n = Math.min(a.length, b.length), o = u8(n); for (let i = 0; i < n; i++) o[i] = a[i] ^ b[i]; return o; };
  const ctEq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };
  const rotl32 = (v, c) => ((v << c) | (v >>> (32 - c))) >>> 0;

  /** 문자열 → 바이트. enc: auto | hex | base64 | utf8 */
  function decode(value, enc = "auto", name = "값") {
    if (value instanceof Uint8Array) return value;
    if (enc === "utf8") return utf8(value);
    const compact = value.replace(/\s+/g, "");
    if (enc === "auto") enc = /^(0x)?[0-9a-fA-F]+$/.test(compact) && compact.replace(/^0x/i, "").length % 2 === 0 ? "hex" : "base64";
    try {
      if (enc === "hex") {
        if (!/^(0x)?[0-9a-fA-F]*$/.test(compact) || compact.replace(/^0x/i, "").length % 2) throw new Error();
        return fromHex(compact);
      }
      return fromB64(compact);
    } catch (e) {
      fail(`${name} 값을 ${enc}(으)로 해석할 수 없습니다. 인코딩 선택을 확인하세요.`);
    }
  }

  // ============================================================ AES (FIPS 197)
  const AES = (() => {
    const S = u8(256), SI = u8(256);
    const rotl8 = (x, s) => ((x << s) | (x >> (8 - s))) & 255;
    let p = 1, q = 1;
    do {
      p = (p ^ (p << 1) ^ (p & 0x80 ? 0x1b : 0)) & 255;
      q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255;
      if (q & 0x80) q ^= 0x09;
      S[p] = (q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63) & 255;
    } while (p !== 1);
    S[0] = 0x63;
    for (let i = 0; i < 256; i++) SI[S[i]] = i;
    const mul = (a, b) => { let r = 0; while (b) { if (b & 1) r ^= a; a = (a << 1) ^ (a & 0x80 ? 0x11b : 0); b >>= 1; } return r & 255; };
    const T = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)];
    const D = [new Uint32Array(256), new Uint32Array(256), new Uint32Array(256), new Uint32Array(256)];
    for (let i = 0; i < 256; i++) {
      const s = S[i], si = SI[i];
      let t = ((mul(s, 2) << 24) | (s << 16) | (s << 8) | mul(s, 3)) >>> 0;
      let d = ((mul(si, 14) << 24) | (mul(si, 9) << 16) | (mul(si, 13) << 8) | mul(si, 11)) >>> 0;
      for (let k = 0; k < 4; k++) { T[k][i] = t; D[k][i] = d; t = ((t >>> 8) | (t << 24)) >>> 0; d = ((d >>> 8) | (d << 24)) >>> 0; }
    }
    function expand(key) {
      const nk = key.length / 4, nr = nk + 6, w = new Uint32Array(4 * (nr + 1));
      for (let i = 0; i < nk; i++) w[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3]) >>> 0;
      let rcon = 1;
      for (let i = nk; i < w.length; i++) {
        let t = w[i - 1];
        if (i % nk === 0) {
          t = ((S[(t >>> 16) & 255] << 24) | (S[(t >>> 8) & 255] << 16) | (S[t & 255] << 8) | S[t >>> 24]) ^ (rcon << 24);
          rcon = mul(rcon, 2);
        } else if (nk > 6 && i % nk === 4) {
          t = (S[t >>> 24] << 24) | (S[(t >>> 16) & 255] << 16) | (S[(t >>> 8) & 255] << 8) | S[t & 255];
        }
        w[i] = (w[i - nk] ^ t) >>> 0;
      }
      const dw = new Uint32Array(w.length);
      for (let r = 0; r <= nr; r++) {
        for (let c = 0; c < 4; c++) {
          const v = w[4 * (nr - r) + c];
          dw[4 * r + c] = r === 0 || r === nr ? v
            : (D[0][S[v >>> 24]] ^ D[1][S[(v >>> 16) & 255]] ^ D[2][S[(v >>> 8) & 255]] ^ D[3][S[v & 255]]) >>> 0;
        }
      }
      return { w, dw, nr };
    }
    function crypt(b, rk, nr, TT, SB, inv) {
      let s0 = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) ^ rk[0];
      let s1 = ((b[4] << 24) | (b[5] << 16) | (b[6] << 8) | b[7]) ^ rk[1];
      let s2 = ((b[8] << 24) | (b[9] << 16) | (b[10] << 8) | b[11]) ^ rk[2];
      let s3 = ((b[12] << 24) | (b[13] << 16) | (b[14] << 8) | b[15]) ^ rk[3];
      const [A, B, C, Dd] = TT;
      for (let r = 1; r < nr; r++) {
        const k = 4 * r;
        let t0, t1, t2, t3;
        if (!inv) {
          t0 = A[s0 >>> 24] ^ B[(s1 >>> 16) & 255] ^ C[(s2 >>> 8) & 255] ^ Dd[s3 & 255] ^ rk[k];
          t1 = A[s1 >>> 24] ^ B[(s2 >>> 16) & 255] ^ C[(s3 >>> 8) & 255] ^ Dd[s0 & 255] ^ rk[k + 1];
          t2 = A[s2 >>> 24] ^ B[(s3 >>> 16) & 255] ^ C[(s0 >>> 8) & 255] ^ Dd[s1 & 255] ^ rk[k + 2];
          t3 = A[s3 >>> 24] ^ B[(s0 >>> 16) & 255] ^ C[(s1 >>> 8) & 255] ^ Dd[s2 & 255] ^ rk[k + 3];
        } else {
          t0 = A[s0 >>> 24] ^ B[(s3 >>> 16) & 255] ^ C[(s2 >>> 8) & 255] ^ Dd[s1 & 255] ^ rk[k];
          t1 = A[s1 >>> 24] ^ B[(s0 >>> 16) & 255] ^ C[(s3 >>> 8) & 255] ^ Dd[s2 & 255] ^ rk[k + 1];
          t2 = A[s2 >>> 24] ^ B[(s1 >>> 16) & 255] ^ C[(s0 >>> 8) & 255] ^ Dd[s3 & 255] ^ rk[k + 2];
          t3 = A[s3 >>> 24] ^ B[(s2 >>> 16) & 255] ^ C[(s1 >>> 8) & 255] ^ Dd[s0 & 255] ^ rk[k + 3];
        }
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
      }
      const out = u8(16), k = 4 * nr;
      const order = inv ? [[s0, s3, s2, s1], [s1, s0, s3, s2], [s2, s1, s0, s3], [s3, s2, s1, s0]]
                        : [[s0, s1, s2, s3], [s1, s2, s3, s0], [s2, s3, s0, s1], [s3, s0, s1, s2]];
      for (let c = 0; c < 4; c++) {
        const [a, bb, cc, dd] = order[c];
        const v = ((SB[a >>> 24] << 24) | (SB[(bb >>> 16) & 255] << 16) | (SB[(cc >>> 8) & 255] << 8) | SB[dd & 255]) ^ rk[k + c];
        out[4 * c] = v >>> 24; out[4 * c + 1] = (v >>> 16) & 255; out[4 * c + 2] = (v >>> 8) & 255; out[4 * c + 3] = v & 255;
      }
      return out;
    }
    return {
      S, SI,
      create(key) {
        const { w, dw, nr } = expand(key);
        return { bs: 16, enc: (b) => crypt(b, w, nr, T, S, false), dec: (b) => crypt(b, dw, nr, D, SI, true) };
      },
    };
  })();

  // ============================================================ ARIA (RFC 5794)
  const ARIA = (() => {
    const SB1 = AES.S, SB3 = AES.SI;
    const SB2 = fromHex(
      "e24e54fc94c24acc620d6a463c4d8bd15efa64cbb497be2bbc772e03d31959c1" +
      "1d06416b55f09969ea9c18ae63dfe7bb007366fb964c85e43a0945aa0fee10eb" +
      "2d7ff429accfad918d78c895f92fcecd087a88385c832a2847dbb8c793a41253" +
      "ff870e3136215848018e377432cae9b1b7ab0cd7c4564226079860d9b6b91140" +
      "ec208cbda0c984044923f14f501f13dcd8c09e57e3c37b653b028f3ee82592e5" +
      "15ddfd17a9bfd49a7ec53967fe769d43a7e1d0f568f21b347005a38ad57986a8" +
      "30c6514b1ea627f635d26e2416825fdae675a2ef2cb21c9f5d6f800a72449b6c" +
      "900b5b337d5a52f361a1f7b0d63f7c6ded14e0a53d22b3f889de711aafbab581");
    const SB4 = u8(256);
    for (let i = 0; i < 256; i++) SB4[SB2[i]] = i;
    const SL1 = [SB1, SB2, SB3, SB4], SL2 = [SB3, SB4, SB1, SB2];
    const A = [[3, 4, 6, 8, 9, 13, 14], [2, 5, 7, 8, 9, 12, 15], [1, 4, 6, 10, 11, 12, 15], [0, 5, 7, 10, 11, 13, 14],
      [0, 2, 5, 8, 11, 14, 15], [1, 3, 4, 9, 10, 14, 15], [0, 2, 7, 9, 10, 12, 13], [1, 3, 6, 8, 11, 12, 13],
      [0, 1, 4, 7, 10, 13, 15], [0, 1, 5, 6, 11, 12, 14], [2, 3, 5, 6, 8, 13, 15], [2, 3, 4, 7, 9, 12, 14],
      [1, 2, 6, 7, 9, 11, 12], [0, 3, 6, 7, 8, 10, 13], [0, 3, 4, 5, 9, 11, 14], [1, 2, 4, 5, 8, 10, 15]];
    const diff = (x) => { const y = u8(16); for (let i = 0; i < 16; i++) { let v = 0; for (const j of A[i]) v ^= x[j]; y[i] = v; } return y; };
    const sub = (x, sl) => { const y = u8(16); for (let i = 0; i < 16; i++) y[i] = sl[i & 3][x[i]]; return y; };
    const fo = (d, k) => diff(sub(xor(d, k), SL1));
    const fe = (d, k) => diff(sub(xor(d, k), SL2));
    // 128비트 오른쪽 회전
    const rotr = (x, n) => {
      const y = u8(16), q = n >> 3, r = n & 7;
      for (let i = 0; i < 16; i++) {
        const a = x[(i - q + 32) % 16], b = x[(i - q - 1 + 32) % 16];
        y[i] = r ? ((a >> r) | (b << (8 - r))) & 255 : a;
      }
      return y;
    };
    const C = [fromHex("517cc1b727220a94fe13abe8fa9a6ee0"), fromHex("6db14acc9e21c820ff28b1d5ef5de2b0"), fromHex("db92371d2126e9700324977504e8c90e")];
    function crypt(b, keys) {
      const n = keys.length - 1;
      let x = b;
      for (let r = 0; r < n - 1; r++) x = r % 2 === 0 ? fo(x, keys[r]) : fe(x, keys[r]);
      return xor(sub(xor(x, keys[n - 1]), SL2), keys[n]);
    }
    return {
      create(key) {
        const kl = key.length, rounds = { 16: 12, 24: 14, 32: 16 }[kl];
        const ck = { 16: [0, 1, 2], 24: [1, 2, 0], 32: [2, 0, 1] }[kl].map((i) => C[i]);
        const KL = key.subarray(0, 16), KR = u8(16);
        KR.set(key.subarray(16));
        const w0 = KL, w1 = xor(fo(w0, ck[0]), KR), w2 = xor(fe(w1, ck[1]), w0), w3 = xor(fo(w2, ck[2]), w1);
        const W = [w0, w1, w2, w3], ek = [];
        for (const rot of [19, 31, 128 - 61, 128 - 31]) for (let j = 0; j < 4; j++) ek.push(xor(W[j], rotr(W[(j + 1) % 4], rot)));
        ek.push(xor(W[0], rotr(W[1], 128 - 19)));
        const e = ek.slice(0, rounds + 1);
        const d = [e[rounds]];
        for (let i = 1; i < rounds; i++) d.push(diff(e[rounds - i]));
        d.push(e[0]);
        return { bs: 16, enc: (b) => crypt(b, e), dec: (b) => crypt(b, d) };
      },
    };
  })();

  // ============================================================ SEED (RFC 4269)
  const SEED = (() => {
    const S1 = fromHex("a985d6d3541dac255d43181e51fcca632844209de0e2c817a58f037bbb13d2ee708c3fa832ddf674ec950b575c5bbd01241c739810ccf2d92ce772839bd186c96050a3eb0db69e4fb75ac678a612afd561c3b441527d8d081f9900190453f7e1fd762f27b08b0eaba26e934d697c090abfeff3c58714fe64de2e4b1a06216b6602f5928a0cb37ed07a4796e52680addfa13037ae36152238f4a7454c81e9849735cbce3c7111c78975fbdaf8945982c4ff493967c0cfd7b80f8e4223916cdba434f148c26f3d2d40be3ebcc1aaba4e553bdc687f9cd84a5677a0ed46b52b65fae3b9b19f5ef9e6b231ea6d5fe4f0cd88163a58d462290733e81b0579906a2a9a");
    const S2 = fromHex("38e82da6cfdeb3b8af6055c7446f6b5bc36233b529a0e2a7d39111061cbc364bef886ca817c416f4c245e1d63f3d8e98284ef63ea5f90ddfd82b667a272ff17242d441c07367ac8bf7ad801fca2caa34d20beee95d9418f857ae08c513cd86b9ff7dc131f58a6ab1d120d7022204687107db9d9961bee659dd5190dc9aa3abd0810f471ae3ec8dbf967b5ca2a163234dc89e9c3a0c2eba6e9f5af292f34978cc15fb70757f351003646dc674d5b4ea097619fe4012e0bd05fa01f02a5ea956438514899bb0e5487997fc1e82218c1b5f7754b21d254f0046ed5852eb7edac9fd3095653cb6e4bb7c0e5039263284699337e724a4cb530a87d94c838fce3b4ab7");
    const m = [0xfc, 0xf3, 0xcf, 0x3f];
    const SS = [0, 1, 2, 3].map((j) => {
      const t = new Uint32Array(256), sb = j % 2 === 0 ? S1 : S2;
      // 바이트 위치 j의 마스크 순서 (MSB→LSB)
      const order = [[3, 2, 1, 0], [0, 3, 2, 1], [1, 0, 3, 2], [2, 1, 0, 3]][j];
      for (let x = 0; x < 256; x++) {
        const y = sb[x];
        t[x] = (((y & m[order[0]]) << 24) | ((y & m[order[1]]) << 16) | ((y & m[order[2]]) << 8) | (y & m[order[3]])) >>> 0;
      }
      return t;
    });
    const G = (x) => (SS[0][x & 255] ^ SS[1][(x >>> 8) & 255] ^ SS[2][(x >>> 16) & 255] ^ SS[3][x >>> 24]) >>> 0;
    function F(c, d, k0, k1) {
      c = (c ^ k0) >>> 0; d = (d ^ k1) >>> 0;
      let t = G((c ^ d) >>> 0);
      c = G((c + t) >>> 0);
      t = G((t + c) >>> 0);
      c = (c + t) >>> 0;
      return [c, t];
    }
    const rd = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
    const wr = (b, o, v) => { b[o] = v >>> 24; b[o + 1] = (v >>> 16) & 255; b[o + 2] = (v >>> 8) & 255; b[o + 3] = v & 255; };
    function crypt(b, K, decrypt) {
      let L0 = rd(b, 0), L1 = rd(b, 4), R0 = rd(b, 8), R1 = rd(b, 12);
      for (let i = 0; i < 16; i++) {
        const r = decrypt ? 15 - i : i;
        const [f0, f1] = F(R0, R1, K[2 * r], K[2 * r + 1]);
        const n0 = (L0 ^ f0) >>> 0, n1 = (L1 ^ f1) >>> 0;
        L0 = R0; L1 = R1; R0 = n0; R1 = n1;
      }
      const o = u8(16);
      wr(o, 0, R0); wr(o, 4, R1); wr(o, 8, L0); wr(o, 12, L1);
      return o;
    }
    return {
      create(key) {
        let A = rd(key, 0), B = rd(key, 4), C = rd(key, 8), D = rd(key, 12);
        const K = new Uint32Array(32);
        let kc = 0x9e3779b9;
        for (let i = 0; i < 16; i++) {
          K[2 * i] = G((A + C - kc) >>> 0);
          K[2 * i + 1] = G((B - D + kc) >>> 0);
          if (i % 2 === 0) { const t = A; A = ((A >>> 8) | (B << 24)) >>> 0; B = ((B >>> 8) | (t << 24)) >>> 0; }
          else { const t = C; C = ((C << 8) | (D >>> 24)) >>> 0; D = ((D << 8) | (t >>> 24)) >>> 0; }
          kc = rotl32(kc, 1);
        }
        return { bs: 16, enc: (b) => crypt(b, K, false), dec: (b) => crypt(b, K, true) };
      },
    };
  })();

  // ============================================================ SM4 (GB/T 32907)
  const SM4 = (() => {
    const SB = fromHex(
      "d690e9fecce13db716b614c228fb2c052b679a762abe04c3aa441326498606999c4250f491ef987a33540b43edcfac62" +
      "e4b31ca9c908e89580df94fa758f3fa64707a7fcf37317ba83593c19e6854fa8686b81b27164da8bf8eb0f4b70569d35" +
      "1e240e5e6358d1a225227c3b01217887d40046579fd327524c3602e7a0c4c89eeabf8ad240c738b5a3f7f2cef96115a1" +
      "e0ae5da49b341a55ad933230f58cb1e31df6e22e8266ca60c02923ab0d534e6fd5db3745defd8e2f03ff6a726d6c5b51" +
      "8d1baf92bbddbc7f11d95c411f105ad80ac13188a5cd7bbd2d74d012b8e5b4b08969974a0c96777e65b9f109c56ec684" +
      "18f07dec3adc4d2079ee5f3ed7cb3948");
    const FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];
    const CK = [];
    for (let i = 0; i < 32; i++) {
      let v = 0;
      for (let j = 0; j < 4; j++) v = (v << 8) | (((4 * i + j) * 7) & 255);
      CK.push(v >>> 0);
    }
    const tau = (a) => ((SB[a >>> 24] << 24) | (SB[(a >>> 16) & 255] << 16) | (SB[(a >>> 8) & 255] << 8) | SB[a & 255]) >>> 0;
    const T = (x) => { const b = tau(x); return (b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24)) >>> 0; };
    const Tk = (x) => { const b = tau(x); return (b ^ rotl32(b, 13) ^ rotl32(b, 23)) >>> 0; };
    const rd = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
    function crypt(b, rk) {
      const X = [rd(b, 0), rd(b, 4), rd(b, 8), rd(b, 12)];
      for (let i = 0; i < 32; i++) X.push((X[i] ^ T((X[i + 1] ^ X[i + 2] ^ X[i + 3] ^ rk[i]) >>> 0)) >>> 0);
      const o = u8(16);
      [X[35], X[34], X[33], X[32]].forEach((v, i) => { o[4 * i] = v >>> 24; o[4 * i + 1] = (v >>> 16) & 255; o[4 * i + 2] = (v >>> 8) & 255; o[4 * i + 3] = v & 255; });
      return o;
    }
    return {
      create(key) {
        const K = [0, 1, 2, 3].map((i) => (rd(key, 4 * i) ^ FK[i]) >>> 0), rk = [];
        for (let i = 0; i < 32; i++) { K.push((K[i] ^ Tk((K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ CK[i]) >>> 0)) >>> 0); rk.push(K[i + 4]); }
        const drk = rk.slice().reverse();
        return { bs: 16, enc: (b) => crypt(b, rk), dec: (b) => crypt(b, drk) };
      },
    };
  })();

  // ============================================================ Camellia (RFC 3713)
  const CAMELLIA = (() => {
    const s1 = fromHex(
      "70822cecb327c0e5e4855735ea0cae4123ef6b934519a521ed0e4f4e1d6592bd86b8af8f7ceb1fce3e30dc5f5ec50b1aa6e139cad5475d3dd9015ad651566c4d" +
      "8b0d9a66fbccb02d74122b20f0b18499df4ccbc2347e76056db7a931d11704d714583a61de1b111c320f9c165318f222fe44cfb2c3b57a912408e8a860fc6950" +
      "aad0a07da1896297545b1e95e0ff64d210c40048a3f775db8a03e6da093fdd94875c8302cd4a90337367f6f39d7fbfe2529bd826c837c63b81966f4b13be632e" +
      "e979a78c9f6ebc8e29f5f9b62ffdb4597898066ae74671bad425ab4288a28dfa7207b955f8eeac0a36492a683c38f1a44028d37bbbc943c115e3adf477c7809e");
    const rot8 = (x, n) => ((x << n) | (x >> (8 - n))) & 255;
    const s2 = s1.map((x) => rot8(x, 1)), s3 = s1.map((x) => rot8(x, 7)), s4 = u8(256);
    for (let i = 0; i < 256; i++) s4[i] = s1[rot8(i, 1)];
    // 64비트 값은 [hi, lo] 32비트 쌍
    function F(xh, xl, kh, kl) {
      const a = (xh ^ kh) >>> 0, b = (xl ^ kl) >>> 0;
      const t1 = s1[a >>> 24], t2 = s2[(a >>> 16) & 255], t3 = s3[(a >>> 8) & 255], t4 = s4[a & 255];
      const t5 = s2[b >>> 24], t6 = s3[(b >>> 16) & 255], t7 = s4[(b >>> 8) & 255], t8 = s1[b & 255];
      const y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8, y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8, y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8, y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7;
      const y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8, y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8, y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8, y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7;
      return [((y1 << 24) | (y2 << 16) | (y3 << 8) | y4) >>> 0, ((y5 << 24) | (y6 << 16) | (y7 << 8) | y8) >>> 0];
    }
    const FL = (xh, xl, kh, kl) => { xl = (xl ^ rotl32((xh & kh) >>> 0, 1)) >>> 0; xh = (xh ^ (xl | kl)) >>> 0; return [xh, xl]; };
    const FLINV = (yh, yl, kh, kl) => { yh = (yh ^ (yl | kl)) >>> 0; yl = (yl ^ rotl32((yh & kh) >>> 0, 1)) >>> 0; return [yh, yl]; };
    const M128 = (1n << 128n) - 1n, M64 = (1n << 64n) - 1n;
    const big = (b) => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);
    const rotl128 = (v, n) => (n === 0 ? v : ((v << BigInt(n)) | (v >> BigInt(128 - n))) & M128);
    const pair = (v) => [Number((v >> 32n) & 0xffffffffn), Number(v & 0xffffffffn)];
    const SIG = ["a09e667f3bcc908b", "b67ae8584caa73b2", "c6ef372fe94f82be", "54ff53a5f1d36f1c", "10e527fade682d1d", "b05688c2b3e6c1fd"].map((h) => pair(BigInt("0x" + h)));
    function create(key) {
      const kl = key.length;
      const KL = big(key.subarray(0, 16));
      let KR = 0n;
      if (kl === 24) { const r = big(key.subarray(16, 24)); KR = (r << 64n) | (~r & M64); }
      if (kl === 32) KR = big(key.subarray(16, 32));
      const x = KL ^ KR;
      let [d1h, d1l] = pair(x >> 64n), [d2h, d2l] = pair(x & M64);
      let f;
      f = F(d1h, d1l, ...SIG[0]); d2h ^= f[0]; d2l ^= f[1];
      f = F(d2h >>> 0, d2l >>> 0, ...SIG[1]); d1h ^= f[0]; d1l ^= f[1];
      const [klh1, kll1] = pair(KL >> 64n), [klh2, kll2] = pair(KL & M64);
      d1h ^= klh1; d1l ^= kll1; d2h ^= klh2; d2l ^= kll2;
      f = F(d1h >>> 0, d1l >>> 0, ...SIG[2]); d2h ^= f[0]; d2l ^= f[1];
      f = F(d2h >>> 0, d2l >>> 0, ...SIG[3]); d1h ^= f[0]; d1l ^= f[1];
      const toBig = (h, l) => (BigInt(h >>> 0) << 32n) | BigInt(l >>> 0);
      const KA = (toBig(d1h, d1l) << 64n) | toBig(d2h, d2l);
      let KB = 0n;
      if (kl > 16) {
        const y = KA ^ KR;
        let [e1h, e1l] = pair(y >> 64n), [e2h, e2l] = pair(y & M64);
        f = F(e1h, e1l, ...SIG[4]); e2h ^= f[0]; e2l ^= f[1];
        f = F(e2h >>> 0, e2l >>> 0, ...SIG[5]); e1h ^= f[0]; e1l ^= f[1];
        KB = (toBig(e1h, e1l) << 64n) | toBig(e2h, e2l);
      }
      const half = (v, n, hi) => pair(hi ? rotl128(v, n) >> 64n : rotl128(v, n) & M64);
      const both = (v, n) => [half(v, n, true), half(v, n, false)];
      let kw, k, ke;
      if (kl === 16) {
        kw = [...both(KL, 0), ...both(KA, 111)];
        k = [...both(KA, 0), ...both(KL, 15), ...both(KA, 15), ...both(KL, 45), half(KA, 45, true), half(KL, 60, false),
          ...both(KA, 60), ...both(KL, 94), ...both(KA, 94), ...both(KL, 111)];
        ke = [...both(KA, 30), ...both(KL, 77)];
      } else {
        kw = [...both(KL, 0), ...both(KB, 111)];
        k = [...both(KB, 0), ...both(KR, 15), ...both(KA, 15), ...both(KB, 30), ...both(KL, 45), ...both(KA, 45),
          ...both(KR, 60), ...both(KB, 60), ...both(KL, 77), ...both(KR, 94), ...both(KA, 94), ...both(KL, 111)];
        ke = [...both(KR, 30), ...both(KL, 60), ...both(KA, 77)];
      }
      const rounds = k.length; // 18 or 24
      function crypt(b, decrypt) {
        const rd = (o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
        const KW = decrypt ? [kw[2], kw[3], kw[0], kw[1]] : kw;
        const K = decrypt ? k.slice().reverse() : k;
        const KE = decrypt ? ke.slice().reverse() : ke;
        let D1h = (rd(0) ^ KW[0][0]) >>> 0, D1l = (rd(4) ^ KW[0][1]) >>> 0, D2h = (rd(8) ^ KW[1][0]) >>> 0, D2l = (rd(12) ^ KW[1][1]) >>> 0;
        for (let r = 0; r < rounds; r += 2) {
          let t = F(D1h, D1l, K[r][0], K[r][1]);
          D2h = (D2h ^ t[0]) >>> 0; D2l = (D2l ^ t[1]) >>> 0;
          t = F(D2h, D2l, K[r + 1][0], K[r + 1][1]);
          D1h = (D1h ^ t[0]) >>> 0; D1l = (D1l ^ t[1]) >>> 0;
          if ((r + 2) % 6 === 0 && r + 2 < rounds) {
            const i = ((r + 2) / 6 - 1) * 2;
            [D1h, D1l] = FL(D1h, D1l, KE[i][0], KE[i][1]);
            [D2h, D2l] = FLINV(D2h, D2l, KE[i + 1][0], KE[i + 1][1]);
          }
        }
        // 출력 = (D2 ^ kw3) || (D1 ^ kw4)
        const o = u8(16);
        const vals = [(D2h ^ KW[2][0]) >>> 0, (D2l ^ KW[2][1]) >>> 0, (D1h ^ KW[3][0]) >>> 0, (D1l ^ KW[3][1]) >>> 0];
        vals.forEach((v, i) => { o[4 * i] = v >>> 24; o[4 * i + 1] = (v >>> 16) & 255; o[4 * i + 2] = (v >>> 8) & 255; o[4 * i + 3] = v & 255; });
        return o;
      }
      return { bs: 16, enc: (b) => crypt(b, false), dec: (b) => crypt(b, true) };
    }
    return { create, _s1: s1 };
  })();

  // ============================================================ DES / 3DES (FIPS 46-3)
  const DES = (() => {
    const IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
      57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7];
    const FP = u8(64);
    IP.forEach((v, i) => { FP[v - 1] = i + 1; });
    const E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
      22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1];
    const P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
    const PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
      63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
    const PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
      41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
    const SH = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
    const SBOX = [
      "14 4 13 1 2 15 11 8 3 10 6 12 5 9 0 7 0 15 7 4 14 2 13 1 10 6 12 11 9 5 3 8 4 1 14 8 13 6 2 11 15 12 9 7 3 10 5 0 15 12 8 2 4 9 1 7 5 11 3 14 10 0 6 13",
      "15 1 8 14 6 11 3 4 9 7 2 13 12 0 5 10 3 13 4 7 15 2 8 14 12 0 1 10 6 9 11 5 0 14 7 11 10 4 13 1 5 8 12 6 9 3 2 15 13 8 10 1 3 15 4 2 11 6 7 12 0 5 14 9",
      "10 0 9 14 6 3 15 5 1 13 12 7 11 4 2 8 13 7 0 9 3 4 6 10 2 8 5 14 12 11 15 1 13 6 4 9 8 15 3 0 11 1 2 12 5 10 14 7 1 10 13 0 6 9 8 7 4 15 14 3 11 5 2 12",
      "7 13 14 3 0 6 9 10 1 2 8 5 11 12 4 15 13 8 11 5 6 15 0 3 4 7 2 12 1 10 14 9 10 6 9 0 12 11 7 13 15 1 3 14 5 2 8 4 3 15 0 6 10 1 13 8 9 4 5 11 12 7 2 14",
      "2 12 4 1 7 10 11 6 8 5 3 15 13 0 14 9 14 11 2 12 4 7 13 1 5 0 15 10 3 9 8 6 4 2 1 11 10 13 7 8 15 9 12 5 6 3 0 14 11 8 12 7 1 14 2 13 6 15 0 9 10 4 5 3",
      "12 1 10 15 9 2 6 8 0 13 3 4 14 7 5 11 10 15 4 2 7 12 9 5 6 1 13 14 0 11 3 8 9 14 15 5 2 8 12 3 7 0 4 10 1 13 11 6 4 3 2 12 9 5 15 10 11 14 1 7 6 0 8 13",
      "4 11 2 14 15 0 8 13 3 12 9 7 5 10 6 1 13 0 11 7 4 9 1 10 14 3 5 12 2 15 8 6 1 4 11 13 12 3 7 14 10 15 6 8 0 5 9 2 6 11 13 8 1 4 10 7 9 5 0 15 14 2 3 12",
      "13 2 8 4 6 15 11 1 10 9 3 14 5 0 12 7 1 15 13 8 10 3 7 4 12 5 6 11 0 14 9 2 7 11 4 1 9 12 14 2 0 6 10 13 15 3 5 8 2 1 14 7 4 10 8 13 15 12 9 0 3 5 6 11",
    ].map((s) => s.split(" ").map(Number));
    const bits = (b) => { const o = u8(b.length * 8); for (let i = 0; i < o.length; i++) o[i] = (b[i >> 3] >> (7 - (i & 7))) & 1; return o; };
    const perm = (src, table) => { const o = u8(table.length); for (let i = 0; i < table.length; i++) o[i] = src[table[i] - 1]; return o; };
    function schedule(key) {
      const k = perm(bits(key), PC1);
      let C = k.slice(0, 28), D = k.slice(28);
      const ks = [];
      for (const s of SH) {
        C = concat(C.subarray(s), C.subarray(0, s)); D = concat(D.subarray(s), D.subarray(0, s));
        ks.push(perm(concat(C, D), PC2));
      }
      return ks;
    }
    function f(R, K) {
      const x = perm(R, E);
      for (let i = 0; i < 48; i++) x[i] ^= K[i];
      const o = u8(32);
      for (let s = 0; s < 8; s++) {
        const b = x.subarray(6 * s, 6 * s + 6);
        const v = SBOX[s][(b[0] * 2 + b[5]) * 16 + b[1] * 8 + b[2] * 4 + b[3] * 2 + b[4]];
        for (let j = 0; j < 4; j++) o[4 * s + j] = (v >> (3 - j)) & 1;
      }
      return perm(o, P);
    }
    function block(b, ks) {
      const x = perm(bits(b), IP);
      let L = x.slice(0, 32), R = x.slice(32);
      for (let i = 0; i < 16; i++) { const t = R; const fr = f(R, ks[i]); R = u8(32); for (let j = 0; j < 32; j++) R[j] = L[j] ^ fr[j]; L = t; }
      const y = perm(concat(R, L), FP), o = u8(8);
      for (let i = 0; i < 64; i++) o[i >> 3] |= y[i] << (7 - (i & 7));
      return o;
    }
    const single = (key) => { const ks = schedule(key), rks = ks.slice().reverse(); return { enc: (b) => block(b, ks), dec: (b) => block(b, rks) }; };
    return {
      create(key) { const d = single(key); return { bs: 8, enc: d.enc, dec: d.dec }; },
      create3(key) {
        const k1 = single(key.subarray(0, 8)), k2 = single(key.subarray(8, 16)), k3 = key.length === 24 ? single(key.subarray(16, 24)) : k1;
        return { bs: 8, enc: (b) => k3.enc(k2.dec(k1.enc(b))), dec: (b) => k1.dec(k2.enc(k3.dec(b))) };
      },
    };
  })();

  // ============================================================ Blowfish
  const BLOWFISH = (() => {
    let INIT = null;
    // 초기값 = 원주율 소수부 16진 8336자리. 내장 표 대신 BigInt로 계산합니다 (최초 1회).
    function piWords() {
      if (INIT) return INIT;
      const digits = 8336, guard = 16, bitsN = BigInt(4 * (digits + guard));
      const one = 1n << bitsN;
      const atanInv = (x) => {
        const X = BigInt(x), x2 = X * X;
        let term = one / X, sum = term, k = 1n, sign = -1n;
        while (term !== 0n) { term /= x2; const t = term / (2n * k + 1n); if (t === 0n) break; sum += sign * t; sign = -sign; k++; }
        return sum;
      };
      const pi = 16n * atanInv(5) - 4n * atanInv(239);
      const frac = (pi - 3n * one) >> BigInt(4 * guard);
      const hex = frac.toString(16).padStart(digits, "0");
      const w = new Uint32Array(1042);
      for (let i = 0; i < 1042; i++) w[i] = parseInt(hex.substr(8 * i, 8), 16);
      INIT = w;
      return w;
    }
    function create(key) {
      const init = piWords();
      const Pa = new Uint32Array(init.subarray(0, 18)), S = [0, 1, 2, 3].map((i) => new Uint32Array(init.subarray(18 + 256 * i, 18 + 256 * (i + 1))));
      const F = (x) => ((((S[0][x >>> 24] + S[1][(x >>> 16) & 255]) >>> 0) ^ S[2][(x >>> 8) & 255]) + S[3][x & 255]) >>> 0;
      const encLR = (L, R) => {
        for (let i = 0; i < 16; i++) { L = (L ^ Pa[i]) >>> 0; R = (R ^ F(L)) >>> 0; [L, R] = [R, L]; }
        [L, R] = [R, L];
        return [(L ^ Pa[17]) >>> 0, (R ^ Pa[16]) >>> 0];
      };
      const decLR = (L, R) => {
        for (let i = 17; i > 1; i--) { L = (L ^ Pa[i]) >>> 0; R = (R ^ F(L)) >>> 0; [L, R] = [R, L]; }
        [L, R] = [R, L];
        return [(L ^ Pa[0]) >>> 0, (R ^ Pa[1]) >>> 0];
      };
      let j = 0;
      for (let i = 0; i < 18; i++) {
        let d = 0;
        for (let k = 0; k < 4; k++) { d = (d << 8) | key[j]; j = (j + 1) % key.length; }
        Pa[i] = (Pa[i] ^ d) >>> 0;
      }
      let L = 0, R = 0;
      for (let i = 0; i < 18; i += 2) { [L, R] = encLR(L, R); Pa[i] = L; Pa[i + 1] = R; }
      for (const s of S) for (let i = 0; i < 256; i += 2) { [L, R] = encLR(L, R); s[i] = L; s[i + 1] = R; }
      const io = (fn) => (b) => {
        const [l, r] = fn(((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0, ((b[4] << 24) | (b[5] << 16) | (b[6] << 8) | b[7]) >>> 0);
        return Uint8Array.of(l >>> 24, (l >>> 16) & 255, (l >>> 8) & 255, l & 255, r >>> 24, (r >>> 16) & 255, (r >>> 8) & 255, r & 255);
      };
      return { bs: 8, enc: io(encLR), dec: io(decLR) };
    }
    return { create, piWords };
  })();

  // ============================================================ IDEA
  const IDEA = (() => {
    const mul = (a, b) => { a = a || 0x10000; b = b || 0x10000; return ((a * b) % 0x10001) & 0xffff; };
    const add = (a, b) => (a + b) & 0xffff;
    const neg = (a) => (0x10000 - a) & 0xffff;
    const inv = (x) => {
      if (x <= 1) return x;
      let t0 = 1, t1 = Math.floor(0x10001 / x), y = 0x10001 % x;
      while (y !== 1) {
        const q = Math.floor(x / y); x %= y; t0 = (t0 + q * t1) & 0xffff;
        if (x === 1) return t0;
        const q2 = Math.floor(y / x); y %= x; t1 = (t1 + q2 * t0) & 0xffff;
      }
      return (1 - t1) & 0xffff;
    };
    function crypt(b, K) {
      let x1 = (b[0] << 8) | b[1], x2 = (b[2] << 8) | b[3], x3 = (b[4] << 8) | b[5], x4 = (b[6] << 8) | b[7];
      for (let r = 0; r < 8; r++) {
        const k = 6 * r;
        x1 = mul(x1, K[k]); x2 = add(x2, K[k + 1]); x3 = add(x3, K[k + 2]); x4 = mul(x4, K[k + 3]);
        const s3 = x3, s2 = x2;
        const t0 = mul(x1 ^ x3, K[k + 4]);
        const t1 = mul(add(x2 ^ x4, t0), K[k + 5]);
        const t2 = add(t0, t1);
        x1 ^= t1; x4 ^= t2; x2 = s3 ^ t1; x3 = s2 ^ t2;
      }
      const y = [mul(x1, K[48]), add(x3, K[49]), add(x2, K[50]), mul(x4, K[51])];
      return Uint8Array.of(y[0] >> 8, y[0] & 255, y[1] >> 8, y[1] & 255, y[2] >> 8, y[2] & 255, y[3] >> 8, y[3] & 255);
    }
    return {
      create(key) {
        const EK = [];
        let kb = 0n;
        for (const x of key) kb = (kb << 8n) | BigInt(x);
        const M = (1n << 128n) - 1n;
        while (EK.length < 52) {
          for (let i = 0; i < 8 && EK.length < 52; i++) EK.push(Number((kb >> BigInt(112 - 16 * i)) & 0xffffn));
          kb = ((kb << 25n) | (kb >> 103n)) & M;
        }
        const DK = new Array(52);
        DK[0] = inv(EK[48]); DK[1] = neg(EK[49]); DK[2] = neg(EK[50]); DK[3] = inv(EK[51]);
        for (let r = 1; r < 8; r++) {
          const s = 48 - 6 * r, d = 6 * r;
          DK[d - 2] = EK[s + 4]; DK[d - 1] = EK[s + 5];
          DK[d] = inv(EK[s]); DK[d + 1] = neg(EK[s + 2]); DK[d + 2] = neg(EK[s + 1]); DK[d + 3] = inv(EK[s + 3]);
        }
        DK[46] = EK[4]; DK[47] = EK[5];
        DK[48] = inv(EK[0]); DK[49] = neg(EK[1]); DK[50] = neg(EK[2]); DK[51] = inv(EK[3]);
        return { bs: 8, enc: (b) => crypt(b, EK), dec: (b) => crypt(b, DK) };
      },
    };
  })();

  // ============================================================ 알고리즘 목록
  const BLOCK_CIPHERS = {
    aes: { bs: 16, keys: [16, 24, 32], label: "AES-128/192/256", create: AES.create },
    aria: { bs: 16, keys: [16, 24, 32], label: "ARIA-128/192/256 (KS X 1213)", create: ARIA.create },
    seed: { bs: 16, keys: [16], label: "SEED-128 (KISA)", create: SEED.create },
    sm4: { bs: 16, keys: [16], label: "SM4", create: SM4.create },
    camellia: { bs: 16, keys: [16, 24, 32], label: "Camellia-128/192/256", create: CAMELLIA.create },
    "3des": { bs: 8, keys: [16, 24], label: "Triple DES (2-key / 3-key)", create: DES.create3 },
    des: { bs: 8, keys: [8], label: "DES (취약, 레거시 호환용)", create: DES.create },
    blowfish: { bs: 8, keys: Array.from({ length: 53 }, (_, i) => i + 4), label: "Blowfish (4~56바이트 키)", create: BLOWFISH.create },
    idea: { bs: 8, keys: [16], label: "IDEA", create: IDEA.create },
  };
  const STREAM_CIPHERS = {
    chacha20: "ChaCha20",
    "chacha20-poly1305": "ChaCha20-Poly1305 (AEAD)",
    "xchacha20-poly1305": "XChaCha20-Poly1305 (AEAD)",
    rc4: "RC4 (취약, IV 없음)",
  };
  const MODES = { ecb: "ECB", cbc: "CBC", cfb: "CFB", cfb8: "CFB8", ofb: "OFB", ctr: "CTR", gcm: "GCM (AEAD)", ccm: "CCM (AEAD)", kw: "Key Wrap (RFC 3394)" };
  const PADDINGS = ["pkcs7", "none", "zero", "x923", "iso7816", "iso10126"];

  function makeBlock(alg, key) {
    const c = BLOCK_CIPHERS[alg];
    if (!c) fail(`알 수 없는 알고리즘: ${alg}`);
    if (!c.keys.includes(key.length)) {
      const want = alg === "blowfish" ? "4~56" : c.keys.join("/");
      fail(`${alg.toUpperCase()} 키 길이가 ${key.length}바이트입니다. ${want}바이트여야 합니다.`);
    }
    return c.create(key);
  }

  // ============================================================ 운용 모드
  function unpad(d, scheme, bs) {
    if (scheme === "none" || d.length === 0) return d;
    if (scheme === "zero") { let n = d.length; while (n > 0 && d[n - 1] === 0) n--; return d.subarray(0, n); }
    if (scheme === "iso7816") {
      let i = d.length - 1;
      while (i >= 0 && d[i] === 0) i--;
      if (i < 0 || d[i] !== 0x80) fail("ISO 7816-4 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다.");
      return d.subarray(0, i);
    }
    const n = d[d.length - 1];
    if (n < 1 || n > bs || n > d.length) fail(`${scheme.toUpperCase()} 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다. (패딩이 없으면 'none' 선택)`);
    for (let i = d.length - n; i < d.length - 1; i++) {
      if (scheme === "pkcs7" && d[i] !== n) fail("PKCS#7 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다. (패딩이 없으면 'none' 선택)");
      if (scheme === "x923" && d[i] !== 0) fail("ANSI X9.23 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다.");
    }
    return d.subarray(0, d.length - n);
  }
  const inc = (b, n) => { const o = b.slice(); for (let i = o.length - 1; i >= o.length - n; i--) { o[i] = (o[i] + 1) & 255; if (o[i]) break; } return o; };
  function ctrStream(enc, start, n, ctrBytes) {
    const bs = start.length, out = u8(Math.ceil(n / bs) * bs);
    let cb = start;
    for (let o = 0; o < out.length; o += bs) { out.set(enc(cb), o); cb = inc(cb, ctrBytes); }
    return out.subarray(0, n);
  }
  // GF(2^128) 곱셈 (GCM)
  const big = (b) => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);
  const toBytes = (v, n) => { const o = u8(n); for (let i = n - 1; i >= 0; i--) { o[i] = Number(v & 255n); v >>= 8n; } return o; };
  const R = 0xe1n << 120n;
  function gfmul(x, y) {
    let z = 0n, v = y;
    for (let i = 127n; i >= 0n; i--) { if ((x >> i) & 1n) z ^= v; v = v & 1n ? (v >> 1n) ^ R : v >> 1n; }
    return z;
  }
  function ghash(h, aad, ct) {
    let y = 0n;
    const feed = (d) => { for (let i = 0; i < d.length; i += 16) { const blk = u8(16); blk.set(d.subarray(i, i + 16)); y = gfmul(y ^ big(blk), h); } };
    feed(aad); feed(ct);
    y = gfmul(y ^ ((BigInt(aad.length * 8) << 64n) | BigInt(ct.length * 8)), h);
    return toBytes(y, 16);
  }
  function gcmDecrypt(enc, iv, data, tag, aad) {
    if (!iv.length) fail("GCM IV(nonce)가 비어 있습니다.");
    if (tag.length < 4 || tag.length > 16) fail("GCM 태그 길이는 4~16바이트여야 합니다.");
    const h = big(enc(u8(16)));
    const j0 = iv.length === 12 ? concat(iv, Uint8Array.of(0, 0, 0, 1)) : ghash(h, u8(0), iv);
    const expect = xor(enc(j0), ghash(h, aad, data)).subarray(0, tag.length);
    if (!ctEq(expect, tag)) fail("GCM 인증 실패: 키·IV·태그·AAD 중 하나가 맞지 않거나 데이터가 변조됐습니다.");
    return xor(data, ctrStream(enc, inc(j0, 4), data.length, 4));
  }
  function ccmDecrypt(enc, iv, data, tag, aad) {
    const n = iv.length, m = tag.length;
    if (n < 7 || n > 13) fail(`CCM nonce는 7~13바이트여야 합니다 (현재 ${n}바이트).`);
    if (![4, 6, 8, 10, 12, 14, 16].includes(m)) fail(`CCM 태그 길이는 4~16 사이 짝수여야 합니다 (현재 ${m}).`);
    const q = 15 - n;
    const a0 = concat(Uint8Array.of(q - 1), iv, u8(q));
    const plain = xor(data, ctrStream(enc, inc(a0, q), data.length, q));
    const flags = (aad.length ? 0x40 : 0) | (((m - 2) / 2) << 3) | (q - 1);
    const lenB = u8(q);
    let L = plain.length;
    for (let i = q - 1; i >= 0; i--) { lenB[i] = L & 255; L = Math.floor(L / 256); }
    const parts = [Uint8Array.of(flags), iv, lenB];
    const pad16 = (d) => concat(d, u8((16 - (d.length % 16)) % 16));
    if (aad.length) {
      const la = aad.length;
      const hdr = la < 0xff00 ? Uint8Array.of(la >> 8, la & 255) : Uint8Array.of(0xff, 0xfe, la >>> 24, (la >>> 16) & 255, (la >>> 8) & 255, la & 255);
      parts.push(pad16(concat(hdr, aad)));
    }
    parts.push(pad16(plain));
    const b = concat(...parts);
    let mac = u8(16);
    for (let i = 0; i < b.length; i += 16) mac = enc(xor(mac, b.subarray(i, i + 16)));
    if (!ctEq(xor(mac.subarray(0, m), enc(a0).subarray(0, m)), tag)) fail("CCM 인증 실패: 키·nonce·태그·AAD 중 하나가 맞지 않거나 데이터가 변조됐습니다.");
    return plain;
  }
  function kwUnwrap(dec, data, iv) {
    if (data.length % 8 || data.length < 24) fail("Key Wrap 데이터는 24바이트 이상, 8의 배수여야 합니다.");
    const n = data.length / 8 - 1;
    let a = data.slice(0, 8);
    const r = [];
    for (let i = 0; i < n; i++) r.push(data.slice(8 * (i + 1), 8 * (i + 2)));
    for (let j = 5; j >= 0; j--) {
      for (let i = n; i >= 1; i--) {
        const t = toBytes(BigInt(n * j + i), 8);
        const b = dec(concat(xor(a, t), r[i - 1]));
        a = b.slice(0, 8); r[i - 1] = b.slice(8);
      }
    }
    if (!ctEq(a, iv.length ? iv : fromHex("a6a6a6a6a6a6a6a6"))) fail("Key Wrap 무결성 검사 실패: KEK가 틀렸거나 데이터가 변조됐습니다.");
    return concat(...r);
  }

  function blockDecrypt(alg, key, iv, data, o) {
    const c = makeBlock(alg, key), bs = c.bs, mode = o.mode;
    if (["gcm", "ccm", "kw"].includes(mode) && bs !== 16) fail(`${mode.toUpperCase()} 모드는 128비트 블록 알고리즘에서만 쓸 수 있습니다.`);
    if (mode === "gcm" || mode === "ccm") {
      let tag = o.tag;
      if (!tag) {
        if (data.length < o.tagLen) fail(`암호문이 태그 길이(${o.tagLen})보다 짧습니다.`);
        tag = data.subarray(data.length - o.tagLen); data = data.subarray(0, data.length - o.tagLen);
      }
      return mode === "gcm" ? gcmDecrypt(c.enc, iv, data, tag, o.aad) : ccmDecrypt(c.enc, iv, data, tag, o.aad);
    }
    if (mode === "kw") return kwUnwrap(c.dec, data, iv);
    if (mode !== "ecb" && iv.length !== bs) fail(`${alg.toUpperCase()}-${mode.toUpperCase()} IV는 ${bs}바이트여야 합니다 (현재 ${iv.length}바이트).`);
    if (mode === "ecb" || mode === "cbc") {
      if (data.length % bs) fail(`암호문 길이(${data.length})가 블록 크기 ${bs}의 배수가 아닙니다. 인코딩이나 모드를 확인하세요.`);
      const out = u8(data.length);
      let prev = iv;
      for (let i = 0; i < data.length; i += bs) {
        const blk = data.subarray(i, i + bs);
        const p = c.dec(blk);
        out.set(mode === "cbc" ? xor(p, prev) : p, i);
        prev = blk;
      }
      return unpad(out, o.padding, bs);
    }
    if (mode === "ctr") return xor(data, ctrStream(c.enc, iv, data.length, bs));
    if (mode === "ofb") {
      const ks = u8(Math.ceil(data.length / bs) * bs);
      let s = iv;
      for (let i = 0; i < ks.length; i += bs) { s = c.enc(s); ks.set(s, i); }
      return xor(data, ks);
    }
    if (mode === "cfb") {
      const out = u8(data.length);
      let reg = iv;
      for (let i = 0; i < data.length; i += bs) {
        const blk = data.subarray(i, i + bs);
        out.set(xor(blk, c.enc(reg)), i);
        reg = blk.length === bs ? blk : reg;
      }
      return out;
    }
    if (mode === "cfb8") {
      const out = u8(data.length);
      let reg = iv.slice();
      for (let i = 0; i < data.length; i++) {
        out[i] = data[i] ^ c.enc(reg)[0];
        reg = concat(reg.subarray(1), Uint8Array.of(data[i]));
      }
      return out;
    }
    fail(`지원하지 않는 모드: ${mode}`);
  }

  // ============================================================ ChaCha20 / Poly1305 / RC4
  function chachaBlock(key, tail16, rounds = 20, raw = false) {
    const s = new Uint32Array(16);
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    const dv = new DataView(key.buffer, key.byteOffset, 32), tv = new DataView(tail16.buffer, tail16.byteOffset, 16);
    for (let i = 0; i < 8; i++) s[4 + i] = dv.getUint32(4 * i, true);
    for (let i = 0; i < 4; i++) s[12 + i] = tv.getUint32(4 * i, true);
    const x = s.slice();
    const qr = (a, b, c, d) => {
      x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16);
      x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12);
      x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 8);
      x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 7);
    };
    for (let i = 0; i < rounds; i += 2) {
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    if (!raw) for (let i = 0; i < 16; i++) x[i] += s[i];
    const out = u8(64), ov = new DataView(out.buffer);
    for (let i = 0; i < 16; i++) ov.setUint32(4 * i, x[i], true);
    return out;
  }
  function hchacha(key, n16) {
    const b = chachaBlock(key, n16, 20, true);
    return concat(b.subarray(0, 16), b.subarray(48, 64));
  }
  // tail16 = 카운터+nonce 16바이트. 카운터는 처음 4바이트(LE) 또는 8바이트(8바이트 nonce)
  function chachaXor(key, tail16, data, ctrBytes) {
    const out = u8(data.length);
    let t = tail16.slice();
    for (let o = 0; o < data.length; o += 64) {
      const ks = chachaBlock(key, t);
      for (let i = 0; i < 64 && o + i < data.length; i++) out[o + i] = data[o + i] ^ ks[i];
      for (let i = 0; i < ctrBytes; i++) { t[i] = (t[i] + 1) & 255; if (t[i]) break; }
    }
    return out;
  }
  function poly1305(key, msg) {
    const le = (b) => { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };
    const r = le(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn, s = le(key.subarray(16, 32));
    const p = (1n << 130n) - 5n;
    let acc = 0n;
    for (let i = 0; i < msg.length; i += 16) {
      const blk = msg.subarray(i, i + 16);
      acc = ((acc + le(blk) + (1n << BigInt(8 * blk.length))) * r) % p;
    }
    acc = (acc + s) & ((1n << 128n) - 1n);
    const o = u8(16);
    for (let i = 0; i < 16; i++) { o[i] = Number(acc & 255n); acc >>= 8n; }
    return o;
  }
  function chachaPolyDecrypt(key, nonce12, data, tag, aad) {
    const tail = (c) => concat(Uint8Array.of(c, 0, 0, 0), nonce12);
    const polyKey = chachaBlock(key, tail(0)).subarray(0, 32);
    const pad16 = (d) => u8((16 - (d.length % 16)) % 16);
    const lens = u8(16), lv = new DataView(lens.buffer);
    lv.setUint32(0, aad.length, true); lv.setUint32(8, data.length, true);
    const mac = poly1305(polyKey, concat(aad, pad16(aad), data, pad16(data), lens));
    if (!ctEq(mac, tag)) fail("Poly1305 인증 실패: 키·nonce·태그·AAD 중 하나가 맞지 않거나 데이터가 변조됐습니다.");
    return chachaXor(key, tail(1), data, 4);
  }
  function rc4(key, data) {
    if (key.length < 1 || key.length > 256) fail("RC4 키는 1~256바이트여야 합니다.");
    const S = u8(256).map((_, i) => i);
    for (let i = 0, j = 0; i < 256; i++) { j = (j + S[i] + key[i % key.length]) & 255; [S[i], S[j]] = [S[j], S[i]]; }
    const out = u8(data.length);
    for (let k = 0, i = 0, j = 0; k < data.length; k++) {
      i = (i + 1) & 255; j = (j + S[i]) & 255; [S[i], S[j]] = [S[j], S[i]];
      out[k] = data[k] ^ S[(S[i] + S[j]) & 255];
    }
    return out;
  }
  function streamDecrypt(alg, key, iv, data, o) {
    if (alg === "rc4") return rc4(key, data);
    if (key.length !== 32) fail(`ChaCha20 계열 키는 32바이트여야 합니다 (현재 ${key.length}바이트).`);
    if (alg === "chacha20") {
      const c = o.counter || 0;
      if (iv.length === 16) return chachaXor(key, iv, data, 4);
      if (iv.length === 12) return chachaXor(key, concat(toBytes(BigInt(c), 4).reverse(), iv), data, 4);
      if (iv.length === 8) return chachaXor(key, concat(toBytes(BigInt(c), 8).reverse(), iv), data, 8);
      fail("ChaCha20 nonce는 8, 12, 16바이트 중 하나여야 합니다.");
    }
    let tag = o.tag;
    if (!tag) {
      if (data.length < 16) fail("암호문이 Poly1305 태그(16바이트)보다 짧습니다.");
      tag = data.subarray(data.length - 16); data = data.subarray(0, data.length - 16);
    }
    if (tag.length !== 16) fail("Poly1305 태그는 16바이트여야 합니다.");
    if (alg === "xchacha20-poly1305") {
      if (iv.length !== 24) fail(`XChaCha20 nonce는 24바이트여야 합니다 (현재 ${iv.length}바이트).`);
      return chachaPolyDecrypt(hchacha(key, iv.subarray(0, 16)), concat(u8(4), iv.subarray(16)), data, tag, o.aad);
    }
    if (iv.length !== 12) fail(`ChaCha20-Poly1305 nonce는 12바이트여야 합니다 (현재 ${iv.length}바이트).`);
    return chachaPolyDecrypt(key, iv, data, tag, o.aad);
  }

  /**
   * 대칭 복호화.
   * opts: { mode, padding, tag, aad, tagLen, counter }  (바이트 값은 Uint8Array)
   */
  function symDecrypt(alg, key, iv, data, opts = {}) {
    const o = { mode: "cbc", padding: "pkcs7", tag: null, aad: u8(0), tagLen: 16, counter: 0, ...opts };
    if (!o.aad) o.aad = u8(0);
    alg = alg.toLowerCase();
    iv = iv || u8(0);
    if (alg in STREAM_CIPHERS) return streamDecrypt(alg, key, iv, data, o);
    return blockDecrypt(alg, key, iv, data, o);
  }

  // ============================================================ ASN.1 / 개인키
  function derRead(buf, pos = 0) {
    const tag = buf[pos];
    let len = buf[pos + 1], off = pos + 2;
    if (len === 0x80) fail("BER 무한 길이 인코딩은 지원하지 않습니다. openssl로 DER 형식으로 다시 내보내 주세요.");
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + buf[off + i];
      off += n;
    }
    if (off + len > buf.length) fail("개인키 DER 구조가 올바르지 않습니다.");
    return { tag, start: off, end: off + len, body: buf.subarray(off, off + len), next: off + len };
  }
  // derRead가 원본 버퍼 기준 오프셋을 쓰도록 래핑
  function parseDer(buf) {
    const read = (pos) => {
      const n = derRead(buf, pos);
      n.raw = buf.subarray(pos, n.end);
      n.children = () => { const out = []; let p = n.start; while (p < n.end) { const c = read(p); out.push(c); p = c.next; } return out; };
      return n;
    };
    return read(0);
  }
  const oidStr = (b) => {
    const parts = [Math.floor(b[0] / 40), b[0] % 40];
    let v = 0;
    for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { parts.push(v); v = 0; } }
    return parts.join(".");
  };
  const OID = {
    rsa: "1.2.840.113549.1.1.1", ecPublicKey: "1.2.840.10045.2.1", pbes2: "1.2.840.113549.1.5.13", pbkdf2: "1.2.840.113549.1.5.12",
    hmacSha1: "1.2.840.113549.2.7", hmacSha224: "1.2.840.113549.2.8", hmacSha256: "1.2.840.113549.2.9", hmacSha384: "1.2.840.113549.2.10", hmacSha512: "1.2.840.113549.2.11",
    aes128cbc: "2.16.840.1.101.3.4.1.2", aes192cbc: "2.16.840.1.101.3.4.1.22", aes256cbc: "2.16.840.1.101.3.4.1.42", desEde3cbc: "1.2.840.113549.3.7",
    seedCbc: "1.2.410.200004.1.4", seedCbcSha1: "1.2.410.200004.1.15",
    aria128cbc: "1.2.410.200046.1.1.2", aria192cbc: "1.2.410.200046.1.1.7", aria256cbc: "1.2.410.200046.1.1.12",
    p7data: "1.2.840.113549.1.7.1", p7encrypted: "1.2.840.113549.1.7.6",
    keyBag: "1.2.840.113549.1.12.10.1.1", shroudedKeyBag: "1.2.840.113549.1.12.10.1.2",
    pbeSha3des: "1.2.840.113549.1.12.1.3", pbeSha2des: "1.2.840.113549.1.12.1.4",
  };
  function pemToDer(text) {
    const t = text.replace(/-----BEGIN EC PARAMETERS-----[\s\S]*?-----END EC PARAMETERS-----/g, "").trim();   // openssl ecparam -genkey 출력
    const m = t.match(/-----BEGIN ([A-Z ]+)-----([\s\S]*?)-----END \1-----/);
    if (m && /Proc-Type:\s*4,ENCRYPTED/i.test(m[2])) {   // 구형 OpenSSL 암호화 PEM
      const dek = m[2].match(/DEK-Info:\s*([A-Za-z0-9-]+)\s*,\s*([0-9A-Fa-f]+)/);
      if (!dek) fail("암호화된 PEM에 DEK-Info 헤더가 없습니다.");
      const body = m[2].replace(/^[A-Za-z-]+:.*$/gm, "").replace(/\s+/g, "");
      return { label: m[1], der: fromB64(body), dek: { cipher: dek[1].toUpperCase(), iv: fromHex(dek[2]) } };
    }
    if (m) return { label: m[1], der: fromB64(m[2].replace(/\s+/g, "")) };
    try { return { label: null, der: decode(t, "auto", "개인키") }; } catch (e) { fail("개인키 형식을 인식할 수 없습니다. PEM(-----BEGIN ... KEY-----) 또는 DER(base64/hex)을 넣어주세요."); }
  }
  // ============================================================ 해시 (WebCrypto가 없을 때를 위한 순수 JS 구현)
  // file:// 외 http:// 등 보안 컨텍스트가 아닌 곳에서는 crypto.subtle이 없으므로 직접 계산합니다.
  function mdPad(msg, lenBytes) {
    const bl = lenBytes === 8 ? 64 : 128;
    const total = Math.ceil((msg.length + 1 + lenBytes) / bl) * bl;
    const p = u8(total);
    p.set(msg); p[msg.length] = 0x80;
    let bits = BigInt(msg.length) * 8n;
    for (let i = total - 1; i >= total - lenBytes; i--) { p[i] = Number(bits & 255n); bits >>= 8n; }
    return p;
  }
  const be32 = (p, o) => ((p[o] << 24) | (p[o + 1] << 16) | (p[o + 2] << 8) | p[o + 3]) >>> 0;
  const out32 = (words) => { const o = u8(words.length * 4); words.forEach((w, i) => { o[4 * i] = w >>> 24; o[4 * i + 1] = (w >>> 16) & 255; o[4 * i + 2] = (w >>> 8) & 255; o[4 * i + 3] = w & 255; }); return o; };
  function sha1(msg) {
    const p = mdPad(msg, 8), h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0], w = new Uint32Array(80);
    for (let o = 0; o < p.length; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = be32(p, o + 4 * i);
      for (let i = 16; i < 80; i++) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      let [a, b, c, d, e] = h;
      for (let i = 0; i < 80; i++) {
        const f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
        const k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6;
        const t = (rotl32(a, 5) + f + e + k + w[i]) >>> 0;
        e = d; d = c; c = rotl32(b, 30); b = a; a = t;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0; h[4] = (h[4] + e) >>> 0;
    }
    return out32(h);
  }
  const K256 = new Uint32Array([0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  function sha256(msg) {
    const p = mdPad(msg, 8), h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], w = new Uint32Array(64);
    const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
    for (let o = 0; o < p.length; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = be32(p, o + 4 * i);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3), s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) >>> 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      [a, b, c, d, e, f, g, hh].forEach((v, i) => { h[i] = (h[i] + v) >>> 0; });
    }
    return out32(h);
  }
  // SHA-512/384: K 상수는 소수 1~80번째의 세제곱근 소수부 → 직접 계산 (표 오기 방지)
  let K512 = null;
  function k512() {
    if (K512) return K512;
    const primes = [];
    for (let n = 2; primes.length < 80; n++) if (primes.every((q) => n % q)) primes.push(n);
    const root = (n, k, bits) => { // floor(n^(1/k) * 2^bits)
      const N = BigInt(n) << BigInt(k * bits);
      let x = 1n << BigInt(Math.ceil((N.toString(2).length) / k));
      for (;;) { const y = ((BigInt(k - 1) * x) + N / (x ** BigInt(k - 1))) / BigInt(k); if (y >= x) break; x = y; }
      while ((x + 1n) ** BigInt(k) <= N) x++;
      return x;
    };
    const M = (1n << 64n) - 1n;
    K512 = primes.map((q) => root(q, 3, 64) & M);
    K512.H512 = primes.slice(0, 8).map((q) => root(q, 2, 64) & M);
    K512.H384 = primes.slice(8, 16).map((q) => root(q, 2, 64) & M);
    return K512;
  }
  function sha512(msg, is384 = false) {
    const K = k512(), M = (1n << 64n) - 1n;
    const rotr = (x, n) => ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M;
    const p = mdPad(msg, 16), h = (is384 ? K.H384 : K.H512).slice(), w = new Array(80);
    for (let o = 0; o < p.length; o += 128) {
      for (let i = 0; i < 16; i++) w[i] = big(p.subarray(o + 8 * i, o + 8 * i + 8));
      for (let i = 16; i < 80; i++) {
        const s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7n), s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6n);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 80; i++) {
        const t1 = (hh + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ (~e & M & g)) + K[i] + w[i]) & M;
        const t2 = ((rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & M;
        hh = g; g = f; f = e; e = (d + t1) & M; d = c; c = b; b = a; a = (t1 + t2) & M;
      }
      [a, b, c, d, e, f, g, hh].forEach((v, i) => { h[i] = (h[i] + v) & M; });
    }
    return concat(...h.slice(0, is384 ? 6 : 8).map((v) => toBytes(v, 8)));
  }
  // MD5 (RFC 1321): EVP_BytesToKey(OpenSSL enc 구버전 기본·CryptoJS)에만 사용. WebCrypto에는 MD5가 없습니다.
  const MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  const MD5_K = new Uint32Array(64).map((_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296));
  function md5(msg) {
    const total = Math.ceil((msg.length + 9) / 64) * 64, p = u8(total);
    p.set(msg); p[msg.length] = 0x80;
    let bits = BigInt(msg.length) * 8n;
    for (let i = total - 8; i < total; i++) { p[i] = Number(bits & 255n); bits >>= 8n; }
    const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], M = new Uint32Array(16);
    for (let o = 0; o < total; o += 64) {
      for (let i = 0; i < 16; i++) M[i] = (p[o + 4 * i] | (p[o + 4 * i + 1] << 8) | (p[o + 4 * i + 2] << 16) | (p[o + 4 * i + 3] << 24)) >>> 0;
      let [a, b, c, d] = h;
      for (let i = 0; i < 64; i++) {
        let f, g;
        if (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
        else { f = c ^ (b | ~d); g = (7 * i) % 16; }
        f = (f + a + MD5_K[i] + M[g]) >>> 0;
        a = d; d = c; c = b;
        b = (b + rotl32(f, MD5_S[(i >> 4) * 4 + (i & 3)])) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    }
    const out = u8(16);
    h.forEach((w, i) => { out[4 * i] = w & 255; out[4 * i + 1] = (w >>> 8) & 255; out[4 * i + 2] = (w >>> 16) & 255; out[4 * i + 3] = w >>> 24; });
    return out;
  }
  const HASHES = {
    MD5: { fn: md5, block: 64 }, "SHA-1": { fn: sha1, block: 64 }, "SHA-256": { fn: sha256, block: 64 },
    "SHA-384": { fn: (m) => sha512(m, true), block: 128 }, "SHA-512": { fn: (m) => sha512(m), block: 128 },
  };
  const getSubtle = () => {
    const c = typeof globalThis !== "undefined" ? globalThis.crypto : null;
    return c && c.subtle && (typeof isSecureContext === "undefined" || isSecureContext) ? c.subtle : null;
  };
  async function digest(name, data) {
    const s = getSubtle();
    if (s) { try { return new Uint8Array(await s.digest(name, data)); } catch (e) { /* 순수 JS로 */ } }
    return HASHES[name].fn(data);
  }
  function hmacJs(name, key, msg) {
    const { fn, block } = HASHES[name];
    if (key.length > block) key = fn(key);
    const k = u8(block); k.set(key);
    const ipad = k.map((x) => x ^ 0x36), opad = k.map((x) => x ^ 0x5c);
    return fn(concat(opad, fn(concat(ipad, msg))));
  }
  async function pbkdf2(name, pass, salt, iter, len) {
    const s = getSubtle();
    if (s) {
      try {
        const base = await s.importKey("raw", pass, "PBKDF2", false, ["deriveBits"]);
        return new Uint8Array(await s.deriveBits({ name: "PBKDF2", salt, iterations: iter, hash: name }, base, 8 * len));
      } catch (e) { /* 순수 JS로 */ }
    }
    const parts = [];
    for (let i = 1, got = 0; got < len; i++) {
      let u = hmacJs(name, pass, concat(salt, Uint8Array.of(i >>> 24, (i >>> 16) & 255, (i >>> 8) & 255, i & 255)));
      const t = u.slice();
      for (let j = 1; j < iter; j++) { u = hmacJs(name, pass, u); for (let x = 0; x < t.length; x++) t[x] ^= u[x]; }
      parts.push(t); got += t.length;
    }
    return concat(...parts).subarray(0, len);
  }
  /** PKCS#12 키 유도 (RFC 7292 부록 B.2, SHA-1). pass는 BMPString(UTF-16BE + 00 00) */
  function p12Kdf(pass, salt, id, iter, n) {
    const v = 64, u = 20;
    const rep = (b) => { if (!b.length) return u8(0); const L = v * Math.ceil(b.length / v), o = u8(L); for (let i = 0; i < L; i++) o[i] = b[i % b.length]; return o; };
    const I = concat(rep(salt), rep(pass)), D = u8(v).fill(id), out = [];
    for (let got = 0; got < n; got += u) {
      let A = sha1(concat(D, I));
      for (let i = 1; i < iter; i++) A = sha1(A);
      out.push(A);
      if (got + u >= n) break;
      const B = u8(v);
      for (let i = 0; i < v; i++) B[i] = A[i % u];
      for (let j = 0; j < I.length; j += v) {
        let c = 1;
        for (let k = v - 1; k >= 0; k--) { c += I[j + k] + B[k]; I[j + k] = c & 255; c >>= 8; }
      }
    }
    return concat(...out).subarray(0, n);
  }
  const bmpString = (str) => { const o = u8(str.length * 2 + 2); for (let i = 0; i < str.length; i++) { const c = str.charCodeAt(i); o[2 * i] = c >> 8; o[2 * i + 1] = c & 255; } return o; };
  async function decryptPkcs8(der, passphrase) {
    const root = parseDer(der).children();
    return pbeDecrypt(root[0], root[1].body, passphrase);
  }
  /** 암호화 AlgorithmIdentifier(PBES2 · NPKI SEED · PKCS#12 3DES)로 data를 푼다 */
  async function pbeDecrypt(algNode, data, passphrase) {
    const algId = algNode.children();
    const algOid = oidStr(algId[0].body);
    if (algOid === OID.pbeSha3des || algOid === OID.pbeSha2des) {   // PKCS#12 구형 PBE (SHA-1 + 3DES-CBC)
      const [saltN, iterN] = algId[1].children();
      const iter = iterN.body.reduce((a, x) => a * 256 + x, 0), pw = bmpString(passphrase);
      const kl = algOid === OID.pbeSha3des ? 24 : 16;
      try { return symDecrypt("3des", p12Kdf(pw, saltN.body, 1, iter, kl), p12Kdf(pw, saltN.body, 2, iter, 8), data, { mode: "cbc" }); }
      catch (e) { fail("개인키 패스프레이즈가 틀렸습니다."); }
    }
    if (algOid === OID.seedCbcSha1) {   // NPKI signPri.key: PBKDF1-SHA1 + SEED-CBC
      const [saltN, iterN] = algId[1].children();
      const iter = iterN.body.reduce((a, x) => a * 256 + x, 0);
      let dk = sha1(concat(utf8(passphrase), saltN.body));
      for (let i = 1; i < iter; i++) dk = sha1(dk);
      try { return symDecrypt("seed", dk.slice(0, 16), sha1(dk.slice(16, 20)).slice(0, 16), data, { mode: "cbc" }); }
      catch (e) { fail("개인키 패스프레이즈가 틀렸습니다."); }
    }
    if (algOid !== OID.pbes2) fail(`지원하지 않는 암호화 개인키 형식입니다 (OID ${algOid}).`);
    const [kdf, enc] = algId[1].children();
    const kdfP = kdf.children();
    if (oidStr(kdfP[0].body) !== OID.pbkdf2) fail("PBKDF2 이외의 KDF는 지원하지 않습니다.");
    const kp = kdfP[1].children();
    const salt = kp[0].body;
    const iter = kp[1].body.reduce((a, x) => a * 256 + x, 0);
    let prf = "SHA-1", keyLenField = null;
    for (const n of kp.slice(2)) {
      if (n.tag === 0x02) keyLenField = n.body.reduce((a, x) => a * 256 + x, 0);
      if (n.tag === 0x30) {
        const o = oidStr(n.children()[0].body);
        prf = { [OID.hmacSha1]: "SHA-1", [OID.hmacSha256]: "SHA-256", [OID.hmacSha384]: "SHA-384", [OID.hmacSha512]: "SHA-512" }[o] || fail(`지원하지 않는 PRF: ${o}`);
      }
    }
    const encP = enc.children();
    const encOid = oidStr(encP[0].body), iv = encP[1].body;
    const cipher = { [OID.aes128cbc]: ["aes", 16], [OID.aes192cbc]: ["aes", 24], [OID.aes256cbc]: ["aes", 32], [OID.desEde3cbc]: ["3des", 24],
      [OID.seedCbc]: ["seed", 16], [OID.aria128cbc]: ["aria", 16], [OID.aria192cbc]: ["aria", 24], [OID.aria256cbc]: ["aria", 32] }[encOid];
    if (!cipher) fail(`지원하지 않는 개인키 암호화 알고리즘: ${encOid}`);
    const dk = await pbkdf2(prf, utf8(passphrase), salt, iter, keyLenField || cipher[1]);
    try {
      return symDecrypt(cipher[0], dk, iv, data, { mode: "cbc" });
    } catch (e) {
      fail("개인키 패스프레이즈가 틀렸습니다.");
    }
  }
  const octets = (n) => (n.tag === 0x24 ? concat(...n.children().map(octets)) : n.body);
  const isPfx = (der) => {
    try { const t = parseDer(der).children(); return t.length >= 2 && t[0].tag === 0x02 && t[0].body.length === 1 && t[0].body[0] === 3 && t[1].tag === 0x30; }
    catch (e) { return false; }
  };
  /** PKCS#12 → PKCS#8 PrivateKeyInfo DER. 인증서 묶음은 건너뛴다 */
  async function pfxPrivateKey(der, passphrase) {
    const ci = parseDer(der).children()[1].children();
    if (oidStr(ci[0].body) !== OID.p7data) fail("공개키 무결성 모드(서명)로 만든 PKCS#12는 지원하지 않습니다.");
    let wrongPass = null;
    for (const safe of parseDer(octets(ci[1].children()[0])).children()) {
      const c = safe.children(), type = oidStr(c[0].body);
      let bags;
      if (type === OID.p7data) bags = octets(c[1].children()[0]);
      else if (type === OID.p7encrypted) {
        const eci = c[1].children()[0].children()[1].children();   // EncryptedData { version, EncryptedContentInfo }
        if (eci.length < 3) continue;
        const body = eci[2].tag === 0xa0 ? concat(...eci[2].children().map((x) => x.body)) : eci[2].body;
        try { bags = await pbeDecrypt(eci[1], body, passphrase); }
        catch (e) { if (e instanceof DecryptError && /패스프레이즈/.test(e.message)) wrongPass = e; continue; }   // 인증서만 든 묶음(RC2 등)은 건너뜀
      } else continue;
      for (const bag of parseDer(bags).children()) {
        const b = bag.children(), id = oidStr(b[0].body), value = b[1].children()[0];
        if (id === OID.keyBag) return value.raw;
        if (id === OID.shroudedKeyBag) return decryptPkcs8(value.raw, passphrase);
      }
    }
    if (wrongPass) throw wrongPass;
    fail("PKCS#12 파일에서 개인키를 찾지 못했습니다.");
  }
  /** PEM/DER → { n, e, d, p, q, dp, dq, qi, k } (BigInt). EC 개인키면 실패 */
  async function loadPrivateKey(text, passphrase = "") {
    const k = await loadAnyPrivateKey(text, passphrase);
    if (k.ec) fail(`${k.ec} EC 개인키입니다. RSA 복호화에는 RSA 개인키가 필요합니다.`);
    return k;
  }
  /** RSA 개인키 또는 EC 개인키의 공개점 { ec, x, y } */
  async function loadAnyPrivateKey(text, passphrase = "") {
    let { label, der, dek } = pemToDer(text);
    if (dek) {
      if (!passphrase) fail("암호로 보호된 개인키입니다(Proc-Type: 4,ENCRYPTED). 패스프레이즈를 입력하세요.");
      const m = dek.cipher.match(/^(AES|ARIA|CAMELLIA)-(128|192|256)-CBC$/);
      const c = m ? [m[1].toLowerCase(), Number(m[2]) / 8] : { "DES-EDE3-CBC": ["3des", 24], "DES-CBC": ["des", 8], "SEED-CBC": ["seed", 16] }[dek.cipher];
      if (!c) fail(`지원하지 않는 PEM 암호화 방식: ${dek.cipher}`);
      const key = evpBytesToKey(utf8(passphrase), dek.iv.subarray(0, 8), c[1], "md5", 1);
      try { der = symDecrypt(c[0], key, dek.iv, der, { mode: "cbc" }); } catch (e) { fail("개인키 패스프레이즈가 틀렸습니다."); }
    }
    if (!label && !dek && isPfx(der)) {   // PKCS#12 (.pfx / .p12)
      der = await pfxPrivateKey(der, passphrase);
      label = "PRIVATE KEY";
    }
    if (!label && !dek) {   // 바이너리 DER: EncryptedPrivateKeyInfo(예: NPKI signPri.key)인지 확인
      try {
        const top = parseDer(der).children();
        if (top.length === 2 && top[0].tag === 0x30 && top[1].tag === 0x04) label = "ENCRYPTED PRIVATE KEY";
      } catch (e) { /* 아래에서 처리 */ }
    }
    if (label === "ENCRYPTED PRIVATE KEY") {
      if (!passphrase) fail("암호로 보호된 개인키입니다. 패스프레이즈를 입력하세요.");
      der = await decryptPkcs8(der, passphrase);
      label = "PRIVATE KEY";
    }
    if (label === "EC PRIVATE KEY") return ecFromSec1(der, null);
    let seq = parseDer(der).children();
    // PKCS#8이면 안쪽 PKCS#1 꺼내기
    if (seq.length >= 3 && seq[1].tag === 0x30 && seq[2].tag === 0x04) {
      const algP = seq[1].children(), oid = oidStr(algP[0].body);
      if (oid === OID.ecPublicKey) {
        const cOid = algP[1] && algP[1].tag === 0x06 ? oidStr(algP[1].body) : "";
        return ecFromSec1(seq[2].body, EC_OID_CURVE[cOid] || fail(`지원하지 않는 EC 곡선입니다 (OID ${cOid || "없음"}).`));
      }
      if (oid !== OID.rsa) fail(`RSA·EC 개인키가 아닙니다 (알고리즘 OID ${oid}).`);
      seq = parseDer(seq[2].body).children();
    }
    if (seq.length >= 2 && seq.length <= 4 && seq[0].tag === 0x02 && seq[0].body.length === 1 && seq[0].body[0] === 1 && seq[1].tag === 0x04) return ecFromSec1(der, null);   // 라벨 없는 SEC1 DER
    if (seq.length < 9) fail("RSA 개인키 구조를 읽을 수 없습니다.");
    const int = (n) => big(n.body);
    const [, n, e, d, p, q, dp, dq, qi] = seq.map(int);
    return { n, e, d, p, q, dp, dq, qi, k: Math.ceil(n.toString(16).length / 2) };
  }
  const modpow = (b, e, m) => { let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = (r * b) % m; e >>= 1n; b = (b * b) % m; } return r; };
  const HASH = { "oaep-sha1": ["SHA-1", 20], "oaep-sha256": ["SHA-256", 32], "oaep-sha384": ["SHA-384", 48], "oaep-sha512": ["SHA-512", 64] };
  async function mgf1(seed, len, hash) {
    const parts = [];
    for (let c = 0, got = 0; got < len; c++) {
      const h = await digest(hash, concat(seed, Uint8Array.of(c >>> 24, (c >>> 16) & 255, (c >>> 8) & 255, c & 255)));
      parts.push(h); got += h.length;
    }
    return concat(...parts).subarray(0, len);
  }
  async function rsaDecrypt(key, data, scheme = "oaep-sha256") {
    if (data.length !== key.k) fail(`RSA 암호문 길이(${data.length})가 키 길이(${key.k}바이트)와 다릅니다. 인코딩이나 키를 확인하세요.`);
    const c = big(data);
    if (c >= key.n) fail("RSA 암호문 값이 모듈러스보다 큽니다. 키가 맞지 않습니다.");
    // CRT
    const m1 = modpow(c, key.dp, key.p), m2 = modpow(c, key.dq, key.q);
    const h = (key.qi * ((m1 - m2 + key.p) % key.p)) % key.p;
    const em = toBytes(m2 + h * key.q, key.k);
    const err = () => fail(`RSA 복호화 실패(${scheme}): 개인키나 패딩 방식이 맞지 않습니다.`);
    if (scheme === "pkcs1v15") {
      if (em[0] !== 0 || em[1] !== 2) err();
      let i = 2;
      while (i < em.length && em[i] !== 0) i++;
      if (i >= em.length || i < 10) err();
      return em.slice(i + 1);
    }
    const [hash, hLen] = HASH[scheme] || fail(`알 수 없는 RSA 패딩: ${scheme}`);
    if (em[0] !== 0) err();
    const mSeed = em.subarray(1, 1 + hLen), mDB = em.subarray(1 + hLen);
    const seed = xor(mSeed, await mgf1(mDB, hLen, hash));
    const db = xor(mDB, await mgf1(seed, mDB.length, hash));
    const lHash = await digest(hash, u8(0));
    if (!ctEq(db.subarray(0, hLen), lHash)) err();
    let i = hLen;
    while (i < db.length && db[i] === 0) i++;
    if (i >= db.length || db[i] !== 1) err();
    return db.slice(i + 1);
  }

  // ============================================================ 비밀번호 기반 (솔트 + KDF)
  const KDFS = { evp: "EVP_BytesToKey (openssl enc 기본 · CryptoJS)", pbkdf2: "PBKDF2", scrypt: "scrypt" };
  const KDF_HASHES = { md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", sha384: "SHA-384", sha512: "SHA-512" };
  const DEFAULT_KEY_LEN = { aes: 32, aria: 32, camellia: 32, seed: 16, sm4: 16, "3des": 24, des: 8, blowfish: 16, idea: 16,
    chacha20: 32, "chacha20-poly1305": 32, "xchacha20-poly1305": 32, rc4: 16 };
  const SALTED = utf8("Salted__");

  /** IV를 직접 주지 않았을 때 KDF 출력에서 떼어낼 IV 길이 (OpenSSL enc 규칙) */
  function derivedIvLen(alg, mode) {
    if (alg in STREAM_CIPHERS) return { chacha20: 16, "chacha20-poly1305": 12, "xchacha20-poly1305": 24, rc4: 0 }[alg];
    if (mode === "ecb" || mode === "kw") return 0;
    if (mode === "gcm" || mode === "ccm") return 12;
    return BLOCK_CIPHERS[alg].bs;
  }
  /** "Salted__" 헤더가 있으면 { salt, body }, 없으면 { salt: null, body } */
  function splitSalted(data) {
    if (data.length >= 8 && ctEq(data.subarray(0, 8), SALTED)) {
      if (data.length < 16) fail("Salted__ 헤더 뒤에 8바이트 솔트가 없습니다. 데이터가 잘렸는지 확인하세요.");
      return { salt: data.slice(8, 16), body: data.subarray(16) };
    }
    return { salt: null, body: data };
  }
  function evpBytesToKey(pass, salt, n, hash, iter) {
    const fn = HASHES[KDF_HASHES[hash]].fn, parts = [];
    let prev = u8(0), got = 0;
    while (got < n) {
      prev = fn(concat(prev, pass, salt));
      for (let i = 1; i < iter; i++) prev = fn(prev);
      parts.push(prev); got += prev.length;
    }
    return concat(...parts).subarray(0, n);
  }
  // scrypt (RFC 7914)
  function salsa8(B) {
    const x = B.slice(), R = (a, b) => (a << b) | (a >>> (32 - b));
    for (let i = 0; i < 8; i += 2) {
      x[4] ^= R(x[0] + x[12], 7); x[8] ^= R(x[4] + x[0], 9); x[12] ^= R(x[8] + x[4], 13); x[0] ^= R(x[12] + x[8], 18);
      x[9] ^= R(x[5] + x[1], 7); x[13] ^= R(x[9] + x[5], 9); x[1] ^= R(x[13] + x[9], 13); x[5] ^= R(x[1] + x[13], 18);
      x[14] ^= R(x[10] + x[6], 7); x[2] ^= R(x[14] + x[10], 9); x[6] ^= R(x[2] + x[14], 13); x[10] ^= R(x[6] + x[2], 18);
      x[3] ^= R(x[15] + x[11], 7); x[7] ^= R(x[3] + x[15], 9); x[11] ^= R(x[7] + x[3], 13); x[15] ^= R(x[11] + x[7], 18);
      x[1] ^= R(x[0] + x[3], 7); x[2] ^= R(x[1] + x[0], 9); x[3] ^= R(x[2] + x[1], 13); x[0] ^= R(x[3] + x[2], 18);
      x[6] ^= R(x[5] + x[4], 7); x[7] ^= R(x[6] + x[5], 9); x[4] ^= R(x[7] + x[6], 13); x[5] ^= R(x[4] + x[7], 18);
      x[11] ^= R(x[10] + x[9], 7); x[8] ^= R(x[11] + x[10], 9); x[9] ^= R(x[8] + x[11], 13); x[10] ^= R(x[9] + x[8], 18);
      x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9); x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
    }
    for (let i = 0; i < 16; i++) B[i] = (B[i] + x[i]) >>> 0;
  }
  function blockMix(B, Y, r) {
    const X = B.slice(32 * r - 16, 32 * r);
    for (let i = 0; i < 2 * r; i++) {
      for (let j = 0; j < 16; j++) X[j] ^= B[16 * i + j];
      salsa8(X);
      Y.set(X, (i % 2 === 0 ? i / 2 : r + (i - 1) / 2) * 16);
    }
  }
  function scrypt(pass, salt, N, r, p, len) {
    if (N < 2 || (N & (N - 1)) !== 0) fail("scrypt N은 2의 거듭제곱이어야 합니다 (예: 16384).");
    const mem = 128 * r * N;
    if (mem > 512 * 1024 * 1024) fail(`scrypt 메모리 요구량이 ${Math.round(mem / 1048576)}MB라 브라우저에서 처리하기 어렵습니다. CLI 버전을 쓰세요.`);
    const sha = "SHA-256", h1 = (P, S, n) => {   // PBKDF2-HMAC-SHA256, 1회 반복 (동기)
      const parts = [];
      for (let i = 1, got = 0; got < n; i++) { const t = hmacJs(sha, P, concat(S, Uint8Array.of(i >>> 24, (i >>> 16) & 255, (i >>> 8) & 255, i & 255))); parts.push(t); got += t.length; }
      return concat(...parts).subarray(0, n);
    };
    const Bb = h1(pass, salt, p * 128 * r), words = 32 * r;
    const B = new Uint32Array(p * words);
    for (let i = 0; i < B.length; i++) B[i] = (Bb[4 * i] | (Bb[4 * i + 1] << 8) | (Bb[4 * i + 2] << 16) | (Bb[4 * i + 3] << 24)) >>> 0;
    const V = new Uint32Array(N * words), X = new Uint32Array(words), Y = new Uint32Array(words);
    for (let k = 0; k < p; k++) {
      X.set(B.subarray(k * words, (k + 1) * words));
      for (let i = 0; i < N; i++) { V.set(X, i * words); blockMix(X, Y, r); X.set(Y); }
      for (let i = 0; i < N; i++) {
        const j = X[(2 * r - 1) * 16] & (N - 1);
        for (let t = 0; t < words; t++) X[t] ^= V[j * words + t];
        blockMix(X, Y, r); X.set(Y);
      }
      B.set(X, k * words);
    }
    const out = u8(B.length * 4);
    for (let i = 0; i < B.length; i++) { out[4 * i] = B[i] & 255; out[4 * i + 1] = (B[i] >>> 8) & 255; out[4 * i + 2] = (B[i] >>> 16) & 255; out[4 * i + 3] = B[i] >>> 24; }
    return h1(pass, out, len);
  }
  async function kdfDerive(pass, salt, n, kdf, hash, iter, sp = {}) {
    if (!(iter >= 1)) fail("반복 횟수는 1 이상이어야 합니다.");
    if (!KDF_HASHES[hash]) fail(`알 수 없는 해시: ${hash}`);
    if (kdf === "evp") return evpBytesToKey(pass, salt, n, hash, iter);
    if (kdf === "pbkdf2") return pbkdf2(KDF_HASHES[hash], pass, salt, iter, n);
    if (kdf === "scrypt") return scrypt(pass, salt, sp.N || 16384, sp.r || 8, sp.p || 1, n);
    fail(`알 수 없는 KDF: ${kdf}`);
  }

  /**
   * 비밀번호로 키(와 IV)를 유도해 복호화.
   * opts: { salt, kdf, hash, iterations, keyLen, iv, mode, padding, tag, aad, tagLen, counter, scryptN, scryptR, scryptP }
   * 반환: { plain, info: { salt, saltSource, key, iv, ivSource, kdf, hash, iterations } }
   */
  async function passwordDecrypt(alg, password, data, opts = {}) {
    alg = alg.toLowerCase();
    if (!(alg in DEFAULT_KEY_LEN)) fail(`알 수 없는 알고리즘: ${alg}`);
    const kdf = opts.kdf || "evp", mode = (opts.mode || "cbc").toLowerCase();
    const hash = opts.hash || (kdf === "evp" ? "md5" : "sha256");
    const iterations = opts.iterations || (kdf === "evp" ? 1 : 10000);
    let { salt, body } = splitSalted(data), saltSource;
    if (salt) {
      if (opts.salt && opts.salt.length && !ctEq(opts.salt, salt)) fail(`입력한 솔트(${toHex(opts.salt)})와 암호문 헤더의 솔트(${toHex(salt)})가 다릅니다.`);
      saltSource = "Salted__ 헤더";
    } else if (opts.salt && opts.salt.length) { salt = opts.salt; saltSource = opts.saltSource || "직접 입력"; }
    else { salt = u8(0); saltSource = "없음 (openssl -nosalt)"; }
    const keyLen = opts.keyLen || DEFAULT_KEY_LEN[alg];
    const givenIv = opts.iv && opts.iv.length ? opts.iv : null;
    const ivLen = givenIv ? 0 : derivedIvLen(alg, mode);
    const material = await kdfDerive(password, salt, keyLen + ivLen, kdf, hash, iterations, { N: opts.scryptN, r: opts.scryptR, p: opts.scryptP });
    const key = material.slice(0, keyLen), iv = givenIv || material.slice(keyLen);
    const info = { salt, saltSource, key, iv, ivSource: givenIv ? "직접 입력" : "KDF 유도", kdf, hash, iterations };
    try {
      const plain = symDecrypt(alg, key, iv, body, { ...opts, mode });
      return { plain, info };
    } catch (e) {
      if (e instanceof DecryptError && /패딩|인증/.test(e.message)) {
        const err = new DecryptError(`${e.message} 비밀번호, KDF, 해시(OpenSSL 1.1 이상 enc 기본은 SHA-256, CryptoJS·OpenSSL 1.0은 MD5), 반복 횟수, 키 길이를 확인하세요.`);
        err.info = info;
        throw err;
      }
      throw e;
    }
  }

  // ============================================================ 키 = 해시(문자열) (레거시 키 유도)
  const KEY_HASHES = ["md5", "sha1", "sha256", "sha384", "sha512"];
  const hashSync = (name, data) => HASHES[KDF_HASHES[name]].fn(data);
  const keySizes = (alg) => (alg in BLOCK_CIPHERS ? BLOCK_CIPHERS[alg].keys : alg === "rc4" ? Array.from({ length: 256 }, (_, i) => i + 1) : [32]);
  /** 키 = HASH(raw)[:n]. n이 없으면 해시 길이 이하에서 알고리즘이 받는 가장 긴 키 길이 */
  function hashKey(alg, raw, hash, n) {
    if (!KDF_HASHES[hash]) fail(`알 수 없는 해시: ${hash}`);
    const d = hashSync(hash, raw);
    if (!n) {
      const fits = keySizes(alg).filter((k) => k <= d.length);
      if (!fits.length) fail(`${hash} 출력(${d.length}바이트)이 ${alg.toUpperCase()} 키로 쓰기에 짧습니다.`);
      n = Math.max(...fits);
    }
    if (n > d.length) fail(`키 해시 길이 ${n}이 ${hash} 출력 길이(${d.length})보다 깁니다.`);
    return d.slice(0, n);
  }
  /** 자동 탐색용: 문자열 키를 해시해 쓰는 흔한 방식들 */
  function keyHashVariants(raw) {
    const s256 = hashSync("sha256", raw);
    return [["md5(utf8)", hashSync("md5", raw)], ["sha1(utf8)[:16]", hashSync("sha1", raw).slice(0, 16)], ["sha256(utf8)", s256],
      ["sha256(utf8)[:16]", s256.slice(0, 16)], ["sha512(utf8)[:32]", hashSync("sha512", raw).slice(0, 32)]];
  }

  // ============================================================ HMAC 검증 (Encrypt-then-MAC)
  const HMAC_SCOPES = ["all", "iv-ct", "ct"];
  function hmacVerify(hash, key, msg, mac) {
    if (!mac.length) fail("HMAC 값이 비어 있습니다.");
    const want = hmacJs(KDF_HASHES[hash], key, msg).subarray(0, mac.length);
    if (!ctEq(want, mac)) fail("HMAC 검증 실패: HMAC 키·해시·범위가 맞지 않거나 데이터가 변조됐습니다. 복호화하지 않았습니다.");
  }
  const hmacLen = (hash) => ({ md5: 16, sha1: 20, sha256: 32, sha384: 48, sha512: 64 }[hash]);

  // ============================================================ 결과 해석 (형식 감지·압축 해제·hexdump)
  function detectFormat(p) {
    if (!p.length) return "빈 데이터";
    const sigs = [[[0x1f, 0x8b], "gzip 압축"], [[0x50, 0x4b, 3, 4], "ZIP (xlsx·docx·jar 포함)"], [[0x25, 0x50, 0x44, 0x46], "PDF"],
      [[0x89, 0x50, 0x4e, 0x47], "PNG 이미지"], [[0xff, 0xd8, 0xff], "JPEG 이미지"], [[0x47, 0x49, 0x46, 0x38], "GIF 이미지"],
      [[0x30, 0x82], "DER(ASN.1) 구조 — 키·인증서일 수 있음"], [[0x37, 0x7a, 0xbc, 0xaf], "7z 압축"]];
    for (const [sig, name] of sigs) if (sig.every((x, i) => p[i] === x)) return name;
    if (p.length >= 2 && p[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(p[1]) && (p[0] * 256 + p[1]) % 31 === 0) return "zlib 압축";
    if (textScore(p) >= 0.95) {
      let i = 0;
      while (i < p.length && [9, 10, 13, 32].includes(p[i])) i++;
      if (p[i] === 0x7b || p[i] === 0x5b) return "JSON 텍스트";
      if (p[i] === 0x3c) return "XML/HTML 텍스트";
      return "UTF-8 텍스트";
    }
    return "바이너리";
  }
  /** 압축 해제 (브라우저·Node 18+의 DecompressionStream). kind: auto | gzip | zlib | deflate */
  async function decompress(p, kind = "auto") {
    if (kind === "auto") {
      const f = detectFormat(p);
      kind = f.startsWith("gzip") ? "gzip" : f.startsWith("zlib") ? "zlib" : null;
      if (!kind) fail("gzip·zlib 압축 데이터가 아닙니다. raw deflate면 'deflate'를 고르세요.");
    }
    if (typeof DecompressionStream === "undefined") fail("이 브라우저는 압축 해제(DecompressionStream)를 지원하지 않습니다. CLI의 --decompress를 쓰세요.");
    const fmt = { gzip: "gzip", zlib: "deflate", deflate: "deflate-raw" }[kind];
    try {
      const stream = new Blob([p]).stream().pipeThrough(new DecompressionStream(fmt));
      return { data: new Uint8Array(await new Response(stream).arrayBuffer()), kind };
    } catch (e) {
      fail(`${kind} 압축 해제 실패: 데이터가 손상됐거나 형식이 다릅니다.`);
    }
  }
  function hexdump(p) {
    const lines = [];
    for (let i = 0; i < p.length; i += 16) {
      const c = p.subarray(i, i + 16);
      let hx = Array.from(c, (b) => b.toString(16).padStart(2, "0")).join(" ");
      if (c.length > 8) hx = hx.slice(0, 23) + " " + hx.slice(23);
      const asc = Array.from(c, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("");
      lines.push(`${i.toString(16).padStart(8, "0")}  ${hx.padEnd(48)}  |${asc}|`);
    }
    return lines.join("\n");
  }

  // ============================================================ 토큰 (Fernet · JWE)
  const b64url = (s) => { try { return fromB64(s.replace(/\s+/g, "")); } catch (e) { fail("base64url 값을 해석할 수 없습니다."); } };
  /** Fernet 토큰 → { plain, timestamp(UNIX초) }. key: 32바이트 */
  function fernetDecrypt(key, token) {
    if (key.length !== 32) fail(`Fernet 키는 32바이트(base64url 44자)여야 합니다 (현재 ${key.length}바이트).`);
    const t = b64url(token);
    if (t.length < 73 || t[0] !== 0x80) fail("Fernet 토큰이 아닙니다 (버전 바이트 0x80, 최소 길이 확인).");
    hmacVerify("sha256", key.subarray(0, 16), t.subarray(0, t.length - 32), t.subarray(t.length - 32));
    let ts = 0;
    for (let i = 1; i < 9; i++) ts = ts * 256 + t[i];
    return { plain: symDecrypt("aes", key.subarray(16), t.subarray(9, 25), t.subarray(25, t.length - 32), { mode: "cbc" }), timestamp: ts };
  }
  const JWE_ALGS = ["RSA-OAEP", "RSA-OAEP-256", "RSA1_5", "dir", "A128KW", "A192KW", "A256KW"];
  const JWE_ENCS = ["A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"];
  function jweHeader(token) {
    const parts = token.replace(/\s+/g, "").split(".");
    if (parts.length !== 5) fail("JWE Compact 형식(점으로 구분된 5부분)이 아닙니다. 3부분이면 JWS(서명)라 복호화 대상이 아닙니다.");
    try { return JSON.parse(utf8dec(b64url(parts[0]))); } catch (e) { fail("JWE 헤더(JSON)를 읽을 수 없습니다."); }
  }
  /** JWE Compact → { plain, header }. opts: { key (대칭), rsaKey (loadPrivateKey 결과) } */
  async function jweDecrypt(token, opts = {}) {
    const parts = token.replace(/\s+/g, "").split(".");
    const header = jweHeader(token), { alg, enc } = header;
    if (!JWE_ALGS.includes(alg)) fail(`지원하지 않는 JWE alg: ${alg} (지원: ${JWE_ALGS.join(", ")})`);
    if (!JWE_ENCS.includes(enc)) fail(`지원하지 않는 JWE enc: ${enc} (지원: ${JWE_ENCS.join(", ")})`);
    const [ek, iv, ct, tag] = parts.slice(1).map(b64url);
    let cek;
    if (alg.startsWith("RSA")) {
      if (!opts.rsaKey) fail(`alg ${alg}는 RSA 개인키가 필요합니다.`);
      cek = await rsaDecrypt(opts.rsaKey, ek, { "RSA-OAEP": "oaep-sha1", "RSA-OAEP-256": "oaep-sha256", RSA1_5: "pkcs1v15" }[alg]);
    } else {
      if (!opts.key) fail(`alg ${alg}는 대칭키가 필요합니다.`);
      if (alg === "dir") cek = opts.key;
      else {
        const want = Number(alg.slice(1, 4)) / 8;
        if (opts.key.length !== want) fail(`${alg} 키는 ${want}바이트여야 합니다 (현재 ${opts.key.length}바이트).`);
        cek = symDecrypt("aes", opts.key, u8(0), ek, { mode: "kw" });
      }
    }
    const aad = utf8(parts[0]);
    let plain;
    if (enc.endsWith("GCM")) {
      const n = Number(enc.slice(1, 4)) / 8;
      if (cek.length !== n) fail(`${enc} 콘텐츠 키(CEK)는 ${n}바이트여야 합니다 (현재 ${cek.length}).`);
      plain = symDecrypt("aes", cek, iv, ct, { mode: "gcm", tag, aad });
    } else {
      const n = Number(enc.slice(1, 4)) / 8;
      if (cek.length !== 2 * n) fail(`${enc} 콘텐츠 키(CEK)는 ${2 * n}바이트여야 합니다 (현재 ${cek.length}).`);
      if (tag.length !== n) fail(`${enc} 인증 태그는 ${n}바이트여야 합니다 (현재 ${tag.length}).`);
      const al = toBytes(BigInt(aad.length * 8), 8);
      hmacVerify("sha" + enc.slice(-3), cek.subarray(0, n), concat(aad, iv, ct, al), tag);
      plain = symDecrypt("aes", cek.subarray(n), iv, ct, { mode: "cbc" });
    }
    if (header.zip === "DEF") plain = (await decompress(plain, "deflate")).data;
    return { plain, header };
  }

  // ============================================================ JWT (JWS): 내용 보기 · 서명 확인

  // ============================================================ 타원곡선 (ECDSA 서명 확인 · P-256/384/521, 모두 a = -3)
  const EC_CURVES = (() => {
    const c = (name, bits, p, b, n, gx, gy) => ({ name, bits, len: Math.ceil(bits / 8), p: BigInt("0x" + p), b: BigInt("0x" + b), n: BigInt("0x" + n), gx: BigInt("0x" + gx), gy: BigInt("0x" + gy) });
    return {
      "P-256": c("P-256", 256, "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
      "P-384": c("P-384", 384, "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
      "P-521": c("P-521", 521, "1" + "f".repeat(130),
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"),
    };
  })();
  const EC_OID_CURVE = { "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521" };
  const ES_CURVE = { ES256: "P-256", ES384: "P-384", ES512: "P-521" };
  const ecMod = (a, m) => { a %= m; return a < 0n ? a + m : a; };
  const ecInv = (a, m) => modpow(ecMod(a, m), m - 2n, m);   // m은 소수
  const onCurve = (C, x, y) => x >= 0n && x < C.p && y >= 0n && y < C.p && ecMod(y * y - (x * x * x - 3n * x + C.b), C.p) === 0n;
  // 야코비안 좌표 [X, Y, Z], 무한원점은 null
  function ecDouble(C, P) {
    if (!P || P[1] === 0n) return null;
    const p = C.p, [X, Y, Z] = P;
    const delta = Z * Z % p, gamma = Y * Y % p, beta = X * gamma % p;
    const alpha = 3n * ecMod(X - delta, p) * (X + delta) % p;
    const X3 = ecMod(alpha * alpha - 8n * beta, p);
    const Z3 = ecMod((Y + Z) * (Y + Z) - gamma - delta, p);
    const Y3 = ecMod(alpha * (4n * beta - X3) - 8n * gamma * gamma, p);
    return [X3, Y3, Z3];
  }
  function ecAdd(C, P, Q) {
    if (!P) return Q;
    if (!Q) return P;
    const p = C.p, [X1, Y1, Z1] = P, [X2, Y2, Z2] = Q;
    const Z1Z1 = Z1 * Z1 % p, Z2Z2 = Z2 * Z2 % p;
    const U1 = X1 * Z2Z2 % p, U2 = X2 * Z1Z1 % p, S1 = Y1 * Z2 % p * Z2Z2 % p, S2 = Y2 * Z1 % p * Z1Z1 % p;
    const H = ecMod(U2 - U1, p), r = ecMod(2n * (S2 - S1), p);
    if (H === 0n) return r === 0n ? ecDouble(C, P) : null;
    const I = 4n * H * H % p, J = H * I % p, V = U1 * I % p;
    const X3 = ecMod(r * r - J - 2n * V, p);
    const Y3 = ecMod(r * (V - X3) - 2n * S1 * J, p);
    const Z3 = ecMod(((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H, p);
    return [X3, Y3, Z3];
  }
  /** a·P + b·Q (Shamir 트릭) → 아핀 [x, y] 또는 null */
  function ecMulAdd(C, a, P, b, Q) {
    const PQ = ecAdd(C, P, Q);
    let R = null;
    for (let i = Math.max(a.toString(2).length, b.toString(2).length) - 1; i >= 0; i--) {
      R = ecDouble(C, R);
      const ba = (a >> BigInt(i)) & 1n, bb = (b >> BigInt(i)) & 1n;
      if (ba && bb) R = ecAdd(C, R, PQ); else if (ba) R = ecAdd(C, R, P); else if (bb) R = ecAdd(C, R, Q);
    }
    if (!R || R[2] === 0n) return null;
    const zi = ecInv(R[2], C.p), zi2 = zi * zi % C.p;
    return [R[0] * zi2 % C.p, R[1] * zi2 % C.p * zi % C.p];
  }
  /** 공개점 바이트(04‖X‖Y 또는 압축 02/03‖X) → { ec: 곡선 이름, x, y } */
  function ecPoint(curve, bytes) {
    const C = EC_CURVES[curve], L = C.len;
    let x, y;
    if (bytes[0] === 4 && bytes.length === 1 + 2 * L) { x = big(bytes.subarray(1, 1 + L)); y = big(bytes.subarray(1 + L)); }
    else if ((bytes[0] === 2 || bytes[0] === 3) && bytes.length === 1 + L) {
      x = big(bytes.subarray(1));
      y = modpow(ecMod(x * x * x - 3n * x + C.b, C.p), (C.p + 1n) / 4n, C.p);   // p ≡ 3 (mod 4)
      if (Number(y & 1n) !== (bytes[0] & 1)) y = C.p - y;
    } else fail(`EC 공개점 형식을 읽을 수 없습니다 (${bytes.length}바이트).`);
    if (!onCurve(C, x, y)) fail(`EC 공개키가 ${curve} 곡선 위의 점이 아닙니다.`);
    return { ec: curve, x, y };
  }
  /** 개인키 스칼라 d → 공개점 */
  function ecFromScalar(curve, d) {
    const C = EC_CURVES[curve], P = ecMulAdd(C, d, [C.gx, C.gy, 1n], 0n, null);
    if (!P) fail("EC 개인키 값이 올바르지 않습니다.");
    return { ec: curve, x: P[0], y: P[1] };
  }
  /** SEC1 ECPrivateKey DER → 공개키. curve는 PKCS#8 바깥에서 받은 곡선(없으면 [0] 파라미터) */
  function ecFromSec1(der, curve) {
    const kids = parseDer(der).children();
    let pubBits = null;
    for (const k of kids.slice(2)) {
      if (k.tag === 0xa0) { const o = oidStr(k.children()[0].body); curve = EC_OID_CURVE[o] || fail(`지원하지 않는 EC 곡선입니다 (OID ${o}).`); }
      if (k.tag === 0xa1) pubBits = k.children()[0].body.subarray(1);
    }
    if (!curve) fail("EC 개인키에 곡선 정보가 없습니다.");
    return pubBits ? ecPoint(curve, pubBits) : ecFromScalar(curve, big(kids[1].body));
  }
  /** ECDSA 확인. sig는 JWS 형식 r‖s */
  async function ecdsaVerify(pub, hash, msg, sig) {
    const C = EC_CURVES[pub.ec], L = C.len;
    if (sig.length !== 2 * L) return false;
    const r = big(sig.subarray(0, L)), s = big(sig.subarray(L));
    if (r < 1n || r >= C.n || s < 1n || s >= C.n) return false;
    const h = await digest(hash, msg), nBits = C.n.toString(2).length;
    let e = big(h);
    if (h.length * 8 > nBits) e >>= BigInt(h.length * 8 - nBits);
    const w = ecInv(s, C.n), u1 = ecMod(e * w, C.n), u2 = r * w % C.n;
    const R = ecMulAdd(C, u1, [C.gx, C.gy, 1n], u2, [pub.x, pub.y, 1n]);
    return !!R && R[0] % C.n === r;
  }
  const JWS_HASH = { 256: "SHA-256", 384: "SHA-384", 512: "SHA-512" };
  const DIGEST_INFO = { "SHA-256": "3031300d060960864801650304020105000420", "SHA-384": "3041300d060960864801650304020205000430",
    "SHA-512": "3051300d060960864801650304020305000440" };
  const JWS_ALGS = ["HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"];
  /** JWT Compact(헤더.페이로드.서명) → { header, payload, claims(JSON이면), signingInput, sig } */
  function jwsParse(token) {
    const parts = token.replace(/\s+/g, "").split(".");
    if (parts.length !== 3) fail("JWT(JWS) 형식(점으로 구분된 3부분)이 아닙니다.");
    let header;
    try { header = JSON.parse(utf8dec(b64url(parts[0]))); } catch (e) { fail("JWT 헤더(JSON)를 읽을 수 없습니다."); }
    if (!header || typeof header !== "object") fail("JWT 헤더가 JSON 객체가 아닙니다.");
    const payload = b64url(parts[1]);
    let claims = null;
    try { claims = JSON.parse(utf8dec(payload)); } catch (e) { /* JSON이 아닌 페이로드 */ }
    return { header, payload, claims, signingInput: utf8(parts[0] + "." + parts[1]), sig: b64url(parts[2]) };
  }
  /** 공개키 → { n, e } · { ec, x, y } · { oct: 바이트 }. PEM 공개키(SPKI·PKCS#1), 인증서, JWK(JSON), 개인키(PEM·PFX)를 받는다 */
  async function loadPublicKey(text, passphrase = "") {
    const t = text.trim();
    if (t.startsWith("{")) {
      let j;
      try { j = JSON.parse(t); } catch (e) { fail("JWK(JSON)를 읽을 수 없습니다."); }
      if (j.keys && j.keys.length) j = j.keys[0];
      if (j.kty === "RSA" && j.n && j.e) return { n: big(b64url(j.n)), e: big(b64url(j.e)) };
      if (j.kty === "oct" && j.k) return { oct: b64url(j.k) };
      if (j.kty === "EC" && EC_CURVES[j.crv] && j.x && j.y) {
        const C = EC_CURVES[j.crv], x = big(b64url(j.x)), y = big(b64url(j.y));
        if (!onCurve(C, x, y)) fail(`JWK의 EC 좌표가 ${j.crv} 곡선 위의 점이 아닙니다.`);
        return { ec: j.crv, x, y };
      }
      fail(`지원하지 않는 JWK입니다 (kty ${j.kty}${j.crv ? ", crv " + j.crv : ""}). RSA, EC(P-256·P-384·P-521), oct만 지원합니다.`);
    }
    const { label, der } = pemToDer(t);
    const rsaPub = (seq) => { const [n, e] = seq.map((x) => big(x.body)); return { n, e }; };
    const spki = (node) => {
      const [alg, bits] = node.children();
      const algP = alg.children(), oid = oidStr(algP[0].body);
      if (oid === OID.ecPublicKey) {
        const cOid = algP[1] && algP[1].tag === 0x06 ? oidStr(algP[1].body) : "";
        return ecPoint(EC_OID_CURVE[cOid] || fail(`지원하지 않는 EC 곡선입니다 (OID ${cOid || "명시 파라미터"}).`), bits.body.subarray(1));
      }
      if (oid !== OID.rsa) fail(`RSA·EC 공개키가 아닙니다 (알고리즘 OID ${oid}). EdDSA 서명 확인은 지원하지 않습니다.`);
      return rsaPub(parseDer(bits.body.subarray(1)).children());
    };
    if (label === "PUBLIC KEY") return spki(parseDer(der));
    if (label === "RSA PUBLIC KEY") return rsaPub(parseDer(der).children());
    if (label === "CERTIFICATE") {
      const tbs = parseDer(der).children()[0].children();
      return spki(tbs[tbs[0].tag === 0xa0 ? 6 : 5]);
    }
    if (!label) {   // 라벨 없는 DER: 인증서 → SPKI → 개인키 순으로 시도
      try { const tbs = parseDer(der).children()[0].children(); return spki(tbs[tbs[0].tag === 0xa0 ? 6 : 5]); } catch (e) { /* 다음 */ }
      try { return spki(parseDer(der)); } catch (e) { /* 다음 */ }
    }
    const k = await loadAnyPrivateKey(t, passphrase);
    return k.ec ? k : { n: k.n, e: k.e };
  }
  async function rsaVerify(pub, alg, msg, sig) {
    const modBits = pub.n.toString(2).length, k = Math.ceil(modBits / 8);
    if (sig.length !== k) return false;
    const s = big(sig);
    if (s >= pub.n) return false;
    const m = modpow(s, pub.e, pub.n), hash = JWS_HASH[alg.slice(2)], mHash = await digest(hash, msg);
    if (alg[0] === "R") {   // RSASSA-PKCS1-v1_5
      const T = concat(fromHex(DIGEST_INFO[hash]), mHash);
      if (k < T.length + 11) return false;
      return ctEq(toBytes(m, k), concat(Uint8Array.of(0, 1), u8(k - T.length - 3).fill(255), Uint8Array.of(0), T));
    }
    // RSASSA-PSS (MGF1 같은 해시, 솔트 길이 = 해시 길이)
    const emBits = modBits - 1, emLen = Math.ceil(emBits / 8), hLen = mHash.length, sLen = hLen;
    if (m >> BigInt(8 * emLen) !== 0n || emLen < hLen + sLen + 2) return false;
    const em = toBytes(m, emLen);
    if (em[emLen - 1] !== 0xbc) return false;
    const maskedDB = em.subarray(0, emLen - hLen - 1), H = em.subarray(emLen - hLen - 1, emLen - 1);
    const zeroBits = 8 * emLen - emBits, topMask = 0xff >> zeroBits;
    if (maskedDB[0] & ~topMask & 0xff) return false;
    const db = xor(maskedDB, await mgf1(H, maskedDB.length, hash));
    db[0] &= topMask;
    const ps = emLen - hLen - sLen - 2;
    for (let i = 0; i < ps; i++) if (db[i] !== 0) return false;
    if (db[ps] !== 1) return false;
    const salt = db.subarray(db.length - sLen);
    return ctEq(await digest(hash, concat(u8(8), mHash, salt)), H);
  }
  /** 서명 확인. opts: { key (HS 비밀키 바이트), pub (loadPublicKey 결과) }. 실패하면 DecryptError */
  async function jwsVerify(j, opts = {}) {
    const alg = String(j.header.alg || "");
    if (alg === "none") fail("alg가 none인 서명 없는 토큰입니다. 누구나 만들 수 있으므로 내용을 믿으면 안 됩니다.");
    if (!JWS_ALGS.includes(alg)) fail(`${alg} 서명 확인은 지원하지 않습니다 (지원: ${JWS_ALGS.join(", ")}). 내용은 확인하지 않은 상태로 표시합니다.`);
    if (alg.startsWith("HS")) {
      const key = opts.key || (opts.pub && opts.pub.oct);
      if (!key) fail(`${alg} 서명을 확인하려면 비밀키가 필요합니다.`);
      if (!ctEq(hmacJs(JWS_HASH[alg.slice(2)], key, j.signingInput), j.sig)) fail(`${alg} 서명이 맞지 않습니다. 비밀키가 다르거나 토큰이 변조됐습니다.`);
      return true;
    }
    if (alg.startsWith("ES")) {
      if (!opts.pub || !opts.pub.ec) fail(`${alg} 서명을 확인하려면 EC 공개키(PEM·인증서·JWK)가 필요합니다.`);
      if (opts.pub.ec !== ES_CURVE[alg]) fail(`${alg}에는 ${ES_CURVE[alg]} 곡선 키가 필요한데, 받은 키는 ${opts.pub.ec}입니다.`);
      if (!(await ecdsaVerify(opts.pub, JWS_HASH[alg.slice(2)], j.signingInput, j.sig))) fail(`${alg} 서명이 맞지 않습니다. 공개키가 다르거나 토큰이 변조됐습니다.`);
      return true;
    }
    if (!opts.pub || !opts.pub.n) fail(`${alg} 서명을 확인하려면 RSA 공개키(PEM·인증서·JWK)가 필요합니다.`);
    if (!(await rsaVerify(opts.pub, alg, j.signingInput, j.sig))) fail(`${alg} 서명이 맞지 않습니다. 공개키가 다르거나 토큰이 변조됐습니다.`);
    return true;
  }

  // ============================================================ 데이터 배치 (IV·태그가 암호문에 붙어 있는 경우)
  const TAG_POSITIONS = ["end", "after-iv"];
  const isAead = (alg, mode) => alg === "chacha20-poly1305" || alg === "xchacha20-poly1305" || (alg in BLOCK_CIPHERS && (mode === "gcm" || mode === "ccm"));
  /** 암호문 앞에 붙은 IV의 기본 길이 (iv-prefix auto) */
  const naturalIvLen = (alg, mode) => (alg === "chacha20" ? 12 : derivedIvLen(alg, mode));
  /** data = [솔트][IV][태그(after-iv)] 본문 [태그(end)] → { salt, iv, tag, body }. tagLen=0이면 tag는 null */
  function splitLayout(data, { saltLen = 0, ivLen = 0, tagLen = 0, tagPos = "end" } = {}) {
    const need = saltLen + ivLen + tagLen;
    if (data.length < need) fail(`암호문(${data.length}바이트)이 앞뒤에서 떼어낼 길이(솔트 ${saltLen} + IV ${ivLen} + 태그 ${tagLen})보다 짧습니다.`);
    const salt = data.slice(0, saltLen), iv = data.slice(saltLen, saltLen + ivLen);
    let rest = data.subarray(saltLen + ivLen), tag = null;
    if (tagLen) {
      if (tagPos === "after-iv") { tag = rest.slice(0, tagLen); rest = rest.subarray(tagLen); }
      else { tag = rest.slice(rest.length - tagLen); rest = rest.subarray(0, rest.length - tagLen); }
    }
    return { salt, iv, tag, body: rest };
  }

  // ============================================================ 설정 자동 탐색 (CLI auto와 같은 규칙)
  const AUTO_HEAD = 1024, AUTO_AEAD_MAX = 1 << 20, AUTO_MIN_SCORE = 60;
  const MAGIC = [[[0x1f, 0x8b], "gzip"], [[0x50, 0x4b, 3, 4], "zip"], [[0x25, 0x50, 0x44, 0x46], "pdf"], [[0x89, 0x50, 0x4e, 0x47], "png"], [[0xff, 0xd8, 0xff], "jpeg"]];
  const AUTO_KDFS = [["evp", "md5", 1], ["evp", "sha256", 1], ["evp", "sha1", 1], ["pbkdf2", "sha256", 10000],
    ["pbkdf2", "sha1", 10000], ["pbkdf2", "sha512", 10000], ["pbkdf2", "sha256", 1000], ["pbkdf2", "sha1", 1000]];
  const AUTO_PW_KEYS = [["aes", 32], ["aes", 16], ["aes", 24], ["aria", 32], ["aria", 16], ["aria", 24], ["camellia", 32],
    ["camellia", 16], ["camellia", 24], ["seed", 16], ["sm4", 16], ["3des", 24], ["des", 8],
    ["blowfish", 16], ["idea", 16], ["chacha20", 32], ["chacha20-poly1305", 32], ["rc4", 16]];

  /** 출력 가능한 ASCII·올바른 UTF-8 다바이트 문자가 차지하는 비율 (0~1) */
  function textScore(p) {
    if (!p.length) return 0;
    let i = 0, good = 0;
    const n = p.length;
    while (i < n) {
      const c = p[i];
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) { good++; i++; continue; }
      const k = c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
      let ok = k && i + k <= n;
      for (let j = i + 1; ok && j < i + k; j++) if (p[j] < 0x80 || p[j] > 0xbf) ok = false;
      if (ok) { good += k; i += k; } else i++;
    }
    return good / n;
  }
  /** 패딩 이름 추정: 평문 끝 바이트 모양으로 (없으면 null) */
  function guessPadding(p, bs) {
    const n = p[p.length - 1], L = p.length;
    if (n === 0) { let i = L; while (i > 0 && p[i - 1] === 0) i--; return i > 0 && p[i - 1] === 0x80 && L - i < bs ? ["iso7816", i - 1] : ["zero", i]; }
    if (n === 0x80) return ["iso7816", L - 1];
    if (n >= 1 && n <= bs && n <= L) {
      let zeros = true;
      for (let i = L - n; i < L - 1; i++) if (p[i] !== 0) zeros = false;
      return [zeros ? "x923" : "iso10126", L - n];
    }
    return null;
  }
  /** CBC 복호화가 성공했는데 첫 블록만 깨져 있으면(IV만 틀린 전형적 모양) 경고 문구, 아니면 빈 문자열 */
  function cbcIvWarning(alg, mode, plain) {
    if (mode !== "cbc" || !(alg in BLOCK_CIPHERS)) return "";
    const bs = BLOCK_CIPHERS[alg].bs;
    if (plain.length < bs + 8) return "";
    return textScore(plain.subarray(bs)) >= 0.9 && textScore(plain.subarray(0, bs)) < 0.75 ? "첫 블록만 깨지고 둘째 블록부터는 읽힙니다. 키는 맞고 IV가 틀린 것 같습니다 (IV 값·위치·인코딩을 확인하세요)." : "";
  }
  /** CBC·ECB 패딩 오류일 때 패딩 없이 다시 풀어 원인을 좁힌다. 판단 근거가 없으면 빈 문자열 */
  function diagnosePadding(alg, key, iv, body, opts = {}) {
    const mode = opts.mode || "cbc";
    if (!(alg in BLOCK_CIPHERS) || !["cbc", "ecb"].includes(mode)) return "";
    let raw;
    try { raw = symDecrypt(alg, key, iv, body, { ...opts, padding: "none" }); } catch (e) { return ""; }
    const bs = BLOCK_CIPHERS[alg].bs;
    if (!raw.length) return "";
    const g = guessPadding(raw, bs), core = g ? raw.subarray(0, g[1]) : raw;
    if (core.length && textScore(core) >= 0.9) {
      return g ? `패딩을 빼고 보면 평문이 읽힙니다. 패딩 방식이 '${g[0]}'인 것 같습니다.` : "패딩을 빼고 보면 평문이 읽힙니다. 패딩이 없는 데이터('none')인 것 같습니다.";
    }
    if (mode === "cbc" && raw.length > bs) {
      const rest = raw.subarray(bs, g ? Math.max(bs, g[1]) : raw.length);
      if (rest.length >= 8 && textScore(rest) >= 0.9 && textScore(raw.subarray(0, bs)) < 0.75)
        return "첫 블록만 깨지고 둘째 블록부터는 읽힙니다. 키는 맞고 IV가 틀린 것 같습니다 (IV 값·위치·인코딩을 확인하세요).";
    }
    return "패딩 없이 풀어도 읽을 만한 글자가 거의 없습니다. 키가 틀렸거나 알고리즘·모드가 다를 가능성이 큽니다 (평문이 압축·바이너리면 이 판단은 맞지 않을 수 있습니다).";
  }
  function pkcs7Ok(p, bs) {
    if (!p.length) return false;
    const n = p[p.length - 1];
    if (n < 1 || n > bs || n > p.length) return false;
    for (let i = p.length - n; i < p.length; i++) if (p[i] !== n) return false;
    return true;
  }
  function scorePlain(p, { verified = false, padOk = false } = {}) {
    const m = MAGIC.find(([sig]) => sig.every((x, i) => p[i] === x));
    const magic = m ? m[1] : null;
    if (verified) return { score: 100, magic };
    let s = Math.round(textScore(p) * 80);
    if (magic) s = Math.max(s, 85);
    if (padOk) s += 15;
    return { score: Math.min(s, 99), magic };
  }
  function autoEval(alg, key, iv, body, mode, tag, aad) {
    try {
      if (isAead(alg, mode) || mode === "kw") {
        if (body.length > AUTO_AEAD_MAX) return null;
        const p = symDecrypt(alg, key, iv, body, { mode, tag, aad, tagLen: 16 });
        return { ...scorePlain(p, { verified: true }), verified: true, padding: null, plain: p, text: textScore(p) };
      }
      if (alg in BLOCK_CIPHERS && (mode === "ecb" || mode === "cbc")) {
        const bs = BLOCK_CIPHERS[alg].bs;
        if (!body.length || body.length % bs) return null;
        const headN = Math.min(body.length, AUTO_HEAD - (AUTO_HEAD % bs));
        let head = symDecrypt(alg, key, iv, body.subarray(0, headN), { mode, padding: "none" });
        const tail = headN === body.length ? head.subarray(head.length - bs)
          : symDecrypt(alg, key, body.subarray(body.length - 2 * bs, body.length - bs), body.subarray(body.length - bs), { mode, padding: "none" });
        const padOk = pkcs7Ok(tail, bs);
        if (padOk && headN === body.length) head = head.subarray(0, head.length - tail[tail.length - 1]);
        return { ...scorePlain(head, { padOk }), verified: false, padding: padOk ? "pkcs7" : "none", plain: head, text: textScore(head) };
      }
      const p = symDecrypt(alg, key, iv, body.subarray(0, AUTO_HEAD), { mode });
      return { ...scorePlain(p), verified: false, padding: null, plain: p, text: textScore(p) };
    } catch (e) {
      if (e instanceof DecryptError) return null;
      throw e;
    }
  }
  function autoIvLens(alg, mode) {
    if (alg in STREAM_CIPHERS) return { chacha20: [12, 8, 16], "chacha20-poly1305": [12], "xchacha20-poly1305": [24], rc4: [0] }[alg];
    if (mode === "ecb" || mode === "kw") return [0];
    if (mode === "gcm") return [12, 16];
    if (mode === "ccm") return [12];
    return [BLOCK_CIPHERS[alg].bs];
  }
  function autoKeyPlans(key, givenIv, algs) {
    const plans = [];
    for (const alg of algs) {
      let modes;
      if (alg in BLOCK_CIPHERS) {
        const c = BLOCK_CIPHERS[alg];
        if (!c.keys.includes(key.length)) continue;
        modes = ["cbc", "ecb", "ctr", "cfb", "ofb", "cfb8", ...(c.bs === 16 ? ["gcm", "ccm", "kw"] : [])];
      } else if (alg === "rc4") {
        if (key.length < 1 || key.length > 256) continue;
        modes = [null];
      } else {
        if (key.length !== 32) continue;
        modes = [null];
      }
      for (const mode of modes) {
        const lens = autoIvLens(alg, mode);
        if (lens.length === 1 && lens[0] === 0) { plans.push([alg, mode, "none", 0, "end"]); continue; }
        if (givenIv) plans.push([alg, mode, "given", givenIv.length, "end"]);
        for (const n of lens) {
          for (const pos of isAead(alg, mode || "") ? TAG_POSITIONS : ["end"]) plans.push([alg, mode, "prefix", n, pos]);
          plans.push([alg, mode, "zero", n, "end"]);
          if (key.length === n) plans.push([alg, mode, "key", n, "end"]);
        }
      }
    }
    return plans;
  }
  /**
   * 설정을 모를 때 조합을 시도해 그럴듯한 결과를 점수순으로 반환.
   * datas: [[인코딩 라벨, Uint8Array]], opts: { keys: [[라벨, Uint8Array]] 또는 password: Uint8Array, iv, aad, salt, algs, extraIter }
   * 반환: { found, tried }
   */
  async function autoSearch(datas, opts = {}) {
    const algs = opts.algs && opts.algs.length ? opts.algs : [...Object.keys(BLOCK_CIPHERS), ...Object.keys(STREAM_CIPHERS)];
    const iv = opts.iv && opts.iv.length ? opts.iv : null, aad = opts.aad || u8(0);
    const found = [];
    let tried = 0, step = 0, cancelled = false, last = Date.now();
    const keyPlans = opts.keys ? opts.keys.map(([, key]) => autoKeyPlans(key, iv, algs)) : null;
    const combos = [...AUTO_KDFS, ...(opts.extraIter ? ["sha256", "sha1", "sha512"].map((h) => ["pbkdf2", h, opts.extraIter]) : [])];
    const pwModes = (alg) => (alg in STREAM_CIPHERS ? [null] : ["cbc", "ecb", "ctr", "cfb", "ofb", "cfb8", ...(BLOCK_CIPHERS[alg].bs === 16 ? ["gcm"] : [])]);
    const total = datas.length * (keyPlans ? keyPlans.reduce((a, p) => a + p.length, 0)
      : combos.length * AUTO_PW_KEYS.filter(([alg]) => algs.includes(alg)).reduce((a, [alg]) => a + pwModes(alg).length, 0));
    // 화면이 멈추지 않게 30ms마다 한 번 양보하면서 진행률을 알리고 중단 요청을 확인
    const tick = async () => {
      step++;
      if (Date.now() - last < 30) return false;
      last = Date.now();
      if (opts.onProgress) opts.onProgress(step, total);
      await new Promise((r) => setTimeout(r, 0));
      return !!(opts.signal && opts.signal.aborted);
    };
    search:
    for (const [dLabel, data] of datas) {
      if (opts.keys) {
        for (const [ki, [kLabel, key]] of opts.keys.entries()) {
          for (const [alg, mode, src, n, pos] of keyPlans[ki]) {
            if (await tick()) { cancelled = true; break search; }
            const mode_ = mode || "cbc";
            let theIv, tag = null, body = data;
            if (src === "prefix") {
              if (data.length < n + (pos === "after-iv" ? 16 : 0)) continue;
              const s = splitLayout(data, { ivLen: n, tagLen: pos === "after-iv" ? 16 : 0, tagPos: pos });
              if (!s.body.length) continue;
              theIv = s.iv; tag = s.tag; body = s.body;
            } else theIv = { none: u8(0), given: iv, zero: u8(n), key }[src];
            tried++;
            const r = autoEval(alg, key, theIv, body, mode_, tag, aad);
            if (r) found.push({ ...r, kind: "key", alg, mode, ivSrc: src, ivLen: n, tagPos: pos, keyEnc: kLabel, keyLen: key.length, dataEnc: dLabel, iv: theIv, order: found.length });
          }
        }
      } else {
        const { salt: hdrSalt, body } = splitSalted(data);
        const s = hdrSalt || opts.salt || u8(0);
        for (const [kdf, h, it] of combos) {
          const material = await kdfDerive(opts.password, s, 56, kdf, h, it);
          for (const [alg, klen] of AUTO_PW_KEYS) {
            if (!algs.includes(alg)) continue;
            for (const mode of pwModes(alg)) {
              if (await tick()) { cancelled = true; break search; }
              const mode_ = mode || "cbc", key = material.slice(0, klen);
              const theIv = iv || material.slice(klen, klen + derivedIvLen(alg, mode_));
              tried++;
              const r = autoEval(alg, key, theIv, body, mode_, null, aad);
              if (r) found.push({ ...r, kind: "password", alg, mode, kdf, hash: h, iter: it, keyLen: klen, dataEnc: dLabel, ivSrc: iv ? "given" : "kdf",
                key, iv: theIv, salt: s, saltSrc: hdrSalt ? "Salted__ 헤더" : opts.salt && opts.salt.length ? "직접 입력" : "없음", order: found.length });
            }
          }
        }
      }
    }
    const good = found.filter((r) => r.verified || r.score >= AUTO_MIN_SCORE);
    good.sort((a, b) => b.score - a.score || a.order - b.order);
    if (opts.onProgress && !cancelled) opts.onProgress(total, total);
    return { found: good, tried, cancelled, total };
  }
  /** 후보 설정을 사람이 읽는 한 줄로 */
  function autoDescribe(r) {
    const alg = r.alg + (["aes", "aria", "camellia"].includes(r.alg) ? `-${r.keyLen * 8}` : "");
    const parts = [alg.toUpperCase() + (r.mode ? ` ${r.mode.toUpperCase()}` : "")];
    if (r.padding) parts.push("패딩 " + (r.padding === "pkcs7" ? "PKCS#7" : "없음"));
    if (r.ivSrc === "prefix") {
      parts.push(`IV: 암호문 앞 ${r.ivLen}바이트`);
      if (isAead(r.alg, r.mode || "")) parts.push(r.tagPos === "after-iv" ? "태그: IV 바로 뒤" : "태그: 끝");
    } else if (r.ivSrc !== "none") {
      parts.push({ given: "IV: 입력값", zero: `IV: 0으로 채운 ${r.ivLen}바이트`, key: "IV: 키와 같은 값", kdf: "IV: KDF 유도" }[r.ivSrc]);
    }
    parts.push(r.kind === "key" ? `키: ${r.keyEnc}` : `KDF: ${r.kdf}/${r.hash}/${r.iter}회 · 솔트: ${r.saltSrc}`);
    parts.push(`암호문: ${r.dataEnc}`);
    return parts.join(" · ");
  }
  /** 같은 결과를 얻는 CLI 명령 (키·비밀번호·암호문 값은 넣지 않음) */
  function autoCommand(r) {
    const cmd = [r.kind === "key" ? "sym" : "password", "-a", r.alg];
    if (r.mode) cmd.push("-m", r.mode);
    if (r.padding && r.padding !== "pkcs7") cmd.push("-p", r.padding);
    const kh = r.kind === "key" && r.keyEnc.match(/^(\w+)\((\w+)\)(?:\[:(\d+)\])?$/);
    if (kh) cmd.push("--key-enc", kh[2], "--key-hash", kh[1], ...(kh[3] ? ["--key-hash-len", kh[3]] : []));
    else if (r.kind === "key") cmd.push("--key-enc", r.keyEnc);
    else cmd.push("--kdf", r.kdf, "--hash", r.hash, "--iter", String(r.iter), "--key-len", String(r.keyLen));
    if (r.dataEnc !== "binary") cmd.push("--data-enc", r.dataEnc);
    if (r.ivSrc === "prefix") { cmd.push("--iv-prefix", String(r.ivLen)); if (r.tagPos === "after-iv") cmd.push("--tag-pos", "after-iv"); }
    else if (r.ivSrc === "zero") cmd.push("-i", "00".repeat(r.ivLen));
    else if (r.ivSrc === "key") cmd.push("-i", "<키와 같은 값>");
    else if (r.ivSrc === "given") cmd.push("-i", "<입력한 IV>");
    return "decrypt.py " + cmd.join(" ");
  }
  /** auto 인코딩이면 가능한 해석을 모두 [라벨, 바이트]로 */
  function variants(raw, enc, encs, name) {
    if (enc !== "auto") return [[enc, decode(raw, enc, name)]];
    const out = [];
    for (const e of encs) {
      let v;
      try { v = decode(raw, e, name); } catch (err) { continue; }
      if (v.length && out.every(([, x]) => !ctEq(x, v))) out.push([e, v]);
    }
    if (!out.length) fail(`${name} 값을 ${encs.join("/")} 어느 것으로도 해석할 수 없습니다.`);
    return out;
  }

  return {
    DecryptError, BLOCK_CIPHERS, STREAM_CIPHERS, MODES, PADDINGS, RSA_PADDINGS: ["oaep-sha1", "oaep-sha256", "oaep-sha384", "oaep-sha512", "pkcs1v15"],
    decode, toHex, toB64, fromHex, fromB64, utf8, utf8dec,
    symDecrypt, diagnosePadding, cbcIvWarning, loadPrivateKey, rsaDecrypt,
    passwordDecrypt, splitSalted, derivedIvLen, KDFS, KDF_HASHES, DEFAULT_KEY_LEN,
    TAG_POSITIONS, isAead, naturalIvLen, splitLayout, autoSearch, autoDescribe, autoCommand, textScore, variants,
    KEY_HASHES, hashKey, keyHashVariants, HMAC_SCOPES, hmacVerify, hmacLen, detectFormat, decompress, hexdump,
    fernetDecrypt, jweDecrypt, jweHeader, b64url, JWE_ALGS, JWE_ENCS, jwsParse, jwsVerify, loadPublicKey, JWS_ALGS,
    _internal: { AES, ARIA, SEED, SM4, CAMELLIA, DES, BLOWFISH, IDEA, hchacha, poly1305, md5, sha1, sha256, sha512, hmacJs, pbkdf2, evpBytesToKey, scrypt },
  };
});
