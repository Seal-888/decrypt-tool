#!/usr/bin/env python3
"""
decrypt-tool CLI: IV + 암호문 + 키로 복호화하는 도구.

명령
  sym     대칭키 복호화 (AES, ARIA, SEED, SM4, Camellia, 3DES, DES, Blowfish, IDEA,
          ChaCha20, ChaCha20-Poly1305, XChaCha20-Poly1305, RC4)
  rsa     RSA 개인키로 암호문을 직접 복호화
  hybrid  RSA 개인키로 암호화된 대칭키를 먼저 풀고, 그 키 + IV로 암호문 복호화
  password  비밀번호 + 솔트로 키(와 IV)를 유도해 복호화
            OpenSSL enc / CryptoJS 의 "Salted__" 형식은 솔트를 자동으로 읽습니다.
            KDF: EVP_BytesToKey(MD5/SHA), PBKDF2, scrypt
  fernet  Fernet 토큰 복호화 (Python cryptography.fernet)
  jwe     JWE 토큰 복호화 (RSA-OAEP / dir / AES Key Wrap + AES-GCM / AES-CBC-HMAC)
  jwt     JWT(JWS) 헤더·클레임 보기와 서명 확인 (HS·RS·PS 256/384/512)
  auto    설정을 모를 때 알고리즘·모드·IV 위치·인코딩·KDF 조합을 시도해 후보를 점수순으로 제시
  list    지원 알고리즘·모드 목록

값 입력 규칙
  - 값 앞에 @를 붙이면 파일에서 읽습니다.  예) --data @cipher.b64
  - '-'를 주면 표준입력에서 읽습니다.       예) --data -
  - --key를 생략하면 화면에 보이지 않는 프롬프트로 입력받습니다 (셸 히스토리에 키가 남지 않게).

라이선스: MIT
"""
from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import warnings
    warnings.filterwarnings("ignore", category=DeprecationWarning)
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.decrepit.ciphers import algorithms as old_algs
except ImportError:  # pragma: no cover
    sys.exit("cryptography 44 이상이 필요합니다:  pip install -U cryptography")

from aria import ARIA

__version__ = "1.1.0"


class DecryptError(Exception):
    """사용자에게 그대로 보여줄 오류."""


# ================================================================ 알고리즘 정의
# name: (블록 크기, 허용 키 길이(바이트), 설명)
BLOCK_CIPHERS = {
    "aes":      (16, (16, 24, 32), "AES-128/192/256"),
    "aria":     (16, (16, 24, 32), "ARIA-128/192/256 (KS X 1213)"),
    "seed":     (16, (16,),        "SEED-128 (KISA)"),
    "sm4":      (16, (16,),        "SM4 (GB/T 32907)"),
    "camellia": (16, (16, 24, 32), "Camellia-128/192/256"),
    "3des":     (8,  (16, 24),     "Triple DES (2-key / 3-key)"),
    "des":      (8,  (8,),         "DES (취약, 레거시 호환용)"),
    "blowfish": (8,  tuple(range(4, 57)), "Blowfish (4~56바이트 키)"),
    "idea":     (8,  (16,),        "IDEA"),
}
STREAM_CIPHERS = {
    "chacha20":           "ChaCha20 (32바이트 키, 8/12/16바이트 nonce)",
    "chacha20-poly1305":  "ChaCha20-Poly1305 AEAD (RFC 8439)",
    "xchacha20-poly1305": "XChaCha20-Poly1305 AEAD (24바이트 nonce)",
    "rc4":                "RC4 (취약, IV 없음)",
}
MODES = {
    "ecb":  "IV 없음, 블록 단위 (패턴 노출, 비권장)",
    "cbc":  "IV = 블록 크기",
    "cfb":  "CFB (전체 블록 세그먼트, CFB128/CFB64)",
    "cfb8": "CFB8 (1바이트 세그먼트)",
    "ofb":  "OFB",
    "ctr":  "CTR (IV = 초기 카운터 블록, 블록 전체 big-endian 증가)",
    "gcm":  "GCM AEAD (128비트 블록 알고리즘 전용, 태그 검증)",
    "ccm":  "CCM AEAD (128비트 블록 전용, nonce 7~13바이트)",
    "kw":   "Key Wrap RFC 3394 (128비트 블록 전용, IV 기본값 A6A6A6A6A6A6A6A6)",
}
PADDINGS = ("pkcs7", "none", "zero", "x923", "iso7816", "iso10126")
ENCODINGS = ("auto", "hex", "base64", "utf8")


def make_block(alg: str, key: bytes):
    """(encrypt_blocks, decrypt_blocks) 함수 쌍. 입력은 블록 크기의 배수."""
    if alg not in BLOCK_CIPHERS:
        raise DecryptError(f"알 수 없는 알고리즘: {alg}")
    bs, sizes, _ = BLOCK_CIPHERS[alg]
    if len(key) not in sizes:
        want = "4~56" if alg == "blowfish" else "/".join(map(str, sizes))
        raise DecryptError(f"{alg.upper()} 키 길이가 {len(key)}바이트입니다. {want}바이트여야 합니다.")
    if alg == "aria":
        a = ARIA(key)
        return a.encrypt_blocks, a.decrypt_blocks
    impl = {
        "aes": lambda: algorithms.AES(key),
        "seed": lambda: old_algs.SEED(key),
        "sm4": lambda: algorithms.SM4(key),
        "camellia": lambda: algorithms.Camellia(key),
        "3des": lambda: old_algs.TripleDES(key),
        "des": lambda: old_algs.TripleDES(key * 3),
        "blowfish": lambda: old_algs.Blowfish(key),
        "idea": lambda: old_algs.IDEA(key),
    }[alg]()
    c = Cipher(impl, modes.ECB())
    return (lambda d: c.encryptor().update(d)), (lambda d: c.decryptor().update(d))


# ================================================================ 운용 모드
def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def unpad(data: bytes, scheme: str, bs: int) -> bytes:
    if scheme == "none" or not data:
        return data
    if scheme == "zero":
        return data.rstrip(b"\x00")
    if scheme == "iso7816":
        i = data.rfind(b"\x80")
        if i < 0 or data[i + 1:].strip(b"\x00"):
            raise DecryptError("ISO 7816-4 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다.")
        return data[:i]
    n = data[-1]
    if n < 1 or n > bs or n > len(data):
        raise DecryptError(f"{scheme.upper()} 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다. (패딩이 없으면 --padding none)")
    body = data[-n:-1]
    if scheme == "pkcs7" and any(b != n for b in body):
        raise DecryptError("PKCS#7 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다. (패딩이 없으면 --padding none)")
    if scheme == "x923" and any(body):
        raise DecryptError("ANSI X9.23 패딩 오류: 키나 IV가 틀렸을 가능성이 큽니다.")
    return data[:-n]


def inc(block: bytes, nbytes: int) -> bytes:
    """뒤쪽 nbytes를 big-endian 정수로 보고 1 증가."""
    head, tail = block[:-nbytes], block[-nbytes:]
    v = (int.from_bytes(tail, "big") + 1) % (1 << (8 * nbytes))
    return head + v.to_bytes(nbytes, "big")


def ctr_stream(enc, start: bytes, n: int, ctr_bytes: int) -> bytes:
    bs = len(start)
    blocks, cb = [], start
    for _ in range((n + bs - 1) // bs):
        blocks.append(cb)
        cb = inc(cb, ctr_bytes)
    return enc(b"".join(blocks))[:n]


def gf_mul(x: int, y: int) -> int:
    R, z, v = 0xE1 << 120, 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z


def ghash(h: int, aad: bytes, ct: bytes) -> bytes:
    def blocks(d):
        d += b"\x00" * (-len(d) % 16)
        return [int.from_bytes(d[i:i + 16], "big") for i in range(0, len(d), 16)]
    y = 0
    for b in blocks(aad) + blocks(ct) + [((len(aad) * 8) << 64) | (len(ct) * 8)]:
        y = gf_mul(y ^ b, h)
    return y.to_bytes(16, "big")


def gcm_decrypt(enc, key_alg, key, iv, data, tag, aad):
    if not iv:
        raise DecryptError("GCM IV(nonce)가 비어 있습니다.")
    if key_alg == "aes" and len(tag) == 16:  # 빠른 경로
        try:
            return AESGCM(key).decrypt(iv, data + tag, aad or None)
        except InvalidTag:
            raise DecryptError("GCM 인증 실패: 키·IV·태그·AAD 중 하나가 맞지 않거나 데이터가 변조됐습니다.")
    h = int.from_bytes(enc(b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01" if len(iv) == 12 else ghash(h, b"", iv)
    expect = xor(enc(j0), ghash(h, aad, data))[:len(tag)]
    if not _ct_eq(expect, tag):
        raise DecryptError("GCM 인증 실패: 키·IV·태그·AAD 중 하나가 맞지 않거나 데이터가 변조됐습니다.")
    return xor(data, ctr_stream(enc, inc(j0, 4), len(data), 4))


def ccm_decrypt(enc, iv, data, tag, aad):
    n, m = len(iv), len(tag)
    if not 7 <= n <= 13:
        raise DecryptError(f"CCM nonce는 7~13바이트여야 합니다 (현재 {n}바이트).")
    if m not in (4, 6, 8, 10, 12, 14, 16):
        raise DecryptError(f"CCM 태그 길이는 4~16 사이 짝수여야 합니다 (현재 {m}).")
    q = 15 - n
    a0 = bytes([q - 1]) + iv + b"\x00" * q
    plain = xor(data, ctr_stream(enc, inc(a0, q), len(data), q))
    flags = (0x40 if aad else 0) | (((m - 2) // 2) << 3) | (q - 1)
    b = bytes([flags]) + iv + len(plain).to_bytes(q, "big")
    if aad:
        la = len(aad)
        hdr = la.to_bytes(2, "big") if la < 0xFF00 else b"\xff\xfe" + la.to_bytes(4, "big")
        a = hdr + aad
        b += a + b"\x00" * (-len(a) % 16)
    b += plain + b"\x00" * (-len(plain) % 16)
    mac = b"\x00" * 16
    for i in range(0, len(b), 16):
        mac = enc(xor(mac, b[i:i + 16]))
    if not _ct_eq(xor(mac[:m], enc(a0)[:m]), tag):
        raise DecryptError("CCM 인증 실패: 키·nonce·태그·AAD 중 하나가 맞지 않거나 데이터가 변조됐습니다.")
    return plain


def kw_unwrap(dec, data, iv):
    if len(data) % 8 or len(data) < 24:
        raise DecryptError("Key Wrap 데이터는 24바이트 이상, 8의 배수여야 합니다.")
    n = len(data) // 8 - 1
    a = data[:8]
    r = [data[8 * (i + 1):8 * (i + 2)] for i in range(n)]
    for j in range(5, -1, -1):
        for i in range(n, 0, -1):
            t = (n * j + i).to_bytes(8, "big")
            b = dec(xor(a, t) + r[i - 1])
            a, r[i - 1] = b[:8], b[8:]
    if not _ct_eq(a, iv or bytes.fromhex("A6A6A6A6A6A6A6A6")):
        raise DecryptError("Key Wrap 무결성 검사 실패: KEK가 틀렸거나 데이터가 변조됐습니다.")
    return b"".join(r)


def _ct_eq(a: bytes, b: bytes) -> bool:
    import hmac
    return hmac.compare_digest(a, b)


def block_decrypt(alg, key, iv, data, mode, padding, tag, aad, tag_len):
    bs = BLOCK_CIPHERS[alg][0]
    enc, dec = make_block(alg, key)
    if mode in ("gcm", "ccm", "kw") and bs != 16:
        raise DecryptError(f"{mode.upper()} 모드는 128비트 블록 알고리즘에서만 쓸 수 있습니다.")
    if mode in ("gcm", "ccm"):
        if tag is None:
            if len(data) < tag_len:
                raise DecryptError(f"암호문이 태그 길이({tag_len})보다 짧습니다.")
            data, tag = data[:-tag_len], data[-tag_len:]
        aad = aad or b""
        return gcm_decrypt(enc, alg, key, iv, data, tag, aad) if mode == "gcm" else ccm_decrypt(enc, iv, data, tag, aad)
    if mode == "kw":
        return kw_unwrap(dec, data, iv)
    if mode != "ecb" and len(iv) != bs:
        raise DecryptError(f"{alg.upper()}-{mode.upper()} IV는 {bs}바이트여야 합니다 (현재 {len(iv)}바이트).")

    if mode in ("ecb", "cbc"):
        if len(data) % bs:
            raise DecryptError(f"암호문 길이({len(data)})가 블록 크기 {bs}의 배수가 아닙니다. 인코딩이나 모드를 확인하세요.")
        out = dec(data)
        if mode == "cbc":
            out = xor(out, iv + data[:-bs])
        return unpad(out, padding, bs)
    if mode == "ctr":
        return xor(data, ctr_stream(enc, iv, len(data), bs))
    if mode == "ofb":
        ks, s = [], iv
        for _ in range((len(data) + bs - 1) // bs):
            s = enc(s)
            ks.append(s)
        return xor(data, b"".join(ks))
    if mode == "cfb":
        full = data + b"\x00" * (-len(data) % bs)
        prev = iv + full[:-bs]
        return xor(data, enc(prev))
    if mode == "cfb8":
        out, reg = bytearray(), iv
        for c in data:
            out.append(c ^ enc(reg)[0])
            reg = reg[1:] + bytes([c])
        return bytes(out)
    raise DecryptError(f"지원하지 않는 모드: {mode}")


# ================================================================ 스트림·AEAD
def _rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    import struct
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))

    def qr(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)
    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def stream_decrypt(alg, key, iv, data, tag, aad, counter, tag_len):
    if alg == "rc4":
        if not 1 <= len(key) <= 256:
            raise DecryptError("RC4 키는 1~256바이트여야 합니다.")
        try:
            return Cipher(old_algs.ARC4(key), None).decryptor().update(data)
        except ValueError:  # OpenSSL은 5~32바이트 일부 길이만 받음 → 순수 Python
            s = list(range(256))
            j = 0
            for i in range(256):
                j = (j + s[i] + key[i % len(key)]) & 255
                s[i], s[j] = s[j], s[i]
            out, i, j = bytearray(len(data)), 0, 0
            for n, c in enumerate(data):
                i = (i + 1) & 255
                j = (j + s[i]) & 255
                s[i], s[j] = s[j], s[i]
                out[n] = c ^ s[(s[i] + s[j]) & 255]
            return bytes(out)
    if len(key) != 32:
        raise DecryptError(f"ChaCha20 계열 키는 32바이트여야 합니다 (현재 {len(key)}바이트).")
    if alg == "chacha20":
        if len(iv) == 16:
            nonce = iv
        elif len(iv) == 12:
            nonce = counter.to_bytes(4, "little") + iv
        elif len(iv) == 8:
            nonce = counter.to_bytes(8, "little") + iv
        else:
            raise DecryptError("ChaCha20 nonce는 8, 12, 16바이트 중 하나여야 합니다.")
        return Cipher(algorithms.ChaCha20(key, nonce), None).decryptor().update(data)
    # AEAD
    if tag is None:
        if len(data) < 16:
            raise DecryptError("암호문이 Poly1305 태그(16바이트)보다 짧습니다.")
        data, tag = data[:-16], data[-16:]
    if len(tag) != 16:
        raise DecryptError("Poly1305 태그는 16바이트여야 합니다.")
    if alg == "xchacha20-poly1305":
        if len(iv) != 24:
            raise DecryptError(f"XChaCha20 nonce는 24바이트여야 합니다 (현재 {len(iv)}바이트).")
        key, iv = hchacha20(key, iv[:16]), b"\x00" * 4 + iv[16:]
    elif len(iv) != 12:
        raise DecryptError(f"ChaCha20-Poly1305 nonce는 12바이트여야 합니다 (현재 {len(iv)}바이트).")
    try:
        return ChaCha20Poly1305(key).decrypt(iv, data + tag, aad or None)
    except InvalidTag:
        raise DecryptError("Poly1305 인증 실패: 키·nonce·태그·AAD 중 하나가 맞지 않거나 데이터가 변조됐습니다.")


def sym_decrypt(alg, key, iv, data, *, mode="cbc", padding="pkcs7", tag=None, aad=None,
                tag_len=16, counter=0) -> bytes:
    alg = alg.lower()
    if alg in STREAM_CIPHERS:
        return stream_decrypt(alg, key, iv, data, tag, aad, counter, tag_len)
    return block_decrypt(alg, key, iv, data, mode.lower(), padding, tag, aad, tag_len)


# ================================================================ RSA
RSA_PADDINGS = ("oaep-sha1", "oaep-sha256", "oaep-sha384", "oaep-sha512", "pkcs1v15")


def _der(buf: bytes, pos: int = 0):
    """DER 한 요소 → (tag, 본문 시작, 본문 끝)."""
    if pos + 2 > len(buf):
        raise DecryptError("DER 구조가 올바르지 않습니다.")
    tag, n, off = buf[pos], buf[pos + 1], pos + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[off:off + k], "big")
        off += k
    if off + n > len(buf):
        raise DecryptError("DER 구조가 올바르지 않습니다.")
    return tag, off, off + n


def _der_children(buf: bytes, start: int, end: int):
    out, p = [], start
    while p < end:
        t, s, e = _der(buf, p)
        out.append((t, s, e))
        p = e
    return out


def _oid(b: bytes) -> str:
    parts, v = [b[0] // 40, b[0] % 40], 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


OID_SEED_CBC_SHA1 = "1.2.410.200004.1.15"   # NPKI signPri.key (KISA): PBKDF1-SHA1 + SEED-CBC
OID_PBES2 = "1.2.840.113549.1.5.13"
PBES2_CIPHERS = {"2.16.840.1.101.3.4.1.2": ("aes", 16), "2.16.840.1.101.3.4.1.22": ("aes", 24),
                 "2.16.840.1.101.3.4.1.42": ("aes", 32), "1.2.840.113549.3.7": ("3des", 24),
                 "1.2.410.200004.1.4": ("seed", 16), "1.2.410.200046.1.1.2": ("aria", 16),
                 "1.2.410.200046.1.1.7": ("aria", 24), "1.2.410.200046.1.1.12": ("aria", 32)}
PBES2_PRFS = {"1.2.840.113549.2.7": "sha1", "1.2.840.113549.2.9": "sha256", "1.2.840.113549.2.10": "sha384",
              "1.2.840.113549.2.11": "sha512"}


def decrypt_encrypted_pkcs8(der: bytes, password: bytes) -> bytes:
    """cryptography가 못 읽는 암호화 PKCS#8 → 평문 PKCS#8 DER.
    NPKI 공동·금융인증서 signPri.key(seedCBCWithSHA1)와 PBES2 + SEED/ARIA-CBC를 처리합니다."""
    _, s, e = _der(der)
    alg, data = _der_children(der, s, e)[:2]
    alg_parts = _der_children(der, alg[1], alg[2])
    oid = _oid(der[alg_parts[0][1]:alg_parts[0][2]])
    body = der[data[1]:data[2]]
    if oid == OID_SEED_CBC_SHA1:
        salt_n, iter_n = _der_children(der, alg_parts[1][1], alg_parts[1][2])[:2]
        salt, it = der[salt_n[1]:salt_n[2]], int.from_bytes(der[iter_n[1]:iter_n[2]], "big")
        dk = hashlib.sha1(password + salt).digest()   # PBKDF1-SHA1
        for _ in range(it - 1):
            dk = hashlib.sha1(dk).digest()
        alg_name, key, iv = "seed", dk[:16], hashlib.sha1(dk[16:20]).digest()[:16]
    elif oid == OID_PBES2:
        kdf, enc = _der_children(der, alg_parts[1][1], alg_parts[1][2])[:2]
        kdf_parts = _der_children(der, kdf[1], kdf[2])
        kp = _der_children(der, kdf_parts[1][1], kdf_parts[1][2])
        salt, it = der[kp[0][1]:kp[0][2]], int.from_bytes(der[kp[1][1]:kp[1][2]], "big")
        prf, key_len = "sha1", None
        for t, a, b in kp[2:]:
            if t == 0x02:
                key_len = int.from_bytes(der[a:b], "big")
            elif t == 0x30:
                _, os_, oe = _der_children(der, a, b)[0]
                p_oid = _oid(der[os_:oe])
                if p_oid not in PBES2_PRFS:
                    raise DecryptError(f"지원하지 않는 PRF: {p_oid}")
                prf = PBES2_PRFS[p_oid]
        enc_parts = _der_children(der, enc[1], enc[2])
        e_oid = _oid(der[enc_parts[0][1]:enc_parts[0][2]])
        if e_oid not in PBES2_CIPHERS:
            raise DecryptError(f"지원하지 않는 개인키 암호화 알고리즘: {e_oid}")
        alg_name, klen = PBES2_CIPHERS[e_oid]
        iv = der[enc_parts[1][1]:enc_parts[1][2]]
        key = hashlib.pbkdf2_hmac(prf, password, salt, it, key_len or klen)
    else:
        raise DecryptError(f"지원하지 않는 암호화 개인키 형식입니다 (OID {oid}).")
    try:
        return sym_decrypt(alg_name, key, iv, body, mode="cbc")
    except DecryptError:
        raise DecryptError("개인키 패스프레이즈가 틀렸습니다.")


def _is_pfx(blob: bytes) -> bool:
    """PKCS#12(PFX): SEQUENCE { INTEGER 3, SEQUENCE ... }"""
    try:
        t, st, en = _der(blob)
        kids = _der_children(blob, st, en)
        return t == 0x30 and len(kids) >= 2 and kids[0][0] == 0x02 and blob[kids[0][1]:kids[0][2]] == b"\x03" and kids[1][0] == 0x30
    except DecryptError:
        return False


def load_private_key(blob: bytes, passphrase: bytes | None, any_type: bool = False) -> RSAPrivateKey:
    """any_type=True면 RSA가 아닌 개인키(EC 등)도 돌려준다 (서명 확인용 공개키 추출)"""
    if not blob.lstrip().startswith(b"-----") and not _is_pfx(blob):
        try:   # base64로 붙여넣은 바이너리 키(PFX 등)
            raw = base64.b64decode(b"".join(blob.split()), validate=True)
            if _is_pfx(raw):
                blob = raw
        except (binascii.Error, ValueError):
            pass
    if _is_pfx(blob):
        from cryptography.hazmat.primitives.serialization import pkcs12
        try:
            key, _, _ = pkcs12.load_key_and_certificates(blob, passphrase or b"")
        except ValueError as e:
            raise DecryptError(f"PKCS#12 파일을 열 수 없습니다. 패스프레이즈를 확인하세요. ({e})")
        if key is None:
            raise DecryptError("PKCS#12 파일에서 개인키를 찾지 못했습니다.")
        if not any_type and not isinstance(key, RSAPrivateKey):
            raise DecryptError("RSA 개인키가 아닙니다.")
        return key
    loaders = (serialization.load_pem_private_key, serialization.load_der_private_key)
    last = None
    for loader in loaders:
        try:
            key = loader(blob, password=passphrase)
            break
        except TypeError:
            raise DecryptError("암호로 보호된 개인키입니다. --passphrase를 지정하세요 ('-'면 프롬프트).")
        except Exception as e:  # ValueError, UnsupportedAlgorithm
            last = e
    else:
        der = blob
        m = re.search(rb"-----BEGIN ENCRYPTED PRIVATE KEY-----(.*?)-----END", blob, re.S)
        if m:
            der = base64.b64decode(b"".join(m.group(1).split()))
        try:
            is_epki = der[:1] == b"\x30" and len(_der_children(der, *_der(der)[1:])) == 2
        except DecryptError:
            is_epki = False
        if not is_epki:
            raise DecryptError(f"개인키를 읽을 수 없습니다. PEM/DER 형식과 패스프레이즈를 확인하세요. ({last})")
        if not passphrase:
            raise DecryptError("암호로 보호된 개인키입니다. --passphrase를 지정하세요 ('-'면 프롬프트).")
        plain = decrypt_encrypted_pkcs8(der, passphrase)
        try:
            key = serialization.load_der_private_key(plain, password=None)
        except Exception as e:
            raise DecryptError(f"복호화한 개인키를 읽을 수 없습니다. ({e})")
    if not any_type and not isinstance(key, RSAPrivateKey):
        raise DecryptError("RSA 개인키가 아닙니다.")
    return key


def rsa_decrypt(priv: RSAPrivateKey, data: bytes, scheme: str) -> bytes:
    if scheme == "pkcs1v15":
        pad = asym_padding.PKCS1v15()
    else:
        h = {"oaep-sha1": hashes.SHA1, "oaep-sha256": hashes.SHA256,
             "oaep-sha384": hashes.SHA384, "oaep-sha512": hashes.SHA512}[scheme]()
        pad = asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=h), algorithm=h, label=None)
    try:
        return priv.decrypt(data, pad)
    except ValueError:
        raise DecryptError(f"RSA 복호화 실패({scheme}): 개인키나 패딩 방식(--rsa-padding)이 맞지 않습니다.")


# ================================================================ 비밀번호 기반 (솔트 + KDF)
KDFS = ("evp", "pbkdf2", "scrypt")
KDF_HASHES = ("md5", "sha1", "sha256", "sha384", "sha512")
DEFAULT_KEY_LEN = {"aes": 32, "aria": 32, "camellia": 32, "seed": 16, "sm4": 16, "3des": 24, "des": 8,
                   "blowfish": 16, "idea": 16, "chacha20": 32, "chacha20-poly1305": 32,
                   "xchacha20-poly1305": 32, "rc4": 16}
SALTED = b"Salted__"


def derived_iv_len(alg: str, mode: str) -> int:
    """IV를 직접 주지 않았을 때 KDF 출력에서 떼어낼 IV 길이 (OpenSSL enc 규칙)."""
    if alg in STREAM_CIPHERS:
        return {"chacha20": 16, "chacha20-poly1305": 12, "xchacha20-poly1305": 24, "rc4": 0}[alg]
    if mode in ("ecb", "kw"):
        return 0
    if mode in ("gcm", "ccm"):
        return 12
    return BLOCK_CIPHERS[alg][0]


def split_salted(data: bytes):
    """OpenSSL "Salted__" 헤더가 있으면 (솔트, 본문), 없으면 (None, data)."""
    if data[:8] == SALTED:
        if len(data) < 16:
            raise DecryptError("Salted__ 헤더 뒤에 8바이트 솔트가 없습니다. 데이터가 잘렸는지 확인하세요.")
        return data[8:16], data[16:]
    return None, data


def kdf_derive(password: bytes, salt: bytes, n: int, kdf: str, hash_name: str, iterations: int,
               scrypt_n: int = 16384, scrypt_r: int = 8, scrypt_p: int = 1) -> bytes:
    if iterations < 1:
        raise DecryptError("반복 횟수는 1 이상이어야 합니다.")
    if kdf == "evp":  # OpenSSL EVP_BytesToKey
        out, prev = b"", b""
        while len(out) < n:
            prev = hashlib.new(hash_name, prev + password + salt).digest()
            for _ in range(iterations - 1):
                prev = hashlib.new(hash_name, prev).digest()
            out += prev
        return out[:n]
    if kdf == "pbkdf2":
        return hashlib.pbkdf2_hmac(hash_name, password, salt, iterations, n)
    if kdf == "scrypt":
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        if scrypt_n < 2 or scrypt_n & (scrypt_n - 1):
            raise DecryptError("scrypt N은 2의 거듭제곱이어야 합니다 (예: 16384).")
        return Scrypt(salt=salt, length=n, n=scrypt_n, r=scrypt_r, p=scrypt_p).derive(password)
    raise DecryptError(f"알 수 없는 KDF: {kdf}")


def password_decrypt(alg, password: bytes, data: bytes, *, salt=None, kdf="evp", hash_name=None,
                     iterations=None, key_len=None, iv=None, mode="cbc", padding="pkcs7", tag=None,
                     aad=None, tag_len=16, counter=0, scrypt_n=16384, scrypt_r=8, scrypt_p=1, salt_source=None):
    """비밀번호로 키(와 IV)를 유도해 복호화. (평문, 정보 dict) 반환."""
    alg, mode = alg.lower(), mode.lower()
    if alg not in DEFAULT_KEY_LEN:
        raise DecryptError(f"알 수 없는 알고리즘: {alg}")
    hash_name = hash_name or ("md5" if kdf == "evp" else "sha256")
    iterations = iterations or (1 if kdf == "evp" else 10000)
    header_salt, body = split_salted(data)
    if header_salt is not None:
        if salt and salt != header_salt:
            raise DecryptError(f"입력한 솔트({salt.hex()})와 암호문 헤더의 솔트({header_salt.hex()})가 다릅니다.")
        salt, source = header_salt, "Salted__ 헤더"
    elif salt:
        source = salt_source or "직접 입력"
    else:
        salt, source = b"", "없음 (openssl -nosalt)"
    key_len = key_len or DEFAULT_KEY_LEN[alg]
    iv_len = 0 if iv else derived_iv_len(alg, mode)
    material = kdf_derive(password, salt, key_len + iv_len, kdf, hash_name, iterations, scrypt_n, scrypt_r, scrypt_p)
    key = material[:key_len]
    info = dict(salt=salt, salt_source=source, key=key, iv=iv or material[key_len:], kdf=kdf, hash=hash_name,
                iterations=iterations, iv_source="직접 입력" if iv else "KDF 유도")
    try:
        plain = sym_decrypt(alg, key, info["iv"], body, mode=mode, padding=padding, tag=tag, aad=aad,
                            tag_len=tag_len, counter=counter)
    except DecryptError as e:
        if "패딩" in str(e) or "인증" in str(e):
            raise DecryptError(f"{e}\n    비밀번호, KDF, 해시(OpenSSL 1.1 이상 enc 기본은 sha256, CryptoJS·OpenSSL 1.0은 md5), "
                               "반복 횟수, 키 길이(AES 기본 32바이트)를 확인하세요.")
        raise
    return plain, info


# ================================================================ 데이터 배치 (IV·태그가 암호문에 붙어 있는 경우)
TAG_POSITIONS = ("end", "after-iv")


def is_aead(alg: str, mode: str) -> bool:
    return alg in ("chacha20-poly1305", "xchacha20-poly1305") or (alg in BLOCK_CIPHERS and mode in ("gcm", "ccm"))


def natural_iv_len(alg: str, mode: str) -> int:
    """암호문 앞에 붙은 IV의 기본 길이 (--iv-prefix auto)."""
    if alg == "chacha20":
        return 12  # RFC 8439 nonce. OpenSSL 방식(16바이트)은 숫자로 지정
    return derived_iv_len(alg, mode)


def split_layout(data: bytes, *, salt_len=0, iv_len=0, tag_len=0, tag_pos="end"):
    """data = [솔트][IV][태그(after-iv)] 본문 [태그(end)] 를 나눠 (salt, iv, tag, body). tag_len=0이면 tag는 None."""
    need = salt_len + iv_len + tag_len
    if len(data) < need:
        raise DecryptError(f"암호문({len(data)}바이트)이 앞뒤에서 떼어낼 길이(솔트 {salt_len} + IV {iv_len} + 태그 {tag_len})보다 짧습니다.")
    salt, rest = data[:salt_len], data[salt_len:]
    iv, rest = rest[:iv_len], rest[iv_len:]
    tag = None
    if tag_len:
        if tag_pos == "after-iv":
            tag, rest = rest[:tag_len], rest[tag_len:]
        else:
            tag, rest = rest[len(rest) - tag_len:], rest[:len(rest) - tag_len]
    return salt, iv, tag, rest


# ================================================================ 키 = 해시(문자열) (레거시 키 유도)
KEY_HASHES = ("md5", "sha1", "sha256", "sha384", "sha512")


def key_sizes(alg: str):
    if alg in BLOCK_CIPHERS:
        return BLOCK_CIPHERS[alg][1]
    return tuple(range(1, 257)) if alg == "rc4" else (32,)


def hash_key(alg: str, raw: bytes, hash_name: str, n: int | None = None) -> bytes:
    """키 = HASH(raw)[:n]. n을 안 주면 해시 길이 이하에서 알고리즘이 받는 가장 긴 키 길이.
    예) AES + SHA-256 → 32바이트, AES + SHA-1 → 앞 16바이트, AES + SHA-512 → 앞 32바이트"""
    d = hashlib.new(hash_name, raw).digest()
    if n is None:
        fits = [k for k in key_sizes(alg) if k <= len(d)]
        if not fits:
            raise DecryptError(f"{hash_name} 출력({len(d)}바이트)이 {alg.upper()} 키로 쓰기에 짧습니다.")
        n = max(fits)
    if n > len(d):
        raise DecryptError(f"--key-hash-len {n}이 {hash_name} 출력 길이({len(d)})보다 깁니다.")
    return d[:n]


def key_hash_variants(raw: bytes):
    """자동 탐색용: 문자열 키를 해시해 키로 쓰는 흔한 방식들. (라벨, 바이트)"""
    md5, sha1 = hashlib.md5(raw).digest(), hashlib.sha1(raw).digest()
    s256, s512 = hashlib.sha256(raw).digest(), hashlib.sha512(raw).digest()
    return [("md5(utf8)", md5), ("sha1(utf8)[:16]", sha1[:16]), ("sha256(utf8)", s256),
            ("sha256(utf8)[:16]", s256[:16]), ("sha512(utf8)[:32]", s512[:32])]


# ================================================================ HMAC 검증 (Encrypt-then-MAC)
HMAC_SCOPES = ("all", "iv-ct", "ct")


def hmac_verify(hash_name: str, key: bytes, msg: bytes, mac: bytes) -> None:
    import hmac as _h
    if not mac:
        raise DecryptError("HMAC 값이 비어 있습니다.")
    want = _h.new(key, msg, hash_name).digest()[:len(mac)]
    if not _ct_eq(want, mac):
        raise DecryptError("HMAC 검증 실패: HMAC 키·해시·범위(--hmac-scope)가 맞지 않거나 데이터가 변조됐습니다. 복호화하지 않았습니다.")


# ================================================================ 결과 해석 (형식 감지·압축 해제·hexdump)
def detect_format(p: bytes) -> str:
    """평문이 무엇처럼 보이는지 한 줄 설명."""
    if not p:
        return "빈 데이터"
    for sig, name in ((b"\x1f\x8b", "gzip 압축"), (b"PK\x03\x04", "ZIP (xlsx·docx·jar 포함)"), (b"%PDF", "PDF"),
                      (b"\x89PNG", "PNG 이미지"), (b"\xff\xd8\xff", "JPEG 이미지"), (b"GIF8", "GIF 이미지"),
                      (b"\x30\x82", "DER(ASN.1) 구조 — 키·인증서일 수 있음"), (b"7z\xbc\xaf", "7z 압축")):
        if p.startswith(sig):
            return name
    if len(p) >= 2 and p[0] == 0x78 and p[1] in (0x01, 0x5E, 0x9C, 0xDA) and (p[0] * 256 + p[1]) % 31 == 0:
        return "zlib 압축"
    if text_score(p) >= 0.95:
        s = p.lstrip()
        if s[:1] in (b"{", b"["):
            return "JSON 텍스트"
        if s[:1] == b"<":
            return "XML/HTML 텍스트"
        return "UTF-8 텍스트"
    return "바이너리"


def decompress(p: bytes, kind: str = "auto") -> tuple[bytes, str]:
    """(풀린 데이터, 방식). kind: auto | gzip | zlib | deflate"""
    import zlib
    if kind == "auto":
        f = detect_format(p)
        kind = "gzip" if f.startswith("gzip") else "zlib" if f.startswith("zlib") else None
        if kind is None:
            raise DecryptError("gzip·zlib 압축 데이터가 아닙니다. raw deflate면 --decompress deflate를 쓰세요.")
    wbits = {"gzip": 31, "zlib": 15, "deflate": -15}[kind]
    try:
        return zlib.decompress(p, wbits), kind
    except zlib.error as e:
        raise DecryptError(f"{kind} 압축 해제 실패: {e}")


def hexdump(p: bytes) -> str:
    lines = []
    for i in range(0, len(p), 16):
        chunk = p[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        hx = hx[:23] + " " + hx[23:] if len(chunk) > 8 else hx
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}  {hx:<48}  |{asc}|")
    return "\n".join(lines)


# ================================================================ 토큰 (Fernet · JWE)
def b64url(s: str) -> bytes:
    s = re.sub(r"\s+", "", s)
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (ValueError, binascii.Error):
        raise DecryptError("base64url 값을 해석할 수 없습니다.")


def fernet_decrypt(key: bytes, token: str):
    """Fernet 토큰 → (평문, 생성 시각 UNIX초). key는 32바이트(base64url로 된 44자 키를 디코드한 값)."""
    if len(key) != 32:
        raise DecryptError(f"Fernet 키는 32바이트(base64url 44자)여야 합니다 (현재 {len(key)}바이트).")
    t = b64url(token)
    if len(t) < 73 or t[0] != 0x80:
        raise DecryptError("Fernet 토큰이 아닙니다 (버전 바이트 0x80, 최소 길이 확인).")
    hmac_verify("sha256", key[:16], t[:-32], t[-32:])
    ts = int.from_bytes(t[1:9], "big")
    return sym_decrypt("aes", key[16:], t[9:25], t[25:-32], mode="cbc"), ts


JWE_ALGS = ("RSA-OAEP", "RSA-OAEP-256", "RSA1_5", "dir", "A128KW", "A192KW", "A256KW")
JWE_ENCS = ("A128GCM", "A192GCM", "A256GCM", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512")


def jwe_decrypt(token: str, *, key: bytes | None = None, priv=None):
    """JWE Compact Serialization → (평문, 헤더 dict). RSA 계열은 priv, dir·AxxxKW는 key."""
    import json
    import zlib
    parts = re.sub(r"\s+", "", token).split(".")
    if len(parts) != 5:
        raise DecryptError("JWE Compact 형식(점으로 구분된 5부분)이 아닙니다. 3부분이면 JWS(서명)라 복호화 대상이 아닙니다.")
    try:
        header = json.loads(b64url(parts[0]))
    except ValueError:
        raise DecryptError("JWE 헤더(JSON)를 읽을 수 없습니다.")
    alg, enc = header.get("alg"), header.get("enc")
    if alg not in JWE_ALGS:
        raise DecryptError(f"지원하지 않는 JWE alg: {alg} (지원: {', '.join(JWE_ALGS)})")
    if enc not in JWE_ENCS:
        raise DecryptError(f"지원하지 않는 JWE enc: {enc} (지원: {', '.join(JWE_ENCS)})")
    ek, iv, ct, tag = (b64url(p) for p in parts[1:])
    if alg.startswith("RSA"):
        if priv is None:
            raise DecryptError(f"alg {alg}는 RSA 개인키가 필요합니다.")
        cek = rsa_decrypt(priv, ek, {"RSA-OAEP": "oaep-sha1", "RSA-OAEP-256": "oaep-sha256", "RSA1_5": "pkcs1v15"}[alg])
    else:
        if key is None:
            raise DecryptError(f"alg {alg}는 대칭키가 필요합니다.")
        if alg == "dir":
            cek = key
        else:
            want = int(alg[1:4]) // 8
            if len(key) != want:
                raise DecryptError(f"{alg} 키는 {want}바이트여야 합니다 (현재 {len(key)}바이트).")
            cek = sym_decrypt("aes", key, b"", ek, mode="kw")
    aad = parts[0].encode("ascii")
    if enc.endswith("GCM"):
        if len(cek) != int(enc[1:4]) // 8:
            raise DecryptError(f"{enc} 콘텐츠 키(CEK)는 {int(enc[1:4]) // 8}바이트여야 합니다 (현재 {len(cek)}).")
        plain = sym_decrypt("aes", cek, iv, ct, mode="gcm", tag=tag, aad=aad)
    else:
        n = int(enc[1:4]) // 8
        if len(cek) != 2 * n:
            raise DecryptError(f"{enc} 콘텐츠 키(CEK)는 {2 * n}바이트여야 합니다 (현재 {len(cek)}).")
        if len(tag) != n:
            raise DecryptError(f"{enc} 인증 태그는 {n}바이트여야 합니다 (현재 {len(tag)}).")
        al = (len(aad) * 8).to_bytes(8, "big")
        hmac_verify("sha" + enc[-3:], cek[:n], aad + iv + ct + al, tag)
        plain = sym_decrypt("aes", cek[n:], iv, ct, mode="cbc")
    if header.get("zip") == "DEF":
        plain = zlib.decompress(plain, -15)
    return plain, header


# ================================================================ 설정 자동 탐색
AUTO_HEAD = 1024           # 점수 계산에 쓰는 암호문 앞부분 (AEAD·KW는 태그 검증을 위해 전체 사용)
AUTO_AEAD_MAX = 1 << 20     # 이보다 긴 데이터는 AEAD 후보를 건너뜀
AUTO_MIN_SCORE = 60
MAGIC = ((b"\x1f\x8b", "gzip"), (b"PK\x03\x04", "zip"), (b"%PDF", "pdf"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"))
AUTO_KDFS = (("evp", "md5", 1), ("evp", "sha256", 1), ("evp", "sha1", 1), ("pbkdf2", "sha256", 10000),
             ("pbkdf2", "sha1", 10000), ("pbkdf2", "sha512", 10000), ("pbkdf2", "sha256", 1000), ("pbkdf2", "sha1", 1000))
AUTO_PW_KEYS = (("aes", 32), ("aes", 16), ("aes", 24), ("aria", 32), ("aria", 16), ("aria", 24), ("camellia", 32),
                ("camellia", 16), ("camellia", 24), ("seed", 16), ("sm4", 16), ("3des", 24), ("des", 8),
                ("blowfish", 16), ("idea", 16), ("chacha20", 32), ("chacha20-poly1305", 32), ("rc4", 16))


JWS_ALGS = ("HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")
ES_CURVES = {"ES256": "secp256r1", "ES384": "secp384r1", "ES512": "secp521r1"}
JWK_CURVES = {"P-256": "SECP256R1", "P-384": "SECP384R1", "P-521": "SECP521R1"}


def jws_parse(token: str):
    """JWT Compact → (header, payload, signing_input, sig)"""
    import json
    parts = re.sub(r"\s+", "", token).split(".")
    if len(parts) != 3:
        raise DecryptError("JWT(JWS) 형식(점으로 구분된 3부분)이 아닙니다.")
    try:
        header = json.loads(b64url(parts[0]))
    except (ValueError, UnicodeDecodeError):
        raise DecryptError("JWT 헤더(JSON)를 읽을 수 없습니다.")
    if not isinstance(header, dict):
        raise DecryptError("JWT 헤더가 JSON 객체가 아닙니다.")
    return header, b64url(parts[1]), (parts[0] + "." + parts[1]).encode(), b64url(parts[2])


def load_public_key(blob: bytes, passphrase: bytes | None = None):
    """RSA·EC 공개키 객체 또는 ('oct', 바이트). PEM 공개키·인증서·JWK·개인키(PEM·DER·PFX)"""
    import json
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    t = blob.strip()
    if t.startswith(b"{"):
        try:
            j = json.loads(t)
        except ValueError:
            raise DecryptError("JWK(JSON)를 읽을 수 없습니다.")
        if j.get("keys"):
            j = j["keys"][0]
        if j.get("kty") == "RSA" and j.get("n") and j.get("e"):
            return rsa.RSAPublicNumbers(int.from_bytes(b64url(j["e"]), "big"), int.from_bytes(b64url(j["n"]), "big")).public_key()
        if j.get("kty") == "oct" and j.get("k"):
            return ("oct", b64url(j["k"]))
        if j.get("kty") == "EC" and j.get("crv") in JWK_CURVES and j.get("x") and j.get("y"):
            try:
                return ec.EllipticCurvePublicNumbers(int.from_bytes(b64url(j["x"]), "big"), int.from_bytes(b64url(j["y"]), "big"),
                                                     getattr(ec, JWK_CURVES[j["crv"]])()).public_key()
            except ValueError:
                raise DecryptError("JWK의 EC 좌표가 곡선 위의 점이 아닙니다.")
        raise DecryptError(f"지원하지 않는 JWK입니다 (kty {j.get('kty')}, crv {j.get('crv')}). RSA, EC(P-256·P-384·P-521), oct만 지원합니다.")
    pub = None
    for fn in (serialization.load_pem_public_key, serialization.load_der_public_key,
               lambda b: x509.load_pem_x509_certificate(b).public_key(), lambda b: x509.load_der_x509_certificate(b).public_key()):
        try:
            pub = fn(t)
            break
        except Exception:  # noqa: BLE001  (형식이 다르면 다음 로더)
            continue
    if pub is None:
        pub = load_private_key(blob, passphrase, any_type=True).public_key()
    if not isinstance(pub, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        raise DecryptError("RSA·EC 공개키가 아닙니다. EdDSA 서명 확인은 지원하지 않습니다.")
    return pub


def jws_verify(header, signing_input: bytes, sig: bytes, *, key: bytes | None = None, pub=None) -> None:
    import hmac as _h
    from cryptography.exceptions import InvalidSignature
    alg = str(header.get("alg", ""))
    if alg == "none":
        raise DecryptError("alg가 none인 서명 없는 토큰입니다. 누구나 만들 수 있으므로 내용을 믿으면 안 됩니다.")
    if alg not in JWS_ALGS:
        raise DecryptError(f"{alg} 서명 확인은 지원하지 않습니다 (지원: {', '.join(JWS_ALGS)}).")
    h = {"256": hashes.SHA256(), "384": hashes.SHA384(), "512": hashes.SHA512()}[alg[2:]]
    if alg.startswith("HS"):
        if key is None and isinstance(pub, tuple):
            key = pub[1]
        if key is None:
            raise DecryptError(f"{alg} 서명을 확인하려면 비밀키가 필요합니다.")
        if not _h.compare_digest(_h.new(key, signing_input, "sha" + alg[2:]).digest(), sig):
            raise DecryptError(f"{alg} 서명이 맞지 않습니다. 비밀키가 다르거나 토큰이 변조됐습니다.")
        return
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if alg.startswith("ES"):
        if not isinstance(pub, ec.EllipticCurvePublicKey):
            raise DecryptError(f"{alg} 서명을 확인하려면 EC 공개키(PEM·인증서·JWK)가 필요합니다.")
        if pub.curve.name != ES_CURVES[alg]:
            raise DecryptError(f"{alg}에는 {ES_CURVES[alg]} 곡선 키가 필요한데, 받은 키는 {pub.curve.name}입니다.")
        n = (pub.curve.key_size + 7) // 8
        if len(sig) != 2 * n:
            raise DecryptError(f"{alg} 서명이 맞지 않습니다. 서명 길이({len(sig)})가 {2 * n}바이트(r‖s)가 아닙니다.")
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
        der = encode_dss_signature(int.from_bytes(sig[:n], "big"), int.from_bytes(sig[n:], "big"))
        try:
            pub.verify(der, signing_input, ec.ECDSA(h))
        except InvalidSignature:
            raise DecryptError(f"{alg} 서명이 맞지 않습니다. 공개키가 다르거나 토큰이 변조됐습니다.")
        return
    if not isinstance(pub, rsa.RSAPublicKey):
        raise DecryptError(f"{alg} 서명을 확인하려면 RSA 공개키(PEM·인증서·JWK)가 필요합니다.")
    pad = asym_padding.PKCS1v15() if alg[0] == "R" else asym_padding.PSS(asym_padding.MGF1(h), h.digest_size)
    try:
        pub.verify(sig, signing_input, pad, h)
    except InvalidSignature:
        raise DecryptError(f"{alg} 서명이 맞지 않습니다. 공개키가 다르거나 토큰이 변조됐습니다.")


def guess_padding(p: bytes, bs: int):
    """평문 끝 바이트 모양으로 패딩 이름 추정 → (이름, 본문 길이) 또는 None"""
    n, L = p[-1], len(p)
    if n == 0:
        i = L
        while i > 0 and p[i - 1] == 0:
            i -= 1
        return ("iso7816", i - 1) if i > 0 and p[i - 1] == 0x80 and L - i < bs else ("zero", i)
    if n == 0x80:
        return ("iso7816", L - 1)
    if 1 <= n <= bs and n <= L:
        return ("x923" if all(b == 0 for b in p[L - n:L - 1]) else "iso10126", L - n)
    return None


def cbc_iv_warning(alg, mode, plain: bytes) -> str:
    """CBC 복호화가 성공했는데 첫 블록만 깨져 있으면(IV만 틀린 전형적 모양) 경고 문구"""
    if mode != "cbc" or alg not in BLOCK_CIPHERS:
        return ""
    bs = BLOCK_CIPHERS[alg][0]
    if len(plain) < bs + 8:
        return ""
    return "첫 블록만 깨지고 둘째 블록부터는 읽힙니다. 키는 맞고 IV가 틀린 것 같습니다 (IV 값·위치·인코딩을 확인하세요)." if text_score(plain[bs:]) >= 0.9 and text_score(plain[:bs]) < 0.75 else ""


def diagnose_padding(alg, key, iv, body, *, mode="cbc", **kw) -> str:
    """CBC·ECB 패딩 오류일 때 패딩 없이 다시 풀어 원인을 좁힌다 (웹과 같은 규칙)"""
    if alg not in BLOCK_CIPHERS or mode not in ("cbc", "ecb"):
        return ""
    try:
        raw = sym_decrypt(alg, key, iv, body, mode=mode, padding="none", **kw)
    except DecryptError:
        return ""
    if not raw:
        return ""
    bs = BLOCK_CIPHERS[alg][0]
    g = guess_padding(raw, bs)
    core = raw[:g[1]] if g else raw
    if core and text_score(core) >= 0.9:
        return (f"패딩을 빼고 보면 평문이 읽힙니다. 패딩 방식이 '{g[0]}'인 것 같습니다." if g
                else "패딩을 빼고 보면 평문이 읽힙니다. 패딩이 없는 데이터('none')인 것 같습니다.")
    if mode == "cbc" and len(raw) > bs:
        rest = raw[bs:max(bs, g[1]) if g else len(raw)]
        if len(rest) >= 8 and text_score(rest) >= 0.9 and text_score(raw[:bs]) < 0.75:
            return "첫 블록만 깨지고 둘째 블록부터는 읽힙니다. 키는 맞고 IV가 틀린 것 같습니다 (IV 값·위치·인코딩을 확인하세요)."
    return ("패딩 없이 풀어도 읽을 만한 글자가 거의 없습니다. 키가 틀렸거나 알고리즘·모드가 다를 가능성이 큽니다"
            " (평문이 압축·바이너리면 이 판단은 맞지 않을 수 있습니다).")


def text_score(p: bytes) -> float:
    """출력 가능한 ASCII·올바른 UTF-8 다바이트 문자가 차지하는 비율 (0~1)."""
    if not p:
        return 0.0
    i = good = 0
    n = len(p)
    while i < n:
        c = p[i]
        if c in (9, 10, 13) or 32 <= c < 127:
            good += 1
            i += 1
            continue
        k = 2 if 0xC2 <= c <= 0xDF else 3 if 0xE0 <= c <= 0xEF else 4 if 0xF0 <= c <= 0xF4 else 0
        if k and i + k <= n and all(0x80 <= p[j] <= 0xBF for j in range(i + 1, i + k)):
            good += k
            i += k
        else:
            i += 1
    return good / n


def pkcs7_ok(p: bytes, bs: int) -> bool:
    if not p:
        return False
    n = p[-1]
    return 1 <= n <= bs and n <= len(p) and p[-n:] == bytes([n]) * n


def score_plain(p: bytes, *, verified=False, pad_ok=False):
    """(점수 0~100, 파일 형식) — 100은 태그·무결성 검증을 통과한 확실한 결과."""
    magic = next((name for m, name in MAGIC if p.startswith(m)), None)
    if verified:
        return 100, magic
    s = round(text_score(p) * 80)
    if magic:
        s = max(s, 85)
    if pad_ok:
        s += 15
    return min(s, 99), magic


def _auto_eval(alg, key, iv, body, mode, tag, aad):
    """후보 하나를 시험. 실패하면 None."""
    try:
        if is_aead(alg, mode) or mode == "kw":
            if len(body) > AUTO_AEAD_MAX:
                return None
            p = sym_decrypt(alg, key, iv, body, mode=mode, tag=tag, aad=aad, tag_len=16)
            s, magic = score_plain(p, verified=True)
            return dict(score=s, verified=True, padding=None, plain=p, magic=magic, text=text_score(p))
        if alg in BLOCK_CIPHERS and mode in ("ecb", "cbc"):
            bs = BLOCK_CIPHERS[alg][0]
            if not body or len(body) % bs:
                return None
            head_n = min(len(body), AUTO_HEAD - AUTO_HEAD % bs)
            head = sym_decrypt(alg, key, iv, body[:head_n], mode=mode, padding="none")
            if head_n == len(body):
                tail = head[-bs:]
            else:
                tail = sym_decrypt(alg, key, body[-2 * bs:-bs], body[-bs:], mode=mode, padding="none")
            pad_ok = pkcs7_ok(tail, bs)
            if pad_ok and head_n == len(body):
                head = head[:-tail[-1]]
            s, magic = score_plain(head, pad_ok=pad_ok)
            return dict(score=s, verified=False, padding="pkcs7" if pad_ok else "none", plain=head, magic=magic,
                        text=text_score(head))
        p = sym_decrypt(alg, key, iv, body[:AUTO_HEAD], mode=mode)
        s, magic = score_plain(p)
        return dict(score=s, verified=False, padding=None, plain=p, magic=magic, text=text_score(p))
    except DecryptError:
        return None


def _auto_iv_lens(alg, mode):
    if alg in STREAM_CIPHERS:
        return {"chacha20": [12, 8, 16], "chacha20-poly1305": [12], "xchacha20-poly1305": [24], "rc4": [0]}[alg]
    if mode in ("ecb", "kw"):
        return [0]
    if mode == "gcm":
        return [12, 16]
    if mode == "ccm":
        return [12]
    return [BLOCK_CIPHERS[alg][0]]


def _auto_key_plans(key: bytes, given_iv: bytes | None, algs):
    """키 하나로 시도할 (alg, mode, iv_src, iv_len, tag_pos) 목록."""
    plans = []
    for alg in algs:
        if alg in BLOCK_CIPHERS:
            bs, sizes, _ = BLOCK_CIPHERS[alg]
            if len(key) not in sizes:
                continue
            modes = ["cbc", "ecb", "ctr", "cfb", "ofb", "cfb8"] + (["gcm", "ccm", "kw"] if bs == 16 else [])
        elif alg == "rc4":
            if not 1 <= len(key) <= 256:
                continue
            modes = [None]
        else:
            if len(key) != 32:
                continue
            modes = [None]
        for mode in modes:
            lens = _auto_iv_lens(alg, mode)
            if lens == [0]:
                plans.append((alg, mode, "none", 0, "end"))
                continue
            if given_iv:
                plans.append((alg, mode, "given", len(given_iv), "end"))
            for n in lens:
                for pos in (TAG_POSITIONS if is_aead(alg, mode or "") else ("end",)):
                    plans.append((alg, mode, "prefix", n, pos))
                plans.append((alg, mode, "zero", n, "end"))
                if len(key) == n:
                    plans.append((alg, mode, "key", n, "end"))
    return plans


def auto_search(datas, *, keys=None, password=None, iv=None, aad=None, salt=None, algs=None, extra_iter=None):
    """설정을 모를 때 조합을 시도해 그럴듯한 결과를 점수순으로 반환.
    datas: [(인코딩 라벨, bytes)], keys: [(인코딩 라벨, bytes)] 또는 password: bytes.
    반환: (결과 목록, 시도한 후보 수)"""
    algs = list(algs or (list(BLOCK_CIPHERS) + list(STREAM_CIPHERS)))
    found, tried = [], 0
    for d_label, data in datas:
        if keys is not None:
            for k_label, key in keys:
                for alg, mode, src, n, pos in _auto_key_plans(key, iv, algs):
                    mode_ = mode or "cbc"
                    try:
                        if src == "prefix":
                            tl = 16 if pos == "after-iv" else 0
                            _, the_iv, tag, body = split_layout(data, iv_len=n, tag_len=tl, tag_pos=pos)
                            if not body:
                                continue
                        else:
                            the_iv = {"none": b"", "given": iv, "zero": b"\x00" * n, "key": key}[src]
                            tag, body = None, data
                    except DecryptError:
                        continue
                    tried += 1
                    r = _auto_eval(alg, key, the_iv, body, mode_, tag, aad)
                    if r:
                        r.update(kind="key", alg=alg, mode=mode, iv_src=src, iv_len=n, tag_pos=pos, key_enc=k_label,
                                 key_len=len(key), data_enc=d_label, iv=the_iv, order=len(found))
                        found.append(r)
        else:
            hdr_salt, body = split_salted(data)
            s = hdr_salt if hdr_salt is not None else (salt or b"")
            combos = list(AUTO_KDFS) + ([("pbkdf2", h, extra_iter) for h in ("sha256", "sha1", "sha512")] if extra_iter else [])
            for kdf, h, it in combos:
                material = kdf_derive(password, s, 56, kdf, h, it)
                for alg, klen in AUTO_PW_KEYS:
                    if alg not in algs:
                        continue
                    modes = ([None] if alg in STREAM_CIPHERS else
                             ["cbc", "ecb", "ctr", "cfb", "ofb", "cfb8"] + (["gcm"] if BLOCK_CIPHERS[alg][0] == 16 else []))
                    for mode in modes:
                        mode_ = mode or "cbc"
                        key = material[:klen]
                        the_iv = iv if iv else material[klen:klen + derived_iv_len(alg, mode_)]
                        tried += 1
                        r = _auto_eval(alg, key, the_iv, body, mode_, None, aad)
                        if r:
                            r.update(kind="password", alg=alg, mode=mode, kdf=kdf, hash=h, iter=it, key_len=klen,
                                     data_enc=d_label, iv_src="given" if iv else "kdf", key=key, iv=the_iv,
                                     salt=s, salt_src="Salted__ 헤더" if hdr_salt is not None else ("직접 입력" if salt else "없음"),
                                     order=len(found))
                            found.append(r)
    good = [r for r in found if r["verified"] or r["score"] >= AUTO_MIN_SCORE]
    good.sort(key=lambda r: (-r["score"], r["order"]))
    return good, tried


def auto_describe(r) -> str:
    """후보의 설정을 사람이 읽는 한 줄로."""
    alg = r["alg"] + (f"-{r['key_len'] * 8}" if r["alg"] in ("aes", "aria", "camellia") else "")
    parts = [alg.upper() + (f" {r['mode'].upper()}" if r["mode"] else "")]
    if r.get("padding"):
        parts.append("패딩 " + ("PKCS#7" if r["padding"] == "pkcs7" else "없음"))
    src = r["iv_src"]
    if src == "prefix":
        parts.append(f"IV: 암호문 앞 {r['iv_len']}바이트")
        if is_aead(r["alg"], r["mode"] or ""):
            parts.append("태그: IV 바로 뒤" if r["tag_pos"] == "after-iv" else "태그: 끝")
    elif src != "none":
        parts.append({"given": "IV: 입력값", "zero": f"IV: 0으로 채운 {r.get('iv_len')}바이트",
                      "key": "IV: 키와 같은 값", "kdf": "IV: KDF 유도"}[src])
    if r["kind"] == "key":
        parts.append(f"키: {r['key_enc']}")
    else:
        parts.append(f"KDF: {r['kdf']}/{r['hash']}/{r['iter']}회 · 솔트: {r['salt_src']}")
    parts.append(f"암호문: {r['data_enc']}")
    return " · ".join(parts)


def auto_command(r) -> str:
    """같은 결과를 얻는 decrypt.py 명령 (키·비밀번호·암호문 값은 넣지 않음)."""
    if r["kind"] == "key":
        cmd = ["sym", "-a", r["alg"]]
    else:
        cmd = ["password", "-a", r["alg"]]
    if r["mode"]:
        cmd += ["-m", r["mode"]]
    if r.get("padding") and r["padding"] != "pkcs7":
        cmd += ["-p", r["padding"]]
    if r["kind"] == "key":
        m = re.match(r"^(\w+)\((\w+)\)(?:\[:(\d+)\])?$", r["key_enc"])
        if m:
            cmd += ["--key-enc", m.group(2), "--key-hash", m.group(1)] + (["--key-hash-len", m.group(3)] if m.group(3) else [])
        else:
            cmd += ["--key-enc", r["key_enc"]]
    else:
        cmd += ["--kdf", r["kdf"], "--hash", r["hash"], "--iter", str(r["iter"]), "--key-len", str(r["key_len"])]
    if r["data_enc"] != "binary":
        cmd += ["--data-enc", r["data_enc"]]
    src = r["iv_src"]
    if src == "prefix":
        cmd += ["--iv-prefix", str(r["iv_len"])]
        if r["tag_pos"] == "after-iv":
            cmd += ["--tag-pos", "after-iv"]
    elif src == "zero":
        cmd += ["-i", "00" * r["iv_len"]]
    elif src == "key":
        cmd += ["-i", "<키와 같은 값>"]
    elif src == "given":
        cmd += ["-i", "<입력한 IV>"]
    return "decrypt.py " + " ".join(cmd)


def preview(p: bytes, width=100) -> str:
    if text_score(p) >= 0.8:
        t = p.decode("utf-8", errors="replace").replace("\r", "\\r").replace("\n", "\\n")
        return t[:width] + ("…" if len(t) > width else "")
    return "hex " + p[:width // 2].hex() + ("…" if len(p) > width // 2 else "")


# ================================================================ 입출력
HEX_RE = re.compile(r"^(0x)?[0-9a-fA-F]+$")


def read_value(raw, *, binary=False):
    if raw is None:
        return None
    if raw == "-":
        return sys.stdin.buffer.read() if binary else sys.stdin.read()
    if raw.startswith("@"):
        path = raw[1:]
        try:
            with open(path, "rb" if binary else "r", **({} if binary else {"encoding": "utf-8"})) as f:
                return f.read()
        except OSError as e:
            raise DecryptError(f"파일을 읽을 수 없습니다: {path} ({e.strerror})")
    return raw


def decode(value, enc: str, name: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if enc == "utf8":
        return value.encode("utf-8")
    compact = re.sub(r"\s+", "", value)
    if enc == "auto":
        enc = "hex" if HEX_RE.match(compact) and len(compact.removeprefix("0x")) % 2 == 0 else "base64"
    try:
        if enc == "hex":
            return bytes.fromhex(compact.removeprefix("0x"))
        b64 = compact.replace("-", "+").replace("_", "/")
        b64 += "=" * (-len(b64) % 4)
        return base64.b64decode(b64, validate=True)
    except (ValueError, binascii.Error):
        raise DecryptError(f"{name} 값을 {enc}(으)로 해석할 수 없습니다. --{name}-enc 옵션을 확인하세요.")


def emit(data: bytes, fmt: str, out_path: str | None) -> None:
    if out_path:
        with open(out_path, "wb") as f:
            f.write(data)
        print(f"[+] {len(data)}바이트를 {out_path}에 저장했습니다.", file=sys.stderr)
        return
    if fmt == "hex":
        print(data.hex())
    elif fmt == "base64":
        print(base64.b64encode(data).decode())
    elif fmt == "hexdump":
        print(hexdump(data))
    else:
        try:
            print(data.decode("utf-8"))
        except UnicodeDecodeError:
            print("[!] UTF-8 텍스트가 아니어서 hex로 출력합니다. (--out-format으로 변경 가능)", file=sys.stderr)
            print(data.hex())


# ================================================================ CLI
def add_sym_args(p: argparse.ArgumentParser, with_key: bool) -> None:
    g = p.add_argument_group("대칭 복호화")
    g.add_argument("-a", "--alg", default="aes", choices=list(BLOCK_CIPHERS) + list(STREAM_CIPHERS),
                   help="알고리즘 (기본 aes)")
    g.add_argument("-m", "--mode", default="cbc", choices=list(MODES), help="블록 암호 모드 (기본 cbc)")
    if with_key:
        g.add_argument("-k", "--key", help="대칭키 (생략 시 프롬프트 입력)")
        g.add_argument("--key-enc", choices=ENCODINGS, default="auto", help="키 인코딩 (기본 auto)")
    g.add_argument("-i", "--iv", help="IV / nonce (ECB·RC4는 불필요)")
    g.add_argument("-d", "--data", required=True, help="암호문 (@파일, - 는 stdin)")
    g.add_argument("-p", "--padding", default="pkcs7", choices=PADDINGS, help="ECB/CBC 패딩 (기본 pkcs7)")
    g.add_argument("--tag", help="GCM/CCM/Poly1305 태그 (암호문 뒤에 붙어 있으면 생략)")
    g.add_argument("--tag-len", type=int, default=16, help="암호문에 붙은 태그 길이 (기본 16)")
    g.add_argument("--aad", help="AEAD 추가 인증 데이터")
    g.add_argument("--counter", type=int, default=0, help="ChaCha20 초기 블록 카운터 (기본 0)")
    for name, default in (("iv", "auto"), ("data", "auto"), ("tag", "auto"), ("aad", "utf8")):
        g.add_argument(f"--{name}-enc", choices=ENCODINGS, default=default, help=f"{name} 인코딩 (기본 {default})")
    g.add_argument("--data-binary", action="store_true", help="@파일 암호문을 원시 바이너리로 읽음")
    if with_key:
        kh = p.add_argument_group("키 = 해시(문자열) (레거시 키 유도)")
        kh.add_argument("--key-hash", choices=KEY_HASHES, help="키 값을 이 해시로 변환해 키로 사용. 예) --key-enc utf8 --key-hash sha256")
        kh.add_argument("--key-hash-len", type=int, metavar="N", help="해시 결과 앞 N바이트만 사용 (기본: 알고리즘이 받는 가장 긴 길이)")
    hm = p.add_argument_group("HMAC 검증 (Encrypt-then-MAC: 암호문 끝에 HMAC이 붙은 형식)")
    hm.add_argument("--hmac-key", help="HMAC 키. 지정하면 복호화 전에 끝의 HMAC을 검증합니다")
    hm.add_argument("--hmac-key-enc", choices=ENCODINGS, default="auto")
    hm.add_argument("--hmac-hash", choices=KEY_HASHES, default="sha256", help="HMAC 해시 (기본 sha256)")
    hm.add_argument("--hmac-len", type=int, metavar="N", help="끝에 붙은 HMAC 길이 (기본: 해시 전체 길이)")
    hm.add_argument("--hmac-scope", choices=HMAC_SCOPES, default="all",
                    help="HMAC 계산 범위: all=HMAC 앞의 입력 전체(기본), iv-ct=IV+암호문, ct=암호문만")
    lay = p.add_argument_group("IV·태그 위치 (암호문에 함께 붙어 있을 때)")
    lay.add_argument("--iv-prefix", metavar="N|auto",
                     help="암호문 앞 N바이트를 IV로 사용. auto는 알고리즘·모드의 기본 길이 (CBC 16, GCM 12, ChaCha20 12 등)")
    lay.add_argument("--tag-pos", choices=TAG_POSITIONS, default="end",
                     help="AEAD 태그 위치: end=암호문 끝(기본), after-iv=IV 바로 뒤 (IV‖태그‖암호문)")


def add_batch_args(p):
    g = p.add_argument_group("일괄 처리 (암호문 여러 건)")
    g.add_argument("--lines", action="store_true", help="입력의 한 줄을 암호문 한 건으로 보고 줄마다 복호화")
    g.add_argument("--csv-column", type=int, metavar="N", help="CSV의 N번째 열(1부터)을 복호화해 그 자리에 평문을 넣어 출력")
    g.add_argument("--iv-column", type=int, metavar="M", help="CSV에서 IV가 들어 있는 열 (--csv-column과 함께)")
    g.add_argument("--delimiter", default=",", help="CSV 구분자 (기본 ,  탭은 '\\t')")
    g.add_argument("--header", action="store_true", help="CSV 첫 행을 머리글로 보고 그대로 출력")


def add_out_args(p):
    p.add_argument("--out-format", choices=("text", "hex", "base64", "hexdump"), default="text", help="출력 형식 (기본 text)")
    p.add_argument("--decompress", nargs="?", const="auto", choices=("auto", "gzip", "zlib", "deflate"),
                   help="복호화 결과의 압축을 풂 (값 없이 쓰면 gzip·zlib 자동 판별)")
    p.add_argument("-o", "--output", help="결과를 파일로 저장 (단건은 원시 바이트, 일괄은 텍스트)")


def add_rsa_args(p, data_name="--data"):
    p.add_argument("--private-key", required=True, help="RSA 개인키 PEM/DER (@파일 권장)")
    p.add_argument("--passphrase", help="개인키 패스프레이즈 ('-'면 프롬프트)")
    p.add_argument("--rsa-padding", choices=RSA_PADDINGS, default="oaep-sha256", help="RSA 패딩 (기본 oaep-sha256)")


def build_parser():
    ap = argparse.ArgumentParser(prog="decrypt.py", description="IV + 암호문 + 키 복호화 도구")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sym", help="대칭키 복호화")
    add_sym_args(s, with_key=True)
    add_batch_args(s)
    add_out_args(s)

    r = sub.add_parser("rsa", help="RSA 개인키로 직접 복호화")
    add_rsa_args(r)
    r.add_argument("-d", "--data", required=True, help="RSA 암호문")
    r.add_argument("--data-enc", choices=ENCODINGS, default="auto")
    r.add_argument("--data-binary", action="store_true")
    add_batch_args(r)
    add_out_args(r)

    h = sub.add_parser("hybrid", help="RSA로 감싼 대칭키를 풀고 복호화")
    add_rsa_args(h)
    h.add_argument("--enc-key", required=True, help="RSA로 암호화된 대칭키")
    h.add_argument("--enc-key-enc", choices=ENCODINGS, default="auto")
    h.add_argument("--show-key", action="store_true", help="복원된 대칭키를 stderr에 hex로 표시")
    add_sym_args(h, with_key=False)
    add_batch_args(h)
    add_out_args(h)

    pw = sub.add_parser("password", help="비밀번호 + 솔트로 복호화 (OpenSSL enc / CryptoJS 호환)")
    g = pw.add_argument_group("비밀번호 / KDF")
    g.add_argument("-P", "--password", help="비밀번호 (생략 시 프롬프트 입력)")
    g.add_argument("--password-enc", choices=ENCODINGS, default="utf8", help="비밀번호 인코딩 (기본 utf8)")
    g.add_argument("--salt", help="솔트 (암호문이 Salted__로 시작하면 생략)")
    g.add_argument("--salt-enc", choices=ENCODINGS, default="auto", help="솔트 인코딩 (기본 auto)")
    g.add_argument("--salt-prefix", type=int, metavar="N", help="암호문 앞 N바이트를 솔트로 사용 (솔트‖IV‖암호문 형식)")
    g.add_argument("--kdf", choices=KDFS, default="evp",
                   help="evp=EVP_BytesToKey(openssl enc 기본·CryptoJS), pbkdf2, scrypt (기본 evp)")
    g.add_argument("--hash", choices=KDF_HASHES, help="KDF 해시 (기본: evp는 md5, 그 외 sha256)")
    g.add_argument("--iter", type=int, help="반복 횟수 (기본: evp 1, pbkdf2 10000 = openssl -pbkdf2 기본값)")
    g.add_argument("--scrypt-n", type=int, default=16384, help="scrypt N (기본 16384)")
    g.add_argument("--scrypt-r", type=int, default=8, help="scrypt r (기본 8)")
    g.add_argument("--scrypt-p", type=int, default=1, help="scrypt p (기본 1)")
    g.add_argument("--key-len", type=int, help="유도할 키 길이(바이트). 기본: AES·ARIA·Camellia·ChaCha 32, 3DES 24, DES 8, 그 외 16")
    g.add_argument("--show-key", action="store_true", help="유도된 키·IV·솔트를 stderr에 표시")
    add_sym_args(pw, with_key=False)
    add_batch_args(pw)
    add_out_args(pw)

    fe = sub.add_parser("fernet", help="Fernet 토큰 복호화 (Python cryptography.fernet 형식, gAAAAA...)")
    fe.add_argument("-k", "--key", help="Fernet 키 (base64url 44자, 생략 시 프롬프트)")
    fe.add_argument("-d", "--data", required=True, help="Fernet 토큰 (@파일, - 는 stdin)")
    fe.add_argument("--ttl", type=int, help="토큰 유효 시간(초). 지나면 오류 (기본: 검사 안 함)")
    add_out_args(fe)

    jw = sub.add_parser("jwe", help="JWE 토큰 복호화 (Compact 형식: 헤더.키.IV.암호문.태그)")
    jw.add_argument("-d", "--data", required=True, help="JWE 토큰 (@파일, - 는 stdin)")
    jw.add_argument("-k", "--key", help="대칭키 (alg가 dir·A128KW·A192KW·A256KW일 때)")
    jw.add_argument("--key-enc", choices=ENCODINGS, default="auto")
    jw.add_argument("--private-key", help="RSA 개인키 (alg가 RSA-OAEP·RSA-OAEP-256·RSA1_5일 때)")
    jw.add_argument("--passphrase", help="개인키 패스프레이즈 ('-'면 프롬프트)")
    jw.add_argument("--show-header", action="store_true", help="JWE 헤더를 stderr에 표시")
    add_out_args(jw)

    jt = sub.add_parser("jwt", help="JWT(JWS) 헤더·클레임 보기와 서명 확인 (HS·RS·PS·ES 256/384/512)")
    jt.add_argument("-d", "--data", required=True, help="JWT 토큰 (@파일, - 는 stdin)")
    jt.add_argument("-k", "--key", help="HS256/384/512 비밀키")
    jt.add_argument("--key-enc", choices=ENCODINGS, default="utf8", help="비밀키 인코딩 (기본 utf8: 문자열 그대로)")
    jt.add_argument("--public-key", help="RS·PS·ES 계열 공개키: PEM 공개키·인증서·JWK, 또는 개인키(PEM·DER·PFX)")
    jt.add_argument("--passphrase", help="개인키·PFX 패스프레이즈 ('-'면 프롬프트)")
    add_out_args(jt)

    au = sub.add_parser("auto", help="설정(알고리즘·모드·IV 위치·인코딩·KDF)을 모를 때 조합을 시도해 후보 제시")
    g = au.add_argument_group("자동 탐색")
    g.add_argument("-k", "--key", help="대칭키 (-k, -P 둘 다 생략하면 키를 프롬프트로 입력)")
    g.add_argument("--key-enc", choices=ENCODINGS, default="auto", help="키 인코딩 (기본 auto = hex·base64·utf8 모두 시도)")
    g.add_argument("-P", "--password", help="키 대신 비밀번호 (OpenSSL·CryptoJS·PBKDF2 방식 시도)")
    g.add_argument("--password-enc", choices=ENCODINGS, default="utf8")
    g.add_argument("--salt", help="솔트 (Salted__ 헤더가 없을 때만)")
    g.add_argument("--salt-enc", choices=ENCODINGS, default="auto")
    g.add_argument("--iter", type=int, help="기본 조합(1000·10000회) 외에 시도할 PBKDF2 반복 횟수")
    g.add_argument("-d", "--data", required=True, help="암호문 (@파일, - 는 stdin)")
    g.add_argument("--data-enc", choices=ENCODINGS, default="auto", help="암호문 인코딩 (기본 auto = hex·base64 모두 시도)")
    g.add_argument("--data-binary", action="store_true")
    g.add_argument("-i", "--iv", help="IV를 알면 지정 (모르면 생략: 암호문 앞부분·0·키와 같은 값을 시도)")
    g.add_argument("--iv-enc", choices=ENCODINGS, default="auto")
    g.add_argument("--aad", help="AEAD 추가 인증 데이터")
    g.add_argument("--aad-enc", choices=ENCODINGS, default="utf8")
    g.add_argument("-a", "--alg", action="append", choices=list(BLOCK_CIPHERS) + list(STREAM_CIPHERS),
                   help="시도할 알고리즘만 지정 (여러 번 사용 가능)")
    g.add_argument("--no-key-hash", action="store_true", help="키를 해시해서 쓰는 방식(MD5·SHA-1·SHA-256·SHA-512(문자열))은 시도하지 않음")
    g.add_argument("--top", type=int, default=5, help="보여줄 후보 수 (기본 5)")
    g.add_argument("-o", "--output", help="1순위 후보의 평문 전체를 파일로 저장")

    sub.add_parser("list", help="지원 알고리즘·모드 목록")
    return ap


def _private_key(args):
    blob = read_value(args.private_key, binary=True)
    if isinstance(blob, str):
        blob = blob.encode()
    pw = None
    if args.passphrase == "-":
        pw = getpass.getpass("개인키 패스프레이즈: ").encode()
    elif args.passphrase:
        pw = read_value(args.passphrase).encode()
    return load_private_key(blob, pw)


def _iv_prefix_len(args) -> int:
    v = getattr(args, "iv_prefix", None)
    if not v:
        return 0
    if v == "auto":
        return natural_iv_len(args.alg, args.mode)
    try:
        n = int(v)
    except ValueError:
        raise DecryptError("--iv-prefix에는 바이트 수나 auto를 지정하세요.")
    if n < 0:
        raise DecryptError("--iv-prefix는 0 이상이어야 합니다.")
    return n


def make_decryptor(args):
    """암호문 한 건을 복호화하는 함수 f(data: bytes, iv: bytes | None) -> bytes.
    키·개인키·비밀번호는 여기서 한 번만 읽습니다 (일괄 처리 때 매 건 묻지 않게)."""
    if args.cmd == "rsa":
        priv = _private_key(args)
        return lambda data, iv=None: rsa_decrypt(priv, data, args.rsa_padding)

    alg, mode = args.alg, args.mode
    base_iv = decode(read_value(args.iv), args.iv_enc, "iv") if args.iv else b""
    tag = decode(read_value(args.tag), args.tag_enc, "tag") if args.tag else None
    aad = decode(read_value(args.aad), args.aad_enc, "aad") if args.aad else None
    iv_len = _iv_prefix_len(args)
    if iv_len and args.iv:
        raise DecryptError("--iv와 --iv-prefix는 함께 쓸 수 없습니다.")
    if iv_len and getattr(args, "iv_column", None):
        raise DecryptError("--iv-column과 --iv-prefix는 함께 쓸 수 없습니다.")
    tag_after = 0
    if args.tag_pos == "after-iv":
        if not is_aead(alg, mode):
            raise DecryptError("--tag-pos after-iv는 GCM·CCM·Poly1305 같은 AEAD에서만 씁니다.")
        if tag is None:
            tag_after = 16 if alg in STREAM_CIPHERS else args.tag_len

    hmac_key = decode(read_value(args.hmac_key), args.hmac_key_enc, "hmac-key") if args.hmac_key else None
    if hmac_key is not None and args.cmd == "password":
        raise DecryptError("--hmac-key는 sym·hybrid에서만 씁니다.")
    hmac_len = args.hmac_len or hashlib.new(args.hmac_hash).digest_size

    def layout(data, iv):
        mac = None
        if hmac_key is not None:
            if len(data) <= hmac_len:
                raise DecryptError(f"암호문이 HMAC 길이({hmac_len})보다 짧습니다.")
            data, mac = data[:-hmac_len], data[-hmac_len:]
        _, piv, ptag, body = split_layout(data, iv_len=iv_len, tag_len=tag_after, tag_pos=args.tag_pos)
        the_iv = piv if iv_len else (iv if iv is not None else base_iv)
        if mac is not None:
            msg = {"all": data, "iv-ct": the_iv + body, "ct": body}[args.hmac_scope]
            hmac_verify(args.hmac_hash, hmac_key, msg, mac)
        return the_iv, (ptag if ptag is not None else tag), body

    if args.cmd == "password":
        raw = read_value(args.password) if args.password is not None else getpass.getpass("비밀번호: ")
        password = decode(raw, args.password_enc, "password")
        salt_given = decode(read_value(args.salt), args.salt_enc, "salt") if args.salt else None
        if args.salt_prefix and salt_given:
            raise DecryptError("--salt와 --salt-prefix는 함께 쓸 수 없습니다.")

        def f(data, iv=None):
            salt, src = salt_given, None
            if args.salt_prefix:
                if data[:8] == SALTED:
                    raise DecryptError("Salted__ 헤더가 있는 암호문에는 --salt-prefix가 필요 없습니다.")
                salt, _, _, data = split_layout(data, salt_len=args.salt_prefix)
                src = "암호문 앞부분"
            hdr = b""
            if data[:8] == SALTED and len(data) >= 16:
                hdr, data = data[:16], data[16:]
            the_iv, the_tag, body = layout(data, iv)
            plain, info = password_decrypt(alg, password, hdr + body, salt=salt, kdf=args.kdf, hash_name=args.hash,
                                           iterations=args.iter, key_len=args.key_len, iv=the_iv or None, mode=mode,
                                           padding=args.padding, tag=the_tag, aad=aad, tag_len=args.tag_len,
                                           counter=args.counter, scrypt_n=args.scrypt_n, scrypt_r=args.scrypt_r,
                                           scrypt_p=args.scrypt_p, salt_source=src)
            f.info = info
            return plain
        f.info = None
        return f

    if args.cmd == "sym":
        raw = read_value(args.key) if args.key else getpass.getpass("대칭키: ")
        key = decode(raw, args.key_enc, "key")
        if args.key_hash:
            key = hash_key(alg, key, args.key_hash, args.key_hash_len)
        elif args.key_hash_len:
            raise DecryptError("--key-hash-len은 --key-hash와 함께 씁니다.")
    else:
        enc_key = decode(read_value(args.enc_key), args.enc_key_enc, "enc-key")
        key = rsa_decrypt(_private_key(args), enc_key, args.rsa_padding)
        if args.show_key:
            print(f"[+] 복원된 대칭키({len(key)}바이트): {key.hex()}", file=sys.stderr)

    def f(data, iv=None):
        the_iv, the_tag, body = layout(data, iv)
        try:
            plain = sym_decrypt(alg, key, the_iv, body, mode=mode, padding=args.padding, tag=the_tag,
                                aad=aad, tag_len=args.tag_len, counter=args.counter)
            warn = cbc_iv_warning(alg, mode, plain)
            if warn and not getattr(args, "csv_column", None):
                print(f"[!] 주의: {warn}", file=sys.stderr)
            return plain
        except DecryptError as e:
            if "패딩 오류" not in str(e):
                raise
            hint = diagnose_padding(alg, key, the_iv, body, mode=mode, counter=args.counter)
            raise DecryptError(f"{e} {hint}".strip()) from None
    return f


def run_token(args) -> bytes:
    token = read_value(args.data).strip()
    if args.cmd == "fernet":
        raw = read_value(args.key) if args.key else getpass.getpass("Fernet 키: ")
        plain, ts = fernet_decrypt(b64url(raw), token)
        import datetime
        import time
        when = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        print(f"[+] 토큰 생성 시각: {when}", file=sys.stderr)
        if args.ttl is not None and time.time() > ts + args.ttl:
            raise DecryptError(f"토큰이 만료됐습니다 (생성 {when}, TTL {args.ttl}초). 내용 확인만 하려면 --ttl을 빼세요.")
        return plain
    priv = _private_key(args) if args.private_key else None
    key = None
    if args.key:
        key = decode(read_value(args.key), args.key_enc, "key")
    elif priv is None:
        hdr = token.split(".")[0]
        try:
            import json
            alg = json.loads(b64url(hdr)).get("alg", "")
        except (ValueError, DecryptError):
            alg = ""
        if not alg.startswith("RSA"):
            key = decode(getpass.getpass("JWE 대칭키: "), args.key_enc, "key")
    plain, header = jwe_decrypt(token, key=key, priv=priv)
    if args.show_header:
        import json
        print(f"[+] 헤더: {json.dumps(header, ensure_ascii=False)}", file=sys.stderr)
    return plain


def run_jwt(args) -> bytes:
    import datetime
    import json
    import time
    header, payload, signing_input, sig = jws_parse(read_value(args.data).strip())
    print(f"[+] 헤더: {json.dumps(header, ensure_ascii=False)}", file=sys.stderr)
    try:
        claims = json.loads(payload)
    except (ValueError, UnicodeDecodeError):
        claims = None
    if isinstance(claims, dict):
        for name, label in (("iat", "발급"), ("nbf", "유효 시작"), ("exp", "만료")):
            v = claims.get(name)
            if isinstance(v, (int, float)):
                when = datetime.datetime.fromtimestamp(v, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                note = " (지남)" if name == "exp" and v < time.time() else ""
                print(f"[+] {label}({name}): {when}{note}", file=sys.stderr)
    key = decode(read_value(args.key), args.key_enc, "key") if args.key else None
    pub = None
    if args.public_key:
        blob = read_value(args.public_key, binary=True)
        pw = None
        if args.passphrase == "-":
            pw = getpass.getpass("패스프레이즈: ").encode()
        elif args.passphrase:
            pw = read_value(args.passphrase).encode()
        pub = load_public_key(blob.encode() if isinstance(blob, str) else blob, pw)
    if key is None and pub is None:
        print("[!] 키를 주지 않아 서명을 확인하지 않았습니다. 내용을 믿기 전에 -k 또는 --public-key로 확인하세요.", file=sys.stderr)
    else:
        jws_verify(header, signing_input, sig, key=key, pub=pub)
        print(f"[+] 서명 확인 성공 ({header.get('alg')})", file=sys.stderr)
    return payload


def postprocess(plain: bytes, args, quiet=False) -> bytes:
    """--decompress 적용. 단건이면 결과 형식을 stderr에 알려줍니다."""
    if args.decompress:
        before = len(plain)
        plain, how = decompress(plain, args.decompress)
        if not quiet:
            print(f"[+] {how} 압축 해제: {before} → {len(plain)}바이트", file=sys.stderr)
    if not quiet:
        fmt = detect_format(plain)
        hint = " (--decompress로 풀 수 있습니다)" if fmt.startswith(("gzip", "zlib")) else ""
        print(f"[i] 결과 형식: {fmt}{hint}", file=sys.stderr)
    return plain


def run(args) -> bytes:
    """단건 복호화."""
    f = make_decryptor(args)
    data = decode(read_value(args.data, binary=args.data_binary), args.data_enc, "data")
    plain = f(data)
    info = getattr(f, "info", None)
    if args.cmd == "password" and args.show_key and info:
        print(f"[+] 솔트({info['salt_source']}): {info['salt'].hex() or '(없음)'}", file=sys.stderr)
        print(f"[+] KDF: {info['kdf']} / {info['hash']} / {info['iterations']}회", file=sys.stderr)
        print(f"[+] 키: {info['key'].hex()}", file=sys.stderr)
        print(f"[+] IV({info['iv_source']}): {info['iv'].hex() or '(없음)'}", file=sys.stderr)
    return plain


def format_line(data: bytes, fmt: str) -> str:
    """일괄 처리 결과 한 건을 한 줄 문자열로. 텍스트가 아니면 'hex:' 접두어를 붙인 hex."""
    if fmt == "hex":
        return data.hex()
    if fmt == "base64":
        return base64.b64encode(data).decode()
    try:
        t = data.decode("utf-8")
    except UnicodeDecodeError:
        return "hex:" + data.hex()
    return t.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")


def run_batch(args) -> int:
    """여러 건 복호화. 실패한 건이 있으면 2를 반환."""
    import csv
    import io
    if args.data_binary:
        raise DecryptError("일괄 처리는 텍스트 입력만 받습니다 (--data-binary 제외).")
    if args.out_format == "hexdump":
        raise DecryptError("일괄 처리에서는 --out-format hexdump를 쓸 수 없습니다 (text·hex·base64).")
    if args.iv_column and not args.csv_column:
        raise DecryptError("--iv-column은 --csv-column과 함께 씁니다.")
    if args.iv_column and args.cmd == "rsa":
        raise DecryptError("RSA에는 IV가 없습니다.")
    text = read_value(args.data)
    f = make_decryptor(args)
    ok = bad = 0
    out = io.StringIO()

    def one(cell, iv_cell, where):
        nonlocal ok, bad
        try:
            iv = decode(iv_cell, args.iv_enc, "iv") if iv_cell is not None else None
            r = format_line(postprocess(f(decode(cell, args.data_enc, "data"), iv), args, quiet=True), args.out_format)
            ok += 1
            return r
        except DecryptError as e:
            bad += 1
            msg = str(e).splitlines()[0]
            print(f"[-] {where}: {msg}", file=sys.stderr)
            return None

    if args.csv_column:
        delim = "\t" if args.delimiter in ("\\t", "tab") else args.delimiter
        rows = list(csv.reader(io.StringIO(text), delimiter=delim))
        w = csv.writer(out, delimiter=delim, lineterminator="\n")
        c, ic = args.csv_column - 1, (args.iv_column - 1) if args.iv_column else None
        for n, row in enumerate(rows, 1):
            if (n == 1 and args.header) or not row or c >= len(row) or not row[c].strip():
                w.writerow(row)
                continue
            if ic is not None and ic >= len(row):
                bad += 1
                print(f"[-] {n}행: IV 열({args.iv_column})이 없습니다.", file=sys.stderr)
                w.writerow(row)
                continue
            r = one(row[c], row[ic] if ic is not None else None, f"{n}행")
            if r is not None:
                row = row[:c] + [r] + row[c + 1:]
            w.writerow(row)
    else:
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                out.write("\n")
                continue
            r = one(line, None, f"{n}행")
            out.write(("#ERROR" if r is None else r) + "\n")

    result = out.getvalue()
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="") as fh:
            fh.write(result)
        print(f"[+] 결과를 {args.output}에 저장했습니다.", file=sys.stderr)
    else:
        sys.stdout.write(result)
    print(f"[+] {ok + bad}건 중 {ok}건 성공" + (f", {bad}건 실패" if bad else ""), file=sys.stderr)
    return 2 if bad else 0


def _variants(raw, enc, encs, name):
    """auto 인코딩이면 가능한 해석을 모두 (라벨, 바이트)로."""
    if enc != "auto":
        return [(enc, decode(raw, enc, name))]
    out = []
    for e in encs:
        try:
            v = decode(raw, e, name)
        except DecryptError:
            continue
        if v and all(v != x for _, x in out):
            out.append((e, v))
    if not out:
        raise DecryptError(f"{name} 값을 {'/'.join(encs)} 어느 것으로도 해석할 수 없습니다.")
    return out


def run_auto(args) -> int:
    if args.key and args.password:
        raise DecryptError("-k(키)와 -P(비밀번호) 중 하나만 지정하세요.")
    if args.data_binary:
        datas = [("binary", read_value(args.data, binary=True))]
    else:
        datas = _variants(read_value(args.data).strip(), args.data_enc, ("hex", "base64"), "data")
    iv = decode(read_value(args.iv), args.iv_enc, "iv") if args.iv else None
    aad = decode(read_value(args.aad), args.aad_enc, "aad") if args.aad else None
    if args.password is not None:
        password = decode(read_value(args.password), args.password_enc, "password")
        salt = decode(read_value(args.salt), args.salt_enc, "salt") if args.salt else None
        found, tried = auto_search(datas, password=password, iv=iv, aad=aad, salt=salt, algs=args.alg, extra_iter=args.iter)
    else:
        raw = read_value(args.key) if args.key else getpass.getpass("대칭키: ")
        keys = _variants(raw, args.key_enc, ("hex", "base64", "utf8"), "key")
        if args.key_enc == "auto" and not args.no_key_hash:
            keys += key_hash_variants(raw.encode("utf-8"))
        found, tried = auto_search(datas, keys=keys, iv=iv, aad=aad, algs=args.alg)
    if not found:
        print(f"[-] 후보 {tried}개를 시도했지만 그럴듯한 결과가 없습니다.", file=sys.stderr)
        print("    키(또는 비밀번호)가 맞는지, 키가 해시로 유도되는 방식인지, 암호문이 잘리지 않았는지 확인하세요.", file=sys.stderr)
        return 1
    print(f"[+] 후보 {tried}개를 시도해 {len(found)}개를 찾았습니다. 상위 {min(args.top, len(found))}개:", file=sys.stderr)
    for i, r in enumerate(found[:args.top], 1):
        why = "인증 태그 검증 성공 (확실)" if r["verified"] and r["mode"] != "kw" else \
              "무결성 검사 통과 (확실)" if r["verified"] else \
              f"텍스트 {round(r['text'] * 100)}%" + (" · 패딩 정상" if r["padding"] == "pkcs7" else "") + \
              (f" · {r['magic']} 형식" if r["magic"] else "")
        print(f"\n#{i}  점수 {r['score']}  ({why})")
        print(f"    {auto_describe(r)}")
        print(f"    미리보기: {preview(r['plain'])}")
        print(f"    명령: {auto_command(r)}")
    if len(found) > 1 and not found[0]["verified"] and found[0]["score"] - found[1]["score"] < 5:
        print("\n[!] 1·2순위 점수 차이가 작습니다. 미리보기를 직접 비교해 보세요.", file=sys.stderr)
    if args.output:
        best = found[0]
        plain = best["plain"]
        if len(plain) < len(datas[0][1]) - 64 and not best["verified"]:
            print("[!] 미리보기용으로 앞부분만 복호화했습니다. 전체는 위 명령으로 복호화하세요.", file=sys.stderr)
        with open(args.output, "wb") as fh:
            fh.write(plain)
        print(f"[+] 1순위 결과 {len(plain)}바이트를 {args.output}에 저장했습니다.", file=sys.stderr)
    return 0


def print_list():
    print("블록 암호 (-a)")
    for k, (bs, _, d) in BLOCK_CIPHERS.items():
        print(f"  {k:<10} {bs * 8:>3}비트 블록  {d}")
    print("\n스트림 / AEAD (-a)")
    for k, d in STREAM_CIPHERS.items():
        print(f"  {k:<20} {d}")
    print("\n블록 모드 (-m)")
    for k, d in MODES.items():
        print(f"  {k:<5} {d}")
    print("\n패딩 (-p):", ", ".join(PADDINGS))
    print("RSA 패딩 (--rsa-padding):", ", ".join(RSA_PADDINGS))
    print("비밀번호 KDF (--kdf):", ", ".join(KDFS), "/ 해시 (--hash):", ", ".join(KDF_HASHES))


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    if args.cmd == "list":
        print_list()
        return 0
    try:
        if args.cmd == "auto":
            return run_auto(args)
        if args.cmd in ("fernet", "jwe"):
            plain = postprocess(run_token(args), args)
        elif args.cmd == "jwt":
            plain = run_jwt(args)
        elif args.lines or args.csv_column:
            return run_batch(args)
        else:
            plain = postprocess(run(args), args)
    except DecryptError as e:
        print(f"[-] {e}", file=sys.stderr)
        return 1
    emit(plain, args.out_format, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
