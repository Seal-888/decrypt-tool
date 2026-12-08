"""
자동 탐색·IV 위치 테스트 케이스 생성 → tests/vectors_auto.json
암호화는 cryptography 네이티브 API로 하고, decrypt.py auto_search의 상위 결과(서명)도 함께 저장해
JS 엔진(autoSearch)이 같은 순위를 내는지 test_web.mjs에서 비교합니다.
실행: python tests/gen_auto_cases.py
"""
import base64
import json
import os
import sys
import warnings

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "cli"))
import decrypt as D  # noqa: E402
from cryptography.hazmat.decrepit.ciphers import algorithms as old  # noqa: E402
from cryptography.hazmat.primitives import padding  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305  # noqa: E402

rnd = __import__("random").Random(20261209)
rb = lambda n: bytes(rnd.getrandbits(8) for _ in range(n))  # noqa: E731
ALG = {"aes": algorithms.AES, "aria": lambda k: None, "seed": old.SEED, "3des": old.TripleDES, "camellia": algorithms.Camellia}


def pad(m, bs):
    p = padding.PKCS7(bs * 8).padder()
    return p.update(m) + p.finalize()


def block_enc(alg, key, mode, iv, m):
    bs = 8 if alg == "3des" else 16
    if alg == "aria":  # cryptography에 ARIA가 없어 순수 Python 구현으로 암호화
        a = D.ARIA(key)
        data, prev, out = pad(m, 16), iv, b""
        for i in range(0, len(data), 16):
            blk = D.xor(data[i:i + 16], prev) if mode == "cbc" else data[i:i + 16]
            c = a.encrypt_blocks(blk)
            out += c
            prev = c
        return out
    md = {"cbc": lambda: modes.CBC(iv), "ecb": lambda: modes.ECB(), "ctr": lambda: modes.CTR(iv)}[mode]()
    e = Cipher(ALG[alg](key), md).encryptor()
    return e.update(pad(m, bs) if mode in ("cbc", "ecb") else m) + e.finalize()


def enc_out(b, enc):
    return b.hex() if enc == "hex" else base64.b64encode(b).decode()


cases = []
TXT = "자동 탐색 테스트 평문입니다. The quick brown fox 0123456789".encode()


def add(name, key_raw, key_enc, data, data_enc, expect, iv=None, plain=TXT):
    cases.append(dict(name=name, kind="key", key=key_raw, keyEnc=key_enc, data=enc_out(data, data_enc), iv=iv,
                      expect=expect, plain=plain.hex()))


k32u = "0123456789abcdef0123456789abcdef"
iv = rb(16)
add("aes256-cbc utf8키 IV앞", k32u, "auto", iv + block_enc("aes", k32u.encode(), "cbc", iv, TXT), "base64",
    dict(alg="aes", mode="cbc", ivSrc="prefix", ivLen=16))
k16 = rb(16)
n = rb(12)
ct = AESGCM(k16).encrypt(n, TXT, None)
add("aes128-gcm nonce‖ct‖tag", k16.hex(), "auto", n + ct, "hex", dict(alg="aes", mode="gcm", ivSrc="prefix", ivLen=12, tagPos="end"))
add("aes128-gcm nonce‖tag‖ct", k16.hex(), "auto", n + ct[-16:] + ct[:-16], "base64",
    dict(alg="aes", mode="gcm", ivSrc="prefix", ivLen=12, tagPos="after-iv"))
add("aria128-cbc 0 IV", k16.hex(), "hex", block_enc("aria", k16, "cbc", b"\0" * 16, TXT), "base64",
    dict(alg="aria", mode="cbc", ivSrc="zero", ivLen=16))
k16b = b"legacy-seed-key!"
add("seed-cbc IV=키", base64.b64encode(k16b).decode(), "auto", block_enc("seed", k16b, "cbc", k16b, TXT), "base64",
    dict(alg="seed", mode="cbc", ivSrc="key", ivLen=16))
k32 = rb(32)
n = rb(12)
add("chacha20-poly1305 nonce앞", k32.hex(), "auto", n + ChaCha20Poly1305(k32).encrypt(n, TXT, None), "base64",
    dict(alg="chacha20-poly1305", ivSrc="prefix", ivLen=12, tagPos="end"))
k24 = rb(24)
iv8 = rb(8)
add("3des-cbc IV 입력", k24.hex(), "auto", block_enc("3des", k24, "cbc", iv8, TXT), "hex",
    dict(alg="3des", mode="cbc", ivSrc="given", ivLen=8), iv=iv8.hex())
iv = rb(16)
add("aes128-ctr IV앞", k16.hex(), "auto", iv + block_enc("aes", k16, "ctr", iv, TXT), "base64",
    dict(alg="aes", mode="ctr", ivSrc="prefix", ivLen=16))
add("camellia256-ecb", k32.hex(), "auto", block_enc("camellia", k32, "ecb", None, TXT), "base64",
    dict(alg="camellia", mode="ecb"))

# 비밀번호: 실제 openssl enc 결과에서 기본 파라미터 케이스
fx = json.load(open(os.path.join(HERE, "fixtures", "openssl_enc.json"), encoding="utf-8"))
for c in fx["cases"]:
    default_iter = c.get("iter") in (None, 1, 10000)
    if c["kdf"] in ("evp", "pbkdf2") and default_iter and c.get("mode", "cbc") == "cbc" and c["alg"] in ("aes", "aria") \
            and not c.get("keyLen") and c["hash"] in ("md5", "sha256"):
        cases.append(dict(name="openssl " + c["name"], kind="password", password=c["password"], data=c["data"],
                          expect=dict(alg=c["alg"], mode="cbc", kdf=c["kdf"], hash=c["hash"]), plain=c["plain"]))

# Python 결과 서명 저장 (상위 5개)
for c in cases:
    datas = D._variants(c["data"].strip(), "auto", ("hex", "base64"), "data")
    if c["kind"] == "key":
        keys = D._variants(c["key"], c["keyEnc"], ("hex", "base64", "utf8"), "key")
        found, tried = D.auto_search(datas, keys=keys, iv=bytes.fromhex(c["iv"]) if c["iv"] else None)
    else:
        found, tried = D.auto_search(datas, password=c["password"].encode())
    c["py"] = dict(tried=tried, top=[[r["alg"], r["mode"], r["iv_src"], r.get("iv_len"), r.get("tag_pos"), r["score"],
                                      r["plain"].hex()] for r in found[:5]])

# IV·태그 위치(layout) 케이스: CLI 옵션 / JS splitLayout 공용
k = rb(16)
n = rb(12)
ct = AESGCM(k).encrypt(n, b"layout test", b"hdr")
layout = [
    dict(name="gcm iv‖ct‖tag", alg="aes", mode="gcm", key=k.hex(), data=(n + ct).hex(), ivPrefix="auto", tagPos="end", aad="hdr", plain=b"layout test".hex()),
    dict(name="gcm iv‖tag‖ct", alg="aes", mode="gcm", key=k.hex(), data=(n + ct[-16:] + ct[:-16]).hex(), ivPrefix="12", tagPos="after-iv", aad="hdr", plain=b"layout test".hex()),
]
iv = rb(16)
layout.append(dict(name="cbc iv‖ct", alg="aes", mode="cbc", key=k.hex(), data=(iv + block_enc("aes", k, "cbc", iv, b"cbc prefix")).hex(),
                   ivPrefix="auto", tagPos="end", aad=None, plain=b"cbc prefix".hex()))

json.dump(dict(auto=cases, layout=layout), open(os.path.join(HERE, "vectors_auto.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(f"auto {len(cases)}개, layout {len(layout)}개 → vectors_auto.json")
