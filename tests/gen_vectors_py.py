"""
테스트 벡터 생성기 (Python cryptography 네이티브 API 사용)
Node(OpenSSL 3)가 기본으로 제공하지 않는 레거시 알고리즘(SEED, Blowfish, IDEA, DES, RC4)과
XChaCha20-Poly1305, 공개 표준 벡터를 담당합니다.
실행: python tests/gen_vectors_py.py → tests/vectors_py.json
"""
import json
import os
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.decrepit.ciphers import algorithms as old

HERE = os.path.dirname(os.path.abspath(__file__))
out = []


def add(name, alg, mode, key, iv, data, plain, **kw):
    v = dict(name=name, alg=alg, mode=mode, padding="pkcs7", key=key.hex(), iv=iv.hex(), data=data.hex(), plain=plain.hex())
    v.update({k: (x.hex() if isinstance(x, bytes) else x) for k, x in kw.items()})
    out.append(v)


def enc(algo, mode, plain, bs, pad):
    if pad:
        p = padding.PKCS7(bs * 8).padder()
        plain = p.update(plain) + p.finalize()
    e = Cipher(algo, mode).encryptor()
    return e.update(plain) + e.finalize()


LEGACY = {
    "seed": (lambda k: old.SEED(k), 16, [16]),
    "blowfish": (lambda k: old.Blowfish(k), 8, [4, 16, 56]),
    "idea": (lambda k: old.IDEA(k), 8, [16]),
    "des": (lambda k: old.TripleDES(k * 3), 8, [8]),
}
for alg, (mk, bs, kls) in LEGACY.items():
    for kl in kls:
        for mname, mfac, pad in (("ecb", lambda iv: modes.ECB(), True), ("cbc", modes.CBC, True),
                                 ("cfb", modes.CFB, False), ("ofb", modes.OFB, False)):
            for ln in (0, 9, 40):
                key, iv, plain = os.urandom(kl), (b"" if mname == "ecb" else os.urandom(bs)), os.urandom(ln)
                if ln == 0 and not pad:
                    continue
                data = enc(mk(key), mfac(iv), plain, bs, pad)
                add(f"{alg}-{kl * 8}-{mname} len{ln}", alg, mname, key, iv, data, plain)

# RC4
for kl in (5, 16):
    key, plain = os.urandom(kl), os.urandom(33)
    data = Cipher(old.ARC4(key), None).encryptor().update(plain)
    add(f"rc4 key{kl}", "rc4", "", key, b"", data, plain)

# 공개 표준 벡터
std = [
    ("RFC 4269 SEED", "seed", "ecb", "00000000000000000000000000000000", "", "5ebac6e0054e166819aff1cc6d346cdb", "000102030405060708090a0b0c0d0e0f"),
    ("RFC 5794 ARIA-128", "aria", "ecb", "000102030405060708090a0b0c0d0e0f", "", "d718fbd6ab644c739da95f3be6451778", "00112233445566778899aabbccddeeff"),
    ("RFC 5794 ARIA-256", "aria", "ecb", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "", "f92bd7c79fb72e2f2b8f80c1972d24fc", "00112233445566778899aabbccddeeff"),
    ("FIPS 197 AES-128", "aes", "ecb", "000102030405060708090a0b0c0d0e0f", "", "69c4e0d86a7b0430d8cdb78070b4c55a", "00112233445566778899aabbccddeeff"),
    ("RFC 3713 Camellia-128", "camellia", "ecb", "0123456789abcdeffedcba9876543210", "", "67673138549669730857065648eabe43", "0123456789abcdeffedcba9876543210"),
    ("GB/T 32907 SM4", "sm4", "ecb", "0123456789abcdeffedcba9876543210", "", "681edf34d206965e86b3e94f536e4246", "0123456789abcdeffedcba9876543210"),
    ("DES classic", "des", "ecb", "133457799bbcdff1", "", "85e813540f0ab405", "0123456789abcdef"),
]
for name, alg, mode, key, iv, data, plain in std:
    out.append(dict(name=name, alg=alg, mode=mode, padding="none", key=key, iv=iv, data=data, plain=plain))

# XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03 A.3.1)
out.append(dict(
    name="draft-xchacha A.3.1", alg="xchacha20-poly1305", mode="",
    key="808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    iv="404142434445464748494a4b4c4d4e4f5051525354555657",
    aad="50515253c0c1c2c3c4c5c6c7",
    plain=("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
           "sunscreen would be it.").encode().hex(),
    data=("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39"
          "ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
          "21f9664c97637da9768812f615c68b13b52e"),
    tag="c0875924c1c7987947deafd8780acf49",
))

json.dump({"sym": out}, open(os.path.join(HERE, "vectors_py.json"), "w"), indent=1)
print(f"sym {len(out)}개 생성")
