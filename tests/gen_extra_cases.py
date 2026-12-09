"""
추가 기능 테스트 케이스 → tests/vectors_extra.json
기준 구현: Python cryptography (Fernet은 cryptography.fernet, JWE는 RFC 7516/7518 절차를 cryptography 기본 연산으로 조립)
- Fernet, JWE(dir·AES-KW·RSA-OAEP·RSA1_5 × GCM·CBC-HMAC, zip=DEF)
- HMAC 검증(Encrypt-then-MAC), 키 = 해시(문자열), 압축 해제·형식 감지·hexdump
- NPKI signPri.key 형식(seedCBCWithSHA1)과 PBES2 + SEED-CBC 개인키
  ※ NPKI는 공개된 KISA 규격(PBKDF1-SHA1, IV = SHA1(dk[16:20])[:16])대로 만든 표본입니다. 실제 인증서 파일로 만든 것은 아닙니다.
실행: python tests/gen_extra_cases.py
"""
import base64
import gzip
import hashlib
import hmac
import json
import os
import sys
import warnings
import zlib

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "cli"))
import decrypt as D  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402
from cryptography.hazmat.decrepit.ciphers import algorithms as old  # noqa: E402
from cryptography.hazmat.primitives import hashes, padding, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding as ap, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.keywrap import aes_key_wrap  # noqa: E402

rnd = __import__("random").Random(77)
rb = lambda n: bytes(rnd.getrandbits(8) for _ in range(n))  # noqa: E731
u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()  # noqa: E731
MSG = "추가 기능 테스트 평문 {\"ok\": true} 0123456789".encode()


def cbc_enc(alg_cls, key, iv, m, bs=128):
    p = padding.PKCS7(bs).padder()
    e = Cipher(alg_cls(key), modes.CBC(iv)).encryptor()
    return e.update(p.update(m) + p.finalize()) + e.finalize()


out = {}

# ---------------- Fernet
fk = Fernet.generate_key()
out["fernet"] = [dict(name="fernet basic", key=fk.decode(), token=Fernet(fk).encrypt_at_time(MSG, 1700000000).decode(),
                      ts=1700000000, plain=MSG.hex()),
                 dict(name="fernet empty", key=fk.decode(), token=Fernet(fk).encrypt_at_time(b"", 1800000000).decode(),
                      ts=1800000000, plain="")]

# ---------------- JWE
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
pub = priv.public_key()


def jwe(alg, enc, plain, *, key=None, zipdef=False):
    hdr = {"alg": alg, "enc": enc}
    if zipdef:
        hdr["zip"] = "DEF"
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        plain = c.compress(plain) + c.flush()
    h64 = u(json.dumps(hdr, separators=(",", ":")).encode())
    n = int(enc[1:4]) // 8
    cek = rb(n if enc.endswith("GCM") else 2 * n)
    if alg == "dir":
        cek = key
        ek = b""
    elif alg.endswith("KW"):
        ek = aes_key_wrap(key, cek)
    else:
        pad = {"RSA-OAEP": ap.OAEP(ap.MGF1(hashes.SHA1()), hashes.SHA1(), None),
               "RSA-OAEP-256": ap.OAEP(ap.MGF1(hashes.SHA256()), hashes.SHA256(), None), "RSA1_5": ap.PKCS1v15()}[alg]
        ek = pub.encrypt(cek, pad)
    aad = h64.encode()
    if enc.endswith("GCM"):
        iv = rb(12)
        ctt = AESGCM(cek).encrypt(iv, plain, aad)
        ct, tag = ctt[:-16], ctt[-16:]
    else:
        iv = rb(16)
        ct = cbc_enc(algorithms.AES, cek[n:], iv, plain)
        tag = hmac.new(cek[:n], aad + iv + ct + (len(aad) * 8).to_bytes(8, "big"), "sha" + enc[-3:]).digest()[:n]
    return ".".join([h64, u(ek), u(iv), u(ct), u(tag)])


k32, k16, k24 = rb(32), rb(16), rb(24)
out["jwe"] = [
    dict(name="dir A256GCM", token=jwe("dir", "A256GCM", MSG, key=k32), key=k32.hex(), plain=MSG.hex()),
    dict(name="dir A128CBC-HS256", token=jwe("dir", "A128CBC-HS256", MSG, key=k32), key=k32.hex(), plain=MSG.hex()),
    dict(name="A128KW A128CBC-HS256", token=jwe("A128KW", "A128CBC-HS256", MSG, key=k16), key=k16.hex(), plain=MSG.hex()),
    dict(name="A192KW A192GCM", token=jwe("A192KW", "A192GCM", MSG, key=k24), key=k24.hex(), plain=MSG.hex()),
    dict(name="A256KW A256GCM zip", token=jwe("A256KW", "A256GCM", MSG * 5, key=k32, zipdef=True), key=k32.hex(), plain=(MSG * 5).hex()),
    dict(name="RSA-OAEP-256 A256GCM", token=jwe("RSA-OAEP-256", "A256GCM", MSG), rsa=True, plain=MSG.hex()),
    dict(name="RSA-OAEP A192CBC-HS384", token=jwe("RSA-OAEP", "A192CBC-HS384", MSG), rsa=True, plain=MSG.hex()),
    dict(name="RSA1_5 A256CBC-HS512", token=jwe("RSA1_5", "A256CBC-HS512", MSG), rsa=True, plain=MSG.hex()),
]
bad = out["jwe"][0]["token"].split(".")
bad[3] = u(bytes([b64 ^ 1 if i == 0 else b64 for i, b64 in enumerate(D.b64url(bad[3]))]))
out["jweTampered"] = dict(token=".".join(bad), key=k32.hex())
out["rsaPem"] = pem

# ---------------- HMAC (Encrypt-then-MAC)
ek, mk, iv = rb(16), rb(32), rb(16)
ct = cbc_enc(algorithms.AES, ek, iv, MSG)
out["hmac"] = [
    dict(name="iv|ct|hmac(iv|ct) sha256", key=ek.hex(), hmacKey=mk.hex(), hash="sha256", scope="all", ivPrefix=16,
         data=(iv + ct + hmac.new(mk, iv + ct, "sha256").digest()).hex(), plain=MSG.hex()),
    dict(name="ct|hmac(ct) sha512/16, IV 별도", key=ek.hex(), hmacKey=mk.hex(), hash="sha512", scope="ct", iv=iv.hex(), macLen=16,
         data=(ct + hmac.new(mk, ct, "sha512").digest()[:16]).hex(), plain=MSG.hex()),
    dict(name="ct|hmac(iv|ct) sha1, IV 별도", key=ek.hex(), hmacKey=mk.hex(), hash="sha1", scope="iv-ct", iv=iv.hex(),
         data=(ct + hmac.new(mk, iv + ct, "sha1").digest()).hex(), plain=MSG.hex()),
]

# ---------------- 키 = 해시(문자열)
pw = "my-legacy-passphrase"
kh = []
for alg_name, cls, h, n in (("aes", algorithms.AES, "sha256", None), ("aes", algorithms.AES, "md5", None),
                            ("aes", algorithms.AES, "sha1", None), ("aes", algorithms.AES, "sha512", 16), ("seed", old.SEED, "md5", None)):
    d = hashlib.new(h, pw.encode()).digest()
    key = d[:n] if n else (d[:32] if len(d) >= 32 else d[:16])
    iv = rb(16)
    kh.append(dict(name=f"{alg_name} {h}{'[:%d]' % n if n else ''}", alg=alg_name, keyText=pw, hash=h, len=n, iv=iv.hex(),
                   data=cbc_enc(cls, key, iv, MSG).hex(), plain=MSG.hex()))
out["keyHash"] = kh
iv = rb(16)
key = hashlib.sha256(pw.encode()).digest()
auto_data = base64.b64encode(iv + cbc_enc(algorithms.AES, key, iv, MSG)).decode()
found, tried = D.auto_search(D._variants(auto_data, "auto", ("hex", "base64"), "data"),
                             keys=D._variants(pw, "auto", ("hex", "base64", "utf8"), "key") + D.key_hash_variants(pw.encode()))
out["autoKeyHash"] = dict(keyText=pw, data=auto_data, plain=MSG.hex(), expectKeyEnc="sha256(utf8)",
                          py=dict(tried=tried, top=[[r["alg"], r["mode"], r["iv_src"], r["key_enc"], r["score"]] for r in found[:5]]),
                          command=D.auto_command(found[0]))

# ---------------- 압축·형식·hexdump
big_text = ("압축 테스트 줄입니다. " * 40).encode()
co = zlib.compressobj(6, zlib.DEFLATED, -15)
out["compress"] = [dict(kind="gzip", data=gzip.compress(big_text, mtime=0).hex(), plain=big_text.hex()),
                   dict(kind="zlib", data=zlib.compress(big_text).hex(), plain=big_text.hex()),
                   dict(kind="deflate", data=(co.compress(big_text) + co.flush()).hex(), plain=big_text.hex())]
samples = [b"", b'  {"a":1}', b"<xml/>", "한글 텍스트".encode(), b"\x1f\x8b\x08", b"PK\x03\x04..", b"%PDF-1.7", b"\x89PNG\r\n",
           b"\xff\xd8\xff\xe0", b"GIF89a", b"\x30\x82\x01\x00", b"\x78\x9c\x01", b"\x00\x01\x02\xff\xfe"]
out["format"] = [dict(data=x.hex(), want=D.detect_format(x)) for x in samples]
hd = bytes(range(40)) + "가나".encode()
out["hexdump"] = dict(data=hd.hex(), want=D.hexdump(hd))


# ---------------- NPKI signPri.key(seedCBCWithSHA1), PBES2 + SEED-CBC
def tlv(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + ln + body


def oid(s):
    a = list(map(int, s.split(".")))
    body = bytes([a[0] * 40 + a[1]])
    for v in a[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        body += bytes(reversed(enc))
    return tlv(0x06, body)


integer = lambda v: tlv(0x02, v.to_bytes((v.bit_length() + 8) // 8, "big"))  # noqa: E731
p8 = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
npw = "npki-test-1234!"
salt, it = rb(8), 2048
dk = hashlib.sha1(npw.encode() + salt).digest()
for _ in range(it - 1):
    dk = hashlib.sha1(dk).digest()
enc = cbc_enc(old.SEED, dk[:16], hashlib.sha1(dk[16:20]).digest()[:16], p8)
npki = tlv(0x30, tlv(0x30, oid("1.2.410.200004.1.15") + tlv(0x30, tlv(0x04, salt) + integer(it))) + tlv(0x04, enc))
salt2, iv2 = rb(16), rb(16)
k2 = hashlib.pbkdf2_hmac("sha256", npw.encode(), salt2, 3000, 16)
pbes2 = tlv(0x30, tlv(0x30, oid("1.2.840.113549.1.5.13") + tlv(0x30,
            tlv(0x30, oid("1.2.840.113549.1.5.12") + tlv(0x30, tlv(0x04, salt2) + integer(3000) + tlv(0x30, oid("1.2.840.113549.2.9") + b"\x05\x00")))
            + tlv(0x30, oid("1.2.410.200004.1.4") + tlv(0x04, iv2)))) + tlv(0x04, cbc_enc(old.SEED, k2, iv2, p8)))
probe = b"npki probe"
out["npki"] = dict(password=npw, seedSha1=npki.hex(), pbes2Seed=pbes2.hex(),
                   probe=pub.encrypt(probe, ap.OAEP(ap.MGF1(hashes.SHA256()), hashes.SHA256(), None)).hex(), probePlain=probe.hex())

# ---------------- JWT(JWS) 서명 확인, PKCS#12(.pfx)
import datetime  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402

name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "decrypt-tool test")])
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pub).serial_number(4242)
        .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2036, 1, 1)).sign(priv, hashes.SHA256()))
cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
pub_pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
pn = pub.public_numbers()
jwk = json.dumps({"kty": "RSA", "n": u(pn.n.to_bytes(256, "big")), "e": u(pn.e.to_bytes(3, "big"))})
claims = {"sub": "user01", "name": "홍길동", "iat": 1767225600, "exp": 1798761600}


def jws(alg, *, key=None, body=claims, ec_priv=None):
    h = u(json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode())
    p = u(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode())
    si = (h + "." + p).encode()
    hm = {"256": hashes.SHA256(), "384": hashes.SHA384(), "512": hashes.SHA512()}[alg[2:]]
    if alg.startswith("HS"):
        sg = hmac.new(key, si, "sha" + alg[2:]).digest()
    elif alg.startswith("ES"):
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        r_, s_ = decode_dss_signature(ec_priv.sign(si, ec.ECDSA(hm)))
        n_ = (ec_priv.curve.key_size + 7) // 8
        sg = r_.to_bytes(n_, "big") + s_.to_bytes(n_, "big")
    elif alg.startswith("RS"):
        sg = priv.sign(si, ap.PKCS1v15(), hm)
    else:
        sg = priv.sign(si, ap.PSS(ap.MGF1(hm), hm.digest_size), hm)
    return h + "." + p + "." + u(sg)


hs_secret = "my-jwt-secret-for-testing-only"
payload_json = json.dumps(claims, ensure_ascii=False, separators=(",", ":"))
out["jwt"] = [
    dict(name="HS256", token=jws("HS256", key=hs_secret.encode()), secret=hs_secret),
    dict(name="HS384", token=jws("HS384", key=hs_secret.encode()), secret=hs_secret),
    dict(name="HS512", token=jws("HS512", key=hs_secret.encode()), secret=hs_secret),
    dict(name="RS256 공개키 PEM", token=jws("RS256"), pub=pub_pem),
    dict(name="RS384 인증서", token=jws("RS384"), pub=cert_pem),
    dict(name="RS512 JWK", token=jws("RS512"), pub=jwk),
    dict(name="PS256 공개키 PEM", token=jws("PS256"), pub=pub_pem),
    dict(name="PS384 개인키", token=jws("PS384"), pub=pem),
    dict(name="PS512 인증서", token=jws("PS512"), pub=cert_pem),
]
# ES256/384/512 (ECDSA): 키 형식별
from cryptography.hazmat.primitives.asymmetric import ec


def der_tlv(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255]))
    return bytes([tag]) + ln + body


def ec_jwk(k):
    nums, n_ = k.public_numbers(), (k.curve.key_size + 7) // 8
    crv = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}[k.curve.name]
    return json.dumps({"kty": "EC", "crv": crv, "x": u(nums.x.to_bytes(n_, "big")), "y": u(nums.y.to_bytes(n_, "big"))})


def spki_pem(k):
    return k.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def pem_wrap(label, der):
    b = base64.b64encode(der).decode()
    return f"-----BEGIN {label}-----\n" + "\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + f"\n-----END {label}-----\n"


ec256, ec384, ec521, ec256b = (ec.generate_private_key(c) for c in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1(), ec.SECP256R1()))
oid_p256 = bytes.fromhex("06082a8648ce3d030107")
spki_alg = der_tlv(0x30, bytes.fromhex("06072a8648ce3d0201") + oid_p256)
comp = ec256.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
spki_compressed = pem_wrap("PUBLIC KEY", der_tlv(0x30, spki_alg + der_tlv(0x03, b"\x00" + comp)))
d256 = ec256.private_numbers().private_value.to_bytes(32, "big")
sec1_nopub = pem_wrap("EC PRIVATE KEY", der_tlv(0x30, bytes.fromhex("020101") + der_tlv(0x04, d256) + der_tlv(0xa0, oid_p256)))
ec_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec.example.com")])
ec_cert = (x509.CertificateBuilder().subject_name(ec_name).issuer_name(ec_name).public_key(ec384.public_key()).serial_number(4343)
           .not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2036, 1, 1)).sign(ec384, hashes.SHA384()))
out["jwt"] += [
    dict(name="ES256 공개키 PEM", token=jws("ES256", ec_priv=ec256), pub=spki_pem(ec256.public_key())),
    dict(name="ES256 JWK", token=jws("ES256", ec_priv=ec256), pub=ec_jwk(ec256.public_key())),
    dict(name="ES256 압축 공개키", token=jws("ES256", ec_priv=ec256), pub=spki_compressed),
    dict(name="ES256 PKCS8 개인키", token=jws("ES256", ec_priv=ec256),
         pub=ec256.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()),
    dict(name="ES256 SEC1 공개점 없음", token=jws("ES256", ec_priv=ec256), pub=sec1_nopub),
    dict(name="ES384 인증서", token=jws("ES384", ec_priv=ec384), pub=ec_cert.public_bytes(serialization.Encoding.PEM).decode()),
    dict(name="ES512 SEC1 개인키", token=jws("ES512", ec_priv=ec521),
         pub=ec521.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()),
    dict(name="ES512 JWK", token=jws("ES512", ec_priv=ec521), pub=ec_jwk(ec521.public_key())),
]
for c in out["jwt"]:
    c["payload"] = payload_json.encode().hex()
good = out["jwt"][3]["token"].split(".")
forged = dict(claims, sub="admin")
out["jwtBad"] = [
    dict(name="HS256 다른 비밀키", token=out["jwt"][0]["token"], secret="wrong-secret"),
    dict(name="RS256 페이로드 변조", token=".".join([good[0], u(json.dumps(forged, ensure_ascii=False, separators=(",", ":")).encode()), good[2]]), pub=pub_pem),
    dict(name="alg none", token=u(b'{"alg":"none"}') + "." + good[1] + ".", secret="x"),
]
es_good = jws("ES256", ec_priv=ec256).split(".")
out["jwtBad"] += [
    dict(name="ES256 다른 키", token=".".join(es_good), pub=spki_pem(ec256b.public_key())),
    dict(name="ES256 페이로드 변조", token=".".join([es_good[0], u(json.dumps(forged, ensure_ascii=False, separators=(",", ":")).encode()), es_good[2]]),
         pub=spki_pem(ec256.public_key())),
    dict(name="ES256 곡선 불일치(P-384 키)", token=".".join(es_good), pub=spki_pem(ec384.public_key())),
    dict(name="ES256 RSA 키", token=".".join(es_good), pub=pub_pem),
]
out["ecPrivPem"] = ec256.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
pfx_pw = "pfx-test-1234"
legacy = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(2048)
          .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1()).build(pfx_pw.encode()))
out["pfx"] = [
    dict(name="PBES2 AES-256 + 인증서", password=pfx_pw,
         data=pkcs12.serialize_key_and_certificates(b"test", priv, cert, None, serialization.BestAvailableEncryption(pfx_pw.encode())).hex()),
    dict(name="SHA1-3DES(구형) + 인증서", password=pfx_pw, data=pkcs12.serialize_key_and_certificates(b"test", priv, cert, None, legacy).hex()),
    dict(name="암호 없음", password="", data=pkcs12.serialize_key_and_certificates(b"test", priv, None, None, serialization.NoEncryption()).hex()),
]
out["certPem"], out["pubPem"], out["jwk"] = cert_pem, pub_pem, jwk

# 패딩 오류 진단: (키, IV, 암호문, 기대 문구)
dk, div = bytes(range(32)), bytes(range(16, 32))
text = "패딩 오류 진단용 평문입니다. Padding diagnosis sample text.".encode()


def cbc(pt, key=dk, iv=div):
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(pt) + e.finalize()


p7 = padding.PKCS7(128).padder()
padded = p7.update(text) + p7.finalize()
zero_padded = text + b"\x00" * (-len(text) % 16 or 16)
exact = text[:48]
out["ivWarn"] = dict(key=dk.hex(), iv=bytes(16).hex(), data=cbc(padded).hex(), good_iv=div.hex())
out["padDiag"] = [
    dict(name="zero 패딩", key=dk.hex(), iv=div.hex(), data=cbc(zero_padded).hex(), expect="'zero'"),
    dict(name="패딩 없음", key=dk.hex(), iv=div.hex(), data=cbc(exact).hex(), expect="'none'"),
    dict(name="키 틀림", key=bytes(32).hex(), iv=div.hex(), data=cbc(padded).hex(), expect="키가 틀렸거나"),
]

json.dump(out, open(os.path.join(HERE, "vectors_extra.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(f"fernet {len(out['fernet'])}, jwe {len(out['jwe'])}, hmac {len(out['hmac'])}, keyHash {len(kh)}, "
      f"compress {len(out['compress'])}, format {len(samples)}, npki 2 → vectors_extra.json")
