"""
추가 기능 CLI 테스트: Fernet, JWE, HMAC, 키 해시, 압축·형식·hexdump, 구형 PEM, NPKI·PBES2(SEED/ARIA) 개인키
실행: python tests/test_extra_cli.py  (gen_vectors_node.mjs, gen_extra_cases.py를 먼저 실행)
"""
import base64
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, "..", "cli")
sys.path.insert(0, CLI)
import decrypt as D  # noqa: E402

V = json.load(open(os.path.join(HERE, "vectors_extra.json"), encoding="utf-8"))
NV = json.load(open(os.path.join(HERE, "vectors_node.json"), encoding="utf-8"))
fails, total = [], 0
H = bytes.fromhex


def check(name, got, want):
    global total
    total += 1
    if got != want:
        fails.append(f"{name}: got {got!r:.80} want {want!r:.80}")


def must_fail(name, fn):
    global total
    total += 1
    try:
        fn()
        fails.append(f"{name}: 오류가 나야 하는데 통과함")
    except D.DecryptError:
        pass


def cli(*args, inp=None):
    return subprocess.run([sys.executable, os.path.join(CLI, "decrypt.py"), *args], capture_output=True, text=True,
                          encoding="utf-8", input=inp)


def guard(name, fn):
    global total
    try:
        fn()
    except D.DecryptError as e:
        total += 1
        fails.append(f"{name}: {e}")


priv = D.load_private_key(V["rsaPem"].encode(), None)

for c in V["fernet"]:
    def t(c=c):
        plain, ts = D.fernet_decrypt(D.b64url(c["key"]), c["token"])
        check(c["name"], plain, H(c["plain"]))
        check(c["name"] + " ts", ts, c["ts"])
    guard(c["name"], t)
must_fail("fernet wrong key", lambda: D.fernet_decrypt(b"\x00" * 32, V["fernet"][0]["token"]))

for c in V["jwe"]:
    guard(c["name"], lambda c=c: check("jwe " + c["name"], D.jwe_decrypt(c["token"], key=None if c.get("rsa") else H(c["key"]),
                                                                       priv=priv if c.get("rsa") else None)[0], H(c["plain"])))
must_fail("jwe tampered", lambda: D.jwe_decrypt(V["jweTampered"]["token"], key=H(V["jweTampered"]["key"])))
must_fail("jwe jws", lambda: D.jwe_decrypt("a.b.c", key=b"x"))

for c in V["format"]:
    check("format " + c["want"], D.detect_format(H(c["data"])), c["want"])
for c in V["compress"]:
    guard("decompress " + c["kind"], lambda c=c: check("decompress " + c["kind"], D.decompress(H(c["data"]), c["kind"])[0], H(c["plain"])))
guard("decompress auto", lambda: check("decompress auto", D.decompress(H(V["compress"][0]["data"]))[1], "gzip"))
check("hexdump", D.hexdump(H(V["hexdump"]["data"])), V["hexdump"]["want"])

# 구형 암호화 PEM, PBES2 + ARIA, NPKI
for name in ("legacyAes", "legacy3des", "ariaPkcs8"):
    guard(name, lambda name=name: D.load_private_key(NV["keys"][name].encode(), b"test-pass"))
    total += 1
must_fail("legacy wrong pass", lambda: D.load_private_key(NV["keys"]["legacyAes"].encode(), b"nope"))
npk = V["npki"]
for name in ("seedSha1", "pbes2Seed"):
    def t(name=name):
        k = D.load_private_key(H(npk[name]), npk["password"].encode())
        check("npki " + name, D.rsa_decrypt(k, H(npk["probe"]), "oaep-sha256"), H(npk["probePlain"]))
    guard("npki " + name, t)
must_fail("npki wrong pass", lambda: D.load_private_key(H(npk["seedSha1"]), b"wrong"))

with tempfile.TemporaryDirectory() as td:
    def w(name, data, mode="w"):
        path = os.path.join(td, name)
        with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as f:
            f.write(data)
        return path

    # fernet / jwe 명령
    c = V["fernet"][0]
    r = cli("fernet", "-k", c["key"], "-d", c["token"])
    check("cli fernet", (r.returncode, r.stdout.strip()), (0, H(c["plain"]).decode()))
    r = cli("fernet", "-k", c["key"], "-d", c["token"], "--ttl", "60")
    check("cli fernet ttl expired", r.returncode, 1)
    kp = w("priv.pem", V["rsaPem"])
    for c in V["jwe"]:
        args = ["jwe", "-d", c["token"]] + (["--private-key", "@" + kp] if c.get("rsa") else ["-k", c["key"]])
        r = cli(*args)
        check("cli jwe " + c["name"], (r.returncode, r.stdout.strip()), (0, H(c["plain"]).decode()))

    # HMAC
    for c in V["hmac"]:
        args = ["sym", "-k", c["key"], "-d", c["data"], "--hmac-key", c["hmacKey"], "--hmac-hash", c["hash"],
                "--hmac-scope", c["scope"]]
        args += ["--iv-prefix", str(c["ivPrefix"])] if c.get("ivPrefix") else ["-i", c["iv"]]
        if c.get("macLen"):
            args += ["--hmac-len", str(c["macLen"])]
        r = cli(*args)
        check("cli hmac " + c["name"], (r.returncode, r.stdout.strip()), (0, H(c["plain"]).decode()))
        bad = args[:]
        bad[bad.index("--hmac-key") + 1] = "00" * 32
        r = cli(*bad)
        check("cli hmac wrong key " + c["name"], (r.returncode, "HMAC" in r.stderr), (1, True))

    # 키 = 해시(문자열)
    for c in V["keyHash"]:
        args = ["sym", "-a", c["alg"], "-k", c["keyText"], "--key-enc", "utf8", "--key-hash", c["hash"], "-i", c["iv"], "-d", c["data"]]
        if c["len"]:
            args += ["--key-hash-len", str(c["len"])]
        r = cli(*args)
        check("cli keyhash " + c["name"], (r.returncode, r.stdout.strip()), (0, H(c["plain"]).decode()))
    a = V["autoKeyHash"]
    found, tried = D.auto_search(D._variants(a["data"], "auto", ("hex", "base64"), "data"),
                                 keys=D._variants(a["keyText"], "auto", ("hex", "base64", "utf8"), "key") + D.key_hash_variants(a["keyText"].encode()))
    check("auto keyhash top", (found[0]["key_enc"], found[0]["plain"]), (a["expectKeyEnc"], H(a["plain"])))
    r = cli("auto", "-k", a["keyText"], "-d", a["data"])
    check("cli auto keyhash", (r.returncode, "--key-hash sha256" in r.stdout), (0, True))

    # 압축 해제 + hexdump 출력
    gz = V["compress"][0]
    r = cli("sym", "-a", "rc4", "-k", "00" * 16, "-d", D.sym_decrypt("rc4", b"\0" * 16, b"", H(gz["data"])).hex(), "--decompress")
    check("cli decompress", (r.returncode, r.stdout.strip()), (0, H(gz["plain"]).decode().strip()))
    r = cli("sym", "-a", "rc4", "-k", "00" * 16, "-d", D.sym_decrypt("rc4", b"\0" * 16, b"", H(gz["data"])).hex())
    check("cli format hint", "gzip" in r.stderr and "--decompress" in r.stderr, True)
    r = cli("sym", "-a", "rc4", "-k", "00" * 16, "-d", "00" * 20, "--out-format", "hexdump")
    check("cli hexdump", r.stdout.splitlines()[0][:10], "00000000  ")

    # NPKI signPri.key 파일(바이너리 DER)
    sp = w("signPri.key", H(npk["seedSha1"]), "wb")
    pp = w("pass.txt", npk["password"])
    r = cli("rsa", "--private-key", "@" + sp, "--passphrase", "@" + pp, "-d", npk["probe"])
    check("cli npki", (r.returncode, r.stdout.strip()), (0, H(npk["probePlain"]).decode()))
    lp = w("legacy.pem", NV["keys"]["legacyAes"])
    hv = next(v for v in NV["rsa"] if v["kind"] == "rsa")
    r = cli("rsa", "--private-key", "@" + lp, "--passphrase", "test-pass", "--rsa-padding", hv["rsaPadding"], "-d", hv["data"],
            "--out-format", "hex")
    check("cli legacy pem", (r.returncode, r.stdout.strip()), (0, hv["plain"]))

    ivw = V["ivWarn"]
    for iv, want in ((ivw["iv"], True), (ivw["good_iv"], False)):
        r = cli("sym", "-a", "aes", "-m", "cbc", "-k", ivw["key"], "--key-enc", "hex", "-i", iv, "--iv-enc", "hex", "-d", ivw["data"], "--data-enc", "hex")
        check("cli ivWarn " + str(want), (r.returncode, "IV가 틀린" in r.stderr), (0, want))
    # 패딩 오류 진단
    for c in V["padDiag"]:
        r = cli("sym", "-a", "aes", "-m", "cbc", "-k", c["key"], "--key-enc", "hex", "-i", c["iv"], "--iv-enc", "hex", "-d", c["data"], "--data-enc", "hex")
        check("cli padDiag " + c["name"], (r.returncode, c["expect"] in r.stderr), (1, True))

    # JWT(JWS) 서명 확인
    for c in V["jwt"]:
        if c.get("secret"):
            r = cli("jwt", "-d", c["token"], "-k", c["secret"])
        else:
            r = cli("jwt", "-d", c["token"], "--public-key", "@" + w("pub_%d.txt" % len(c["name"]), c["pub"]))
        check("cli jwt " + c["name"], (r.returncode, r.stdout.encode().strip().hex(), "서명 확인 성공" in r.stderr), (0, c["payload"], True))
    for c in V["jwtBad"]:
        r = cli("jwt", "-d", c["token"], *(("-k", c["secret"]) if c.get("secret") else ("--public-key", "@" + w("badpub.txt", c["pub"]))))
        check("cli jwt bad " + c["name"], r.returncode, 1)
    r = cli("jwt", "-d", V["jwt"][0]["token"])
    check("cli jwt no key", (r.returncode, "확인하지 않았습니다" in r.stderr, "만료(exp)" in r.stderr), (0, True, True))

    # PKCS#12(.pfx)
    for i, c in enumerate(V["pfx"]):
        fp = w("key%d.pfx" % i, H(c["data"]), "wb")
        args = ("--passphrase", c["password"]) if c["password"] else ()
        r = cli("rsa", "--private-key", "@" + fp, *args, "-d", npk["probe"])
        check("cli pfx " + c["name"], (r.returncode, r.stdout.strip()), (0, H(npk["probePlain"]).decode()))
    r = cli("rsa", "--private-key", "@" + w("k.pfx", H(V["pfx"][0]["data"]), "wb"), "--passphrase", "nope", "-d", npk["probe"])
    check("cli pfx wrong pass", r.returncode, 1)

print(f"{total - len(fails)}/{total} 통과")
for f in fails:
    print("  FAIL", f)
sys.exit(1 if fails else 0)
