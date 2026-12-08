"""
CLI 테스트: Node(OpenSSL)·Python 네이티브로 만든 벡터를 decrypt.py가 모두 복호화하는지 확인.
실행: python tests/test_cli.py
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, "..", "cli")
sys.path.insert(0, CLI)
import decrypt as D  # noqa: E402

fails, total = [], 0


def check(name, got, want):
    global total
    total += 1
    if got != want:
        fails.append(f"{name}: got {got.hex()[:64]} want {want.hex()[:64]}")


def b(v, k):
    return bytes.fromhex(v[k]) if v.get(k) is not None else None


vectors = []
for f in ("vectors_node.json", "vectors_py.json"):
    vectors.append(json.load(open(os.path.join(HERE, f), encoding="utf-8")))

for vs in vectors:
    for v in vs["sym"]:
        try:
            kw = dict(mode=v.get("mode") or "cbc", padding=v.get("padding", "pkcs7"),
                      tag=b(v, "tag"), aad=b(v, "aad"), counter=v.get("counter", 0))
            got = D.sym_decrypt(v["alg"], b(v, "key"), b(v, "iv") or b"", b(v, "data"), **kw)
            check(v["name"], got, b(v, "plain") or b"")
            if v.get("tag"):  # 태그를 암호문 뒤에 붙인 형태도 확인
                kw2 = dict(kw, tag=None, tag_len=len(b(v, "tag")))
                got = D.sym_decrypt(v["alg"], b(v, "key"), b(v, "iv") or b"", b(v, "data") + b(v, "tag"), **kw2)
                check(v["name"] + " (tag appended)", got, b(v, "plain") or b"")
        except D.DecryptError as e:
            total += 1
            fails.append(f"{v['name']}: {e}")

nv = vectors[0]
for key_name in ("pkcs8", "pkcs1", "encPkcs8"):
    pw = nv["keys"]["passphrase"].encode() if key_name == "encPkcs8" else None
    priv = D.load_private_key(nv["keys"][key_name].encode(), pw)
    for v in nv["rsa"]:
        try:
            if v["kind"] == "rsa":
                got = D.rsa_decrypt(priv, b(v, "data"), v["rsaPadding"])
            else:
                k = D.rsa_decrypt(priv, b(v, "encKey"), v["rsaPadding"])
                got = D.sym_decrypt(v["alg"], k, b(v, "iv"), b(v, "data"), mode=v["mode"])
            check(f"{v['name']} [{key_name}]", got, b(v, "plain"))
        except D.DecryptError as e:
            total += 1
            fails.append(f"{v['name']} [{key_name}]: {e}")

# 오류 처리: 틀린 키, 변조된 GCM 태그
for name, fn in (
    ("wrong key cbc", lambda: D.sym_decrypt("aes", b"\x01" * 16, b"\x00" * 16, bytes(range(32)), mode="cbc")),
    ("tampered gcm", lambda: D.sym_decrypt("aes", b"\x00" * 16, b"\x00" * 12, b"\x00" * 20, mode="gcm")),
    ("bad key len", lambda: D.sym_decrypt("seed", b"\x00" * 24, b"\x00" * 16, b"\x00" * 16)),
):
    total += 1
    try:
        fn()
        fails.append(f"{name}: 오류가 나야 하는데 통과함")
    except D.DecryptError:
        pass

# 비밀번호 방식: 실제 openssl enc 결과(fixture) + Node 생성 벡터
fx = json.load(open(os.path.join(HERE, "fixtures", "openssl_enc.json"), encoding="utf-8"))
for c in fx["cases"]:
    try:
        plain, info = D.password_decrypt(c["alg"], c["password"].encode(), D.decode(c["data"], "auto", "data"),
                                         kdf=c["kdf"], hash_name=c["hash"], iterations=c.get("iter"),
                                         key_len=c.get("keyLen"), mode=c.get("mode", "cbc"))
        check("openssl " + c["name"], plain, bytes.fromhex(c["plain"]))
        check("openssl " + c["name"] + " (key)", info["key"] + info["iv"], bytes.fromhex(c["expectKey"] + c["expectIv"]))
    except D.DecryptError as e:
        total += 1
        fails.append(f"openssl {c['name']}: {e}")
for v in nv["password"]:
    try:
        plain, _ = D.password_decrypt(v["alg"], v["password"].encode(), b(v, "data"), salt=b(v, "salt"), iv=b(v, "iv"),
                                      kdf=v["kdf"], hash_name=v.get("hash"), iterations=v.get("iter"),
                                      key_len=v.get("keyLen"), mode=v.get("mode", "cbc"),
                                      scrypt_n=v.get("scryptN", 16384), scrypt_r=v.get("scryptR", 8), scrypt_p=v.get("scryptP", 1))
        check(v["name"], plain, b(v, "plain"))
    except D.DecryptError as e:
        total += 1
        fails.append(f"{v['name']}: {e}")
total += 1
try:
    c0 = fx["cases"][0]
    D.password_decrypt("aes", b"wrong-password", D.decode(c0["data"], "auto", "data"), kdf="evp", hash_name="md5")
    fails.append("wrong password: 오류가 나야 하는데 통과함")
except D.DecryptError:
    pass

# 종단 간: 실제 CLI 프로세스 실행 (@파일, base64 입력)
hv = next(v for v in nv["rsa"] if v["kind"] == "hybrid" and v["mode"] == "gcm")
with tempfile.TemporaryDirectory() as td:
    kp = os.path.join(td, "priv.pem")
    open(kp, "w").write(nv["keys"]["pkcs8"])
    import base64
    cmd = [sys.executable, os.path.join(CLI, "decrypt.py"), "hybrid", "--private-key", "@" + kp,
           "--enc-key", base64.b64encode(b(hv, "encKey")).decode(), "-a", "aes", "-m", "gcm",
           "-i", hv["iv"], "-d", base64.b64encode(b(hv, "data")).decode()]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    total += 1
    if r.returncode != 0 or r.stdout.strip() != b(hv, "plain").decode():
        fails.append(f"CLI hybrid e2e: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    # 비밀번호 방식: 줄바꿈 있는 openssl -a 출력을 파일로, 한글 비밀번호를 인자로
    pc = next(c for c in fx["cases"] if not c["password"].isascii() and c["kdf"] == "pbkdf2" and c["alg"] == "aria")
    dp = os.path.join(td, "salted.b64")
    open(dp, "w", encoding="utf-8").write(pc["data"])
    cmd = [sys.executable, os.path.join(CLI, "decrypt.py"), "password", "-P", pc["password"], "--kdf", "pbkdf2",
           "-a", "aria", "-m", "cbc", "-d", "@" + dp]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    total += 1
    if r.returncode != 0 or r.stdout.strip() != bytes.fromhex(pc["plain"]).decode():
        fails.append(f"CLI password e2e: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    # IV·태그 위치 옵션 (--iv-prefix, --tag-pos) 종단 간
    av = json.load(open(os.path.join(HERE, "vectors_auto.json"), encoding="utf-8"))
    for c in av["layout"]:
        cmd = [sys.executable, os.path.join(CLI, "decrypt.py"), "sym", "-a", c["alg"], "-m", c["mode"], "-k", c["key"],
               "-d", c["data"], "--iv-prefix", c["ivPrefix"], "--tag-pos", c["tagPos"], "--out-format", "hex"]
        if c["aad"]:
            cmd += ["--aad", c["aad"]]
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        total += 1
        if r.returncode != 0 or r.stdout.strip() != c["plain"]:
            fails.append(f"layout {c['name']}: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    # 일괄 처리: --lines (실패 행은 #ERROR, 종료 코드 2), --csv-column + --iv-column
    lc = av["layout"][2]
    raw = bytes.fromhex(lc["data"])
    lines = [base64.b64encode(raw).decode(), "", "!!not-base64!!", base64.b64encode(raw).decode()]
    lp = os.path.join(td, "lines.txt")
    open(lp, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    r = subprocess.run([sys.executable, os.path.join(CLI, "decrypt.py"), "sym", "-k", lc["key"], "--iv-prefix", "auto",
                        "--lines", "-d", "@" + lp], capture_output=True, text=True, encoding="utf-8")
    want = "cbc prefix\n\n#ERROR\ncbc prefix\n"
    total += 1
    if r.returncode != 2 or r.stdout.replace("\r\n", "\n") != want:
        fails.append(f"batch lines: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
    cp = os.path.join(td, "t.csv")
    open(cp, "w", encoding="utf-8").write(f"id;iv;enc\n1;{raw[:16].hex()};{raw[16:].hex()}\n")
    r = subprocess.run([sys.executable, os.path.join(CLI, "decrypt.py"), "sym", "-k", lc["key"], "--csv-column", "3",
                        "--iv-column", "2", "--delimiter", ";", "--header", "-d", "@" + cp],
                       capture_output=True, text=True, encoding="utf-8")
    total += 1
    if r.returncode != 0 or r.stdout.replace("\r\n", "\n") != f"id;iv;enc\n1;{raw[:16].hex()};cbc prefix\n":
        fails.append(f"batch csv: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    # auto 명령 종단 간
    c0 = av["auto"][1]
    r = subprocess.run([sys.executable, os.path.join(CLI, "decrypt.py"), "auto", "-k", c0["key"], "-d", c0["data"]],
                       capture_output=True, text=True, encoding="utf-8")
    total += 1
    if r.returncode != 0 or "--iv-prefix 12" not in r.stdout or "점수 100" not in r.stdout:
        fails.append(f"CLI auto e2e: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

# 자동 탐색: 기대한 설정이 1순위이고 평문이 맞는지
for c in av["auto"]:
    total += 1
    datas = D._variants(c["data"].strip(), "auto", ("hex", "base64"), "data")
    if c["kind"] == "key":
        keys = D._variants(c["key"], c["keyEnc"], ("hex", "base64", "utf8"), "key")
        found, _ = D.auto_search(datas, keys=keys, iv=bytes.fromhex(c["iv"]) if c["iv"] else None)
        names = dict(alg="alg", mode="mode", ivSrc="iv_src", ivLen="iv_len", tagPos="tag_pos")
    else:
        found, _ = D.auto_search(datas, password=c["password"].encode())
        names = dict(alg="alg", mode="mode", kdf="kdf", hash="hash")
    if not found:
        fails.append(f"auto {c['name']}: 후보 없음")
        continue
    top = found[0]
    bad = {k: top[names[k]] for k, v in c["expect"].items() if top[names[k]] != v}
    if bad or top["plain"].hex() != c["plain"]:
        fails.append(f"auto {c['name']}: 1순위 {bad or ''} plain={top['plain'][:24]!r}")

print(f"{total - len(fails)}/{total} 통과")
for f in fails:
    print("  FAIL", f)
sys.exit(1 if fails else 0)
