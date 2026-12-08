"""
비밀번호 방식 기준 데이터 생성기: 실제 `openssl enc`로 암호화한 결과를 고정 데이터(fixture)로 저장합니다.
OpenSSL이 있는 환경에서만 다시 만들 수 있고, 만들어진 tests/fixtures/openssl_enc.json은 저장소에 포함합니다.
실행: python tests/gen_openssl_fixtures.py [openssl 경로]
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

HERE = os.path.dirname(os.path.abspath(__file__))
OPENSSL = sys.argv[1] if len(sys.argv) > 1 else shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"

PLAIN = "비밀번호 방식 복호화 테스트입니다. OpenSSL enc 호환 확인용 문장.".encode("utf-8")

# (이름, openssl 인자, 우리 도구 설정)
CASES = [
    ("aes-256-cbc md5 (CryptoJS 호환)", ["-aes-256-cbc", "-md", "md5"], dict(alg="aes", mode="cbc", kdf="evp", hash="md5")),
    ("aes-256-cbc sha256 (OpenSSL 1.1+ 기본)", ["-aes-256-cbc", "-md", "sha256"], dict(alg="aes", mode="cbc", kdf="evp", hash="sha256")),
    ("aes-128-cbc md5", ["-aes-128-cbc", "-md", "md5"], dict(alg="aes", mode="cbc", kdf="evp", hash="md5", keyLen=16)),
    ("aes-192-ofb sha1", ["-aes-192-ofb", "-md", "sha1"], dict(alg="aes", mode="ofb", kdf="evp", hash="sha1", keyLen=24)),
    ("aes-256-cbc pbkdf2 기본(10000회, sha256)", ["-aes-256-cbc", "-pbkdf2"], dict(alg="aes", mode="cbc", kdf="pbkdf2", hash="sha256", iter=10000)),
    ("aes-256-cbc pbkdf2 sha512 100000회", ["-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-md", "sha512"], dict(alg="aes", mode="cbc", kdf="pbkdf2", hash="sha512", iter=100000)),
    ("aes-256-ctr pbkdf2", ["-aes-256-ctr", "-pbkdf2"], dict(alg="aes", mode="ctr", kdf="pbkdf2", hash="sha256", iter=10000)),
    ("aria-256-cbc pbkdf2", ["-aria-256-cbc", "-pbkdf2"], dict(alg="aria", mode="cbc", kdf="pbkdf2", hash="sha256", iter=10000)),
    ("camellia-128-cbc md5", ["-camellia-128-cbc", "-md", "md5"], dict(alg="camellia", mode="cbc", kdf="evp", hash="md5", keyLen=16)),
    ("sm4-cbc pbkdf2 sha1 2000회", ["-sm4-cbc", "-pbkdf2", "-iter", "2000", "-md", "sha1"], dict(alg="sm4", mode="cbc", kdf="pbkdf2", hash="sha1", iter=2000)),
    ("des-ede3-cbc pbkdf2", ["-des-ede3-cbc", "-pbkdf2"], dict(alg="3des", mode="cbc", kdf="pbkdf2", hash="sha256", iter=10000)),
    ("chacha20 pbkdf2", ["-chacha20", "-pbkdf2"], dict(alg="chacha20", kdf="pbkdf2", hash="sha256", iter=10000)),
    ("aes-256-cbc nosalt md5", ["-aes-256-cbc", "-md", "md5", "-nosalt"], dict(alg="aes", mode="cbc", kdf="evp", hash="md5")),
]
PASSWORDS = ["test-password", "한글비밀번호!2026"]

out = []
for name, args, cfg in CASES:
    for pw in PASSWORDS:
        # 한글 비밀번호가 콘솔 코드페이지로 바뀌지 않게 UTF-8 파일로 전달 (file:은 첫 줄만 읽음)
        with tempfile.NamedTemporaryFile("wb", delete=False, suffix=".txt") as pf:
            pf.write(pw.encode("utf-8") + b"\n")
        try:
            r = subprocess.run([OPENSSL, "enc", *args, "-a", "-pass", "file:" + pf.name, "-p"], input=PLAIN, capture_output=True)
        finally:
            os.unlink(pf.name)
        if r.returncode:
            sys.exit(f"{name}: {r.stderr.decode(errors='replace')}")
        lines = r.stdout.decode().splitlines()
        info = {k.strip().lower(): v.strip() for k, v in (l.split("=", 1) for l in lines if l.startswith(("salt=", "key=", "iv")))}
        # -p 출력(salt/key/iv 줄)을 빼고 base64 본문만
        data = "\n".join(l for l in lines if not l.startswith(("salt=", "key=", "iv =", "iv=")))
        out.append(dict(name=f"{name} / {'한글' if not pw.isascii() else 'ascii'} 비밀번호", password=pw, data=data,
                        expectKey=info.get("key", "").lower(), expectIv=info.get("iv", "").lower(),
                        plain=PLAIN.hex(), **cfg))

os.makedirs(os.path.join(HERE, "fixtures"), exist_ok=True)
with open(os.path.join(HERE, "fixtures", "openssl_enc.json"), "w", encoding="utf-8") as f:
    json.dump({"generator": subprocess.run([OPENSSL, "version"], capture_output=True, text=True).stdout.strip(), "cases": out}, f, ensure_ascii=False, indent=1)
print(f"openssl enc 기준 데이터 {len(out)}개 저장")
