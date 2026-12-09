# decrypt-tool

IV, 암호문, 키를 넣으면 복호화하는 도구입니다. 같은 기능을 두 가지 형태로 제공합니다.

- **CLI** (`cli/decrypt.py`): Python 3.9+ 와 `cryptography` 패키지
- **HTML** (`web/decrypt.html`): 설치 없이 브라우저로 여는 단일 파일. 네트워크 연결 없이 동작합니다.

RSA 개인키로 암호화된 대칭키를 먼저 풀고, 그 키로 본문을 복호화하는 **하이브리드** 방식과,
비밀번호 + 솔트로 키를 만들어 복호화하는 **비밀번호** 방식(OpenSSL enc · CryptoJS 호환), Fernet·JWE **토큰**도 지원합니다.
설정을 모를 때는 **자동 탐색**이 알고리즘·모드·IV 위치·인코딩 조합을 시도해 후보를 점수순으로 보여줍니다.

## 빠르게 시작하기

**HTML 버전 (설치 없음):** `decrypt.html` 파일 하나를 내려받아 브라우저(Chrome·Edge·Firefox)로 열면 됩니다. 인터넷 연결이 없어도 동작합니다.

1. **[decrypt.html 내려받기 (최신 릴리스)](https://github.com/Seal-888/decrypt-tool/releases/latest/download/decrypt.html)** 를 누르면 파일이 바로 저장됩니다.
2. 저장한 파일을 더블클릭해 엽니다. 페이지 아래쪽에 버전(`v1.2.0` 등)이 표시됩니다.

버전별 변경 내용은 [Releases](https://github.com/Seal-888/decrypt-tool/releases)에 있습니다. 아직 릴리스에 들어가지 않은 최신 코드가 필요하면 [원본 파일](https://raw.githubusercontent.com/Seal-888/decrypt-tool/main/web/decrypt.html)을 열어 `Ctrl`+`S`로 저장하세요(소스가 글자로 보이는 것이 정상이며, 파일 형식은 "모든 파일").

**CLI 버전:** Python 3.9 이상이 필요합니다.

```powershell
git clone https://github.com/Seal-888/decrypt-tool.git
```

```powershell
cd decrypt-tool
```

```powershell
pip install -r requirements.txt
```

```powershell
python cli/decrypt.py sym -a aes -m cbc --iv-prefix auto -d @cipher.b64
```

`pip install .`로 설치하면 어느 폴더에서든 `decrypt-tool` 명령으로 실행할 수 있습니다.

```powershell
pip install .
```

```powershell
decrypt-tool auto -d @cipher.b64
```

## 지원 범위

| 구분 | 지원 |
|---|---|
| 블록 암호 | AES-128/192/256, ARIA-128/192/256, SEED, SM4, Camellia-128/192/256, 3DES(2-key/3-key), DES, Blowfish, IDEA |
| 블록 모드 | ECB, CBC, CFB, CFB8, OFB, CTR, GCM, CCM, Key Wrap(RFC 3394) |
| 스트림·AEAD | ChaCha20(8/12/16바이트 nonce), ChaCha20-Poly1305, XChaCha20-Poly1305, RC4 |
| 패딩 | PKCS#7(=PKCS#5), none, zero, ANSI X9.23, ISO/IEC 7816-4, ISO 10126 |
| RSA 패딩 | OAEP(SHA-1/256/384/512), PKCS#1 v1.5 |
| 비밀번호 KDF | EVP_BytesToKey(MD5/SHA-1/256/384/512), PBKDF2(같은 해시), scrypt |
| 비밀번호 형식 | OpenSSL `Salted__` 헤더(`U2FsdGVkX1...`) 자동 인식, 솔트 따로 입력, 솔트 없음(`-nosalt`) |
| 개인키 형식 | PKCS#1, PKCS#8, 암호화된 PKCS#8(PBES2), DER, PKCS#12(`.pfx`·`.p12`: PBES2-AES·SHA1-3DES) |
| 개인키 추가 형식 | 구형 암호화 PEM(`Proc-Type: 4,ENCRYPTED`), PBES2 + SEED/ARIA-CBC, 공동·금융인증서 개인키 `signPri.key`(seedCBCWithSHA1) |
| JWT(JWS) | 헤더·클레임·발급/만료 시각 보기, 서명 확인 HS256/384/512 · RS256/384/512 · PS256/384/512 · ES256/384/512 (키: 비밀키, PEM 공개키·인증서·JWK·개인키. EC는 P-256·P-384·P-521) |
| 토큰 | Fernet, JWE Compact (alg: RSA-OAEP·RSA-OAEP-256·RSA1_5·dir·A128/192/256KW / enc: A128/192/256GCM·A128CBC-HS256·A192CBC-HS384·A256CBC-HS512 / zip=DEF) |
| 키 유도 | 키 = MD5·SHA-1·SHA-256·SHA-384·SHA-512(입력값) |
| 무결성 | HMAC 검증(Encrypt-then-MAC): 암호문 끝 HMAC을 복호화 전에 확인 |
| 결과 해석 | 형식 감지(gzip·zlib·ZIP·PDF·PNG·JPEG·JSON·DER 등), gzip·zlib·deflate 압축 해제, hexdump |
| 입력 인코딩 | auto(hex 우선, 아니면 base64/base64url), hex, base64, utf8 |

- GCM·CCM·KW는 128비트 블록 알고리즘(AES, ARIA, SEED, SM4, Camellia)에서만 쓸 수 있습니다.
- GCM·CCM·Poly1305 태그는 따로 넣거나, 암호문 끝에 붙어 있으면 그대로 두면 됩니다 (`--tag-len`으로 길이 지정).
- CTR은 IV 전체를 big-endian 카운터로 증가시킵니다 (OpenSSL·Java·Node 방식).
- ECB, DES, RC4는 안전하지 않습니다. 레거시 데이터 호환용으로만 넣었습니다.

## CLI

```powershell
pip install -r requirements.txt
```

```powershell
python cli/decrypt.py list
```

### 대칭키 복호화

```powershell
python cli/decrypt.py sym -a aes -m cbc -i 000102030405060708090a0b0c0d0e0f -d @cipher.b64
```

`-k`(키)를 생략하면 화면에 표시되지 않는 프롬프트로 입력받습니다. 키가 PowerShell 히스토리에 남지 않으니 이 방식을 권합니다.

```powershell
python cli/decrypt.py sym -a aria -m gcm -k @key.hex -i 6f1c2a... -d 9a7b... --aad "order-1234"
```

```powershell
python cli/decrypt.py sym -a seed -m cbc -k "1234567890abcdef" --key-enc utf8 -i @iv.txt -d @data.txt
```

### RSA 개인키로 직접 복호화

```powershell
python cli/decrypt.py rsa --private-key @private.pem --rsa-padding oaep-sha256 -d @rsa_cipher.b64
```

### 하이브리드 (RSA로 감싼 대칭키 + 본문)

```powershell
python cli/decrypt.py hybrid --private-key @private.pem --passphrase - --enc-key @enc_key.b64 -a aes -m gcm -i @iv.hex -d @data.b64 --show-key
```

### 비밀번호 + 솔트

`openssl enc` 또는 CryptoJS `AES.encrypt(평문, "비밀번호")`로 만든 `U2FsdGVkX1...` 형태는 솔트가 암호문 안에 들어 있어 따로 넣지 않아도 됩니다.
`-P`를 생략하면 비밀번호를 프롬프트로 입력받습니다.

```powershell
python cli/decrypt.py password -d @cryptojs.txt
```

OpenSSL 1.1 이상에서 `-pbkdf2` 없이 만든 파일은 해시가 sha256입니다.

```powershell
python cli/decrypt.py password --hash sha256 -d @openssl_enc.b64 --show-key
```

```powershell
python cli/decrypt.py password --kdf pbkdf2 --iter 100000 --hash sha512 -a aria -d @data.b64
```

솔트와 IV를 따로 받는 형식은 둘 다 직접 넣습니다. IV를 비우면 KDF 출력에서 키 다음 바이트를 IV로 씁니다(OpenSSL 방식).

```powershell
python cli/decrypt.py password --kdf scrypt --salt de0be67f... -a aes -m gcm -i 82f5cc01... -d @data.hex
```

| 설정 | 기본값 | 비고 |
|---|---|---|
| `--kdf` | `evp` | openssl enc 기본(`-pbkdf2` 없음)과 CryptoJS 방식 |
| `--hash` | evp는 `md5`, 그 외 `sha256` | OpenSSL 1.1 이상 enc의 EVP 기본은 sha256 |
| `--iter` | evp 1, pbkdf2 10000 | 10000은 `openssl enc -pbkdf2` 기본값 |
| `--key-len` | AES·ARIA·Camellia·ChaCha 32, 3DES 24, DES 8, 그 외 16 | AES-128이면 `--key-len 16` |
| `--scrypt-n/-r/-p` | 16384 / 8 / 1 | |

솔트는 비밀이 아닙니다. 복호화에 필요한 비밀은 비밀번호 하나이고, 솔트·IV·반복 횟수는 공개값입니다.

### IV·태그가 암호문에 붙어 있을 때

Java·Node 코드는 IV를 암호문 앞에 붙여 base64 하나로 넘기는 경우가 많습니다. 직접 잘라 넣지 않고 `--iv-prefix`를 씁니다.

```powershell
python cli/decrypt.py sym -a aes -m cbc --iv-prefix auto -d @cipher.b64
```

| 형식 | 옵션 |
|---|---|
| IV‖암호문 | `--iv-prefix auto` (CBC·CTR 16, GCM 12, ChaCha20 12) 또는 `--iv-prefix 16` |
| nonce‖암호문‖태그 (GCM 일반형) | `-m gcm --iv-prefix 12` |
| nonce‖태그‖암호문 | `-m gcm --iv-prefix 12 --tag-pos after-iv` |
| 솔트‖IV‖암호문 (비밀번호 방식) | `password --salt-prefix 16 --iv-prefix 16 --kdf pbkdf2` |

### 설정 자동 탐색 (auto)

키는 있는데 알고리즘·모드·IV 위치·인코딩을 모를 때 씁니다. 조합을 시도해 읽을 수 있는 결과를 점수순으로 보여주고, 같은 결과를 얻는 명령도 함께 출력합니다.

```powershell
python cli/decrypt.py auto -d @cipher.b64
```

```text
#1  점수 100  (인증 태그 검증 성공 (확실))
    AES-128 GCM · IV: 암호문 앞 12바이트 · 태그: 끝 · 키: hex · 암호문: hex
    미리보기: {"user":"kim","role":"admin"}
    명령: decrypt.py sym -a aes -m gcm --key-enc hex --data-enc hex --iv-prefix 12
```

- 키 방식: 알고리즘 13종 × 모드 × IV(입력값, 암호문 앞부분, 0으로 채운 값, 키와 같은 값) × 키 인코딩(hex·base64·utf8) × 암호문 인코딩(hex·base64)
- 비밀번호 방식(`-P`): EVP_BytesToKey(MD5·SHA-1·SHA-256), PBKDF2(SHA-1·SHA-256·SHA-512 × 1000·10000회) × 알고리즘·키 길이·모드. 다른 반복 횟수는 `--iter`로 추가
- 점수 100은 GCM·CCM·Poly1305 태그나 Key Wrap 무결성 검사를 통과한 확실한 결과입니다. 그 외(최대 99)는 평문이 텍스트·UTF-8로 읽히는 비율, PKCS#7 패딩, 파일 서명(gzip·zip·pdf·png·jpeg)으로 매긴 추정입니다.
- 키를 문자열 해시로 만드는 방식(예: `SHA-256("비밀번호")`를 키로 사용)은 아직 탐색하지 않습니다.

### 여러 건 일괄 처리

한 줄에 암호문 하나씩 들어 있는 파일은 `--lines`로 처리합니다. 결과도 한 줄씩 나오고, 실패한 줄은 `#ERROR`로 표시합니다(종료 코드 2).

```powershell
python cli/decrypt.py sym -a aes -m cbc --iv-prefix auto --lines -d @cipher_list.txt -o plain_list.txt
```

CSV의 특정 열만 복호화해 그 자리에 평문을 넣을 수도 있습니다. IV가 다른 열에 있으면 `--iv-column`을 씁니다.

```powershell
python cli/decrypt.py sym -a aria -m cbc --csv-column 3 --iv-column 2 --header -d @export.csv -o decrypted.csv
```

- 키·비밀번호는 한 번만 입력받고 모든 줄에 씁니다.
- 텍스트 결과의 줄바꿈은 `\n`으로, UTF-8이 아닌 결과는 `hex:` 접두어를 붙여 출력합니다. `--out-format hex`로 모두 hex로 받을 수 있습니다.

### 키 = 해시(문자열)

레거시 코드에서 `key = SHA-256("비밀번호")`, `key = MD5("비밀번호")`처럼 문자열을 해시해 키로 쓰는 경우입니다.
해시가 키보다 길면 알고리즘이 받는 가장 긴 길이만큼 앞부분을 씁니다(AES + SHA-1 → 앞 16바이트, AES + SHA-512 → 앞 32바이트). 길이를 정하려면 `--key-hash-len`을 씁니다.

```powershell
python cli/decrypt.py sym -a aes -m cbc -k "my-secret" --key-enc utf8 --key-hash sha256 -i @iv.hex -d @data.b64
```

자동 탐색(`auto`)은 키가 auto 인코딩이면 이 방식도 함께 시도합니다(`--no-key-hash`로 끔).

### HMAC 검증 (Encrypt-then-MAC)

`IV‖암호문‖HMAC` 형식처럼 끝에 HMAC이 붙어 있으면, 복호화 전에 HMAC을 먼저 확인합니다. 틀리면 복호화하지 않습니다.

```powershell
python cli/decrypt.py sym -a aes -m cbc --iv-prefix 16 --hmac-key @mac_key.hex --hmac-hash sha256 -d @data.b64
```

| 옵션 | 의미 |
|---|---|
| `--hmac-hash` | sha256(기본), sha1, sha384, sha512, md5 |
| `--hmac-len` | 끝에 붙은 HMAC 길이. 기본은 해시 전체 길이(SHA-256이면 32) |
| `--hmac-scope` | HMAC 계산 범위. `all`=HMAC 앞의 입력 전체(기본), `iv-ct`=IV+암호문, `ct`=암호문만 |

### 토큰 (JWT · JWE · Fernet)

```powershell
python cli/decrypt.py jwt -d @token.jwt --public-key @public.pem
```

```powershell
python cli/decrypt.py jwt -d @token.jwt -k "HS256-비밀키"
```

```powershell
python cli/decrypt.py fernet -k @fernet.key -d @token.txt
```

```powershell
python cli/decrypt.py jwe --private-key @private.pem -d @token.jwe --show-header
```

```powershell
python cli/decrypt.py jwe -k @aes256.key -d @token.jwe
```

- Fernet은 토큰 생성 시각을 함께 보여줍니다. `--ttl 3600`을 주면 만료된 토큰을 오류로 처리합니다.
- JWE는 헤더의 `alg`가 RSA 계열이면 `--private-key`, `dir`·`A128KW`·`A192KW`·`A256KW`면 `-k`를 씁니다. 
- `jwt`는 서명된 JWT(3부분)의 페이로드를 출력하고, 헤더와 발급·만료 시각을 stderr에 보여줍니다. 키를 주면 서명을 확인하고, 맞지 않으면 오류(종료 코드 1)로 끝납니다. 키 없이 실행하면 내용만 보여주고 서명은 확인하지 않았다고 알립니다. ES256/384/512는 EC 공개키(SPKI PEM·인증서·JWK)나 EC 개인키(SEC1 `EC PRIVATE KEY`·PKCS#8)로 확인합니다. EdDSA 서명 확인은 지원하지 않습니다.

### 공동·금융인증서 개인키 (signPri.key)

공동인증서(구 공인인증서) 폴더의 `signPri.key`, `kmPri.key`를 인증서 비밀번호로 풀어 RSA 개인키로 씁니다.

```powershell
python cli/decrypt.py rsa --private-key @signPri.key --passphrase - --rsa-padding pkcs1v15 -d @data.b64
```

- 지원 형식: seedCBCWithSHA1(OID 1.2.410.200004.1.15)과 PBES2(PBKDF2 + SEED-CBC). KISA 공개 규격대로 만든 표본으로 검증했고, 실제 발급 인증서 파일로는 시험하지 않았습니다.
- 인증서 비밀번호는 `--passphrase -`로 프롬프트 입력을 권합니다.

### 결과 해석 (형식·압축·hexdump)

단건 복호화 뒤 결과가 어떤 형식인지 stderr에 알려줍니다(예: `[i] 결과 형식: gzip 압축 (--decompress로 풀 수 있습니다)`).

```powershell
python cli/decrypt.py sym -k @key.hex -i @iv.hex -d @data.b64 --decompress -o result.json
```

```powershell
python cli/decrypt.py sym -k @key.hex -i @iv.hex -d @data.b64 --out-format hexdump
```

`--decompress`만 쓰면 gzip·zlib을 자동 판별합니다. raw deflate는 `--decompress deflate`입니다.

### 입력 규칙

| 형태 | 의미 |
|---|---|
| `값` | 직접 입력 |
| `@경로` | 파일에서 읽기 (`--data-binary`를 주면 암호문 파일을 원시 바이너리로 읽음) |
| `-` | 표준입력에서 읽기 |

출력은 `--out-format text|hex|base64`, 파일로 저장하려면 `-o out.bin`을 씁니다.

## HTML

`web/decrypt.html`을 브라우저로 열면 됩니다. 탭에서 대칭키 / RSA 개인키 / 하이브리드 / 비밀번호 / 자동 탐색을 고릅니다.

- 자동 탐색 탭은 CLI `auto`와 같은 규칙으로 후보를 찾고, "이 설정으로 복호화"를 누르면 해당 탭으로 설정을 옮겨 바로 복호화합니다.
- "IV가 암호문 앞에 붙어 있음", "여러 건 일괄 처리(한 줄에 하나)"를 체크해 CLI의 `--iv-prefix`, `--lines`와 같은 처리를 할 수 있습니다.

- 토큰 탭은 JWT·JWE·Fernet을 자동 구분합니다. JWT는 키 없이도 내용을 보여주고(UNVERIFIED 도장), 비밀키나 공개키를 넣으면 서명을 확인합니다(VALIDATED / VOID). JWE의 alg가 RSA면 개인키 입력란을, JWT가 RS·PS·ES 계열이면 공개키 입력란을 보여줍니다.
- 자동 탐색은 진행률 막대를 보여주고, 진행 중에 버튼을 다시 누르거나 `Esc`를 누르면 중단합니다. 중단해도 그때까지 찾은 후보는 보여줍니다.
- 대칭키 탭의 "키 유도"로 키 = 해시(입력값) 방식을, "끝에 HMAC이 붙어 있음"으로 HMAC 검증을 씁니다.
- 결과 칸은 형식(gzip·JSON 등)을 알려주고, "압축 해제"·"Hexdump" 버튼으로 결과를 해석합니다.
- 공동·금융인증서 `signPri.key`와 PKCS#12(`.pfx`·`.p12`)는 RSA 개인키의 "파일 열기"로 불러오고 비밀번호를 패스프레이즈에 넣습니다.
- 대칭키·RSA·하이브리드·비밀번호 탭은 결과 아래에 같은 설정의 CLI 명령을 보여줍니다. 키·비밀번호는 넣지 않아 실행할 때 프롬프트로 묻고, IV 같은 값은 `"<IV>"` 자리표시자로 둡니다.
- CBC·ECB에서 패딩 오류가 나면 패딩 없이 한 번 더 풀어 원인을 좁혀 줍니다: 패딩 방식만 다른지(zero·x923 등, 또는 none), 키·알고리즘이 틀렸는지. CBC 복호화가 성공했는데 첫 블록만 깨져 있으면 "IV가 틀린 것 같다"고 경고하고 ESTIMATED 도장을 찍습니다. CLI도 같은 규칙으로 stderr에 알립니다.
- 좁은 화면(한 단 배치)에서는 실행한 뒤 결과 위치로 화면을 옮깁니다.
- 파일은 "파일 열기" 버튼 대신 끌어다 놓아도 됩니다. 키 칸 위에 놓으면 키로, 그 밖에 놓으면 암호문(토큰) 칸으로 들어갑니다. 파일은 브라우저 안에서만 읽습니다.
- 엔진(`web/decrypt-core.js`)은 순수 JavaScript로 구현했고, 외부 라이브러리를 쓰지 않습니다.
- CSP(`connect-src 'none'`)로 외부 연결을 막아 두었습니다. 입력한 키와 데이터는 페이지 밖으로 나가지 않습니다.
- WebCrypto가 있으면 해시·PBKDF2 계산에만 쓰고, 없으면(예: `http://` 사내 서버) 순수 JS로 계산합니다.
- 입력값의 바이트 길이를 바로 보여주고, 알고리즘에 맞지 않는 길이면 빨간색으로 표시합니다.
- 비밀번호 탭은 암호문이 `Salted__`로 시작하면 솔트를 자동으로 표시하고, 복호화 뒤 유도된 키·IV를 보여줍니다.
- `Ctrl+Enter`로 복호화합니다.

화면을 고칠 때는 `web/template.html`과 `web/decrypt-core.js`를 수정한 뒤 다시 빌드합니다.

```powershell
python web/build.py
```

## 테스트

CLI와 HTML 엔진이 같은 벡터를 모두 복호화하는지 확인합니다. 벡터는 구현과 독립된 기준으로 만듭니다.

- Node.js 내장 crypto(OpenSSL): AES, ARIA, Camellia, SM4, 3DES, GCM, CCM, KW, ChaCha20 계열, RSA
- Python `cryptography` 네이티브 API: SEED, Blowfish, IDEA, DES, RC4
- 실제 `openssl enc` 결과(`tests/fixtures/openssl_enc.json`, OpenSSL 3.5로 생성): 비밀번호 방식 26건. 복호화 결과뿐 아니라 유도된 키·IV까지 OpenSSL 출력과 비교합니다. 다시 만들려면 `python tests/gen_openssl_fixtures.py`
- 추가 기능(`tests/gen_extra_cases.py`): Fernet은 `cryptography.fernet`, JWE는 RFC 7516/7518 절차를 `cryptography` 기본 연산으로 조립해 만든 토큰, 구형 암호화 PEM·PBES2+ARIA 개인키는 OpenSSL(Node)이 만든 키로 검증합니다.
- 자동 탐색·IV 위치(`tests/gen_auto_cases.py`): 알려진 설정으로 암호화한 19건에서 기대한 설정이 1순위인지, JS 엔진이 Python과 같은 순위·점수를 내는지 비교합니다.
- 공개 표준 벡터: RFC 7914(scrypt), FIPS 197, RFC 5794(ARIA), RFC 4269(SEED), RFC 3713(Camellia), SM4 표준, XChaCha20 초안

```powershell
python tests/run_all.py
```

## 제한 사항

- JWE의 ECDH-ES·PBES2 키 관리 방식과 JSON Serialization은 지원하지 않습니다.
- 자동 탐색은 키를 아는 경우의 설정 조합만 시도합니다. 키·비밀번호를 모르는 암호문을 푸는 기능은 없습니다.
- Argon2, bcrypt 기반 KDF는 지원하지 않습니다.
- HTML 버전의 scrypt는 메모리 512MB(N·r 기준) 이하만 처리합니다. 더 큰 값은 CLI를 쓰세요.
- HTML 엔진의 GCM·RSA는 BigInt로 계산합니다. 수십 MB 이상의 큰 데이터는 CLI가 빠릅니다.

## 라이선스

MIT
