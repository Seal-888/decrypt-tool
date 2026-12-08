// 테스트 벡터 생성기 (Node.js 내장 crypto = OpenSSL을 독립 기준으로 사용)
// 실행: node tests/gen_vectors_node.mjs  → tests/vectors_node.json
import crypto from "node:crypto";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const rnd = (n) => crypto.randomBytes(n);
const hex = (b) => Buffer.from(b).toString("hex");
const LENS = [0, 7, 16, 45];
const out = [];

function push(v) { out.push(Object.fromEntries(Object.entries(v).map(([k, x]) => [k, Buffer.isBuffer(x) ? hex(x) : x]))); }

function blockVectors(alg, prefixes, keyLens, modes, bs) {
  for (const kl of keyLens) {
    for (const mode of modes) {
      const name = prefixes(kl, mode);
      for (const len of LENS) {
        const key = rnd(kl), iv = mode === "ecb" ? Buffer.alloc(0) : rnd(bs);
        const plain = rnd(len);
        const c = crypto.createCipheriv(name, key, mode === "ecb" ? null : iv);
        const data = Buffer.concat([c.update(plain), c.final()]);
        push({ name: `${name} len${len}`, alg, mode, padding: "pkcs7", key, iv, data, plain });
      }
    }
  }
}

const M16 = ["ecb", "cbc", "cfb", "cfb8", "ofb", "ctr"];
blockVectors("aes", (k, m) => `aes-${k * 8}-${m}`, [16, 24, 32], M16, 16);
blockVectors("aria", (k, m) => `aria-${k * 8}-${m}`, [16, 24, 32], M16, 16);
blockVectors("camellia", (k, m) => `camellia-${k * 8}-${m}`, [16, 24, 32], M16, 16);
blockVectors("sm4", (k, m) => `sm4-${m}`, [16], M16.filter((m) => m !== "cfb8"), 16);
blockVectors("3des", (k, m) => (k === 24 ? `des-ede3-${m === "cfb" ? "cfb" : m}` : `des-ede-${m}`), [24], ["ecb", "cbc", "cfb", "cfb8", "ofb"], 8);
blockVectors("3des", (k, m) => `des-ede-${m}`, [16], ["ecb", "cbc", "cfb", "ofb"], 8);

// GCM (AES, ARIA): 12바이트 IV, 임의 길이 IV, 잘린 태그, AAD
for (const [alg, kls] of [["aes", [16, 24, 32]], ["aria", [16, 24, 32]]]) {
  for (const kl of kls) {
    for (const [ivLen, tagLen, aadLen] of [[12, 16, 0], [12, 16, 20], [16, 12, 5], [8, 16, 0]]) {
      const key = rnd(kl), iv = rnd(ivLen), plain = rnd(37), aad = rnd(aadLen);
      const c = crypto.createCipheriv(`${alg}-${kl * 8}-gcm`, key, iv, { authTagLength: tagLen });
      if (aadLen) c.setAAD(aad);
      const data = Buffer.concat([c.update(plain), c.final()]);
      push({ name: `${alg}-${kl * 8}-gcm iv${ivLen} tag${tagLen} aad${aadLen}`, alg, mode: "gcm", key, iv, data, tag: c.getAuthTag(), aad, plain });
    }
  }
}

// CCM (AES, ARIA)
for (const alg of ["aes", "aria"]) {
  for (const [ivLen, tagLen, aadLen] of [[13, 16, 0], [12, 8, 11], [7, 4, 0]]) {
    const key = rnd(16), iv = rnd(ivLen), plain = rnd(29), aad = rnd(aadLen);
    const c = crypto.createCipheriv(`${alg}-128-ccm`, key, iv, { authTagLength: tagLen });
    if (aadLen) c.setAAD(aad, { plaintextLength: plain.length });
    const data = Buffer.concat([c.update(plain), c.final()]);
    push({ name: `${alg}-128-ccm iv${ivLen} tag${tagLen} aad${aadLen}`, alg, mode: "ccm", key, iv, data, tag: c.getAuthTag(), aad, plain });
  }
}

// AES Key Wrap (RFC 3394)
for (const kl of [16, 24, 32]) {
  const kek = rnd(kl), plain = rnd(32);
  const c = crypto.createCipheriv(`id-aes${kl * 8}-wrap`, kek, Buffer.from("A6A6A6A6A6A6A6A6", "hex"));
  const data = Buffer.concat([c.update(plain), c.final()]);
  push({ name: `aes-${kl * 8}-kw`, alg: "aes", mode: "kw", key: kek, iv: Buffer.alloc(0), data, plain });
}

// ChaCha20 (OpenSSL: 16바이트 IV = counter(LE 4) + nonce 12)
for (const len of [0, 64, 130]) {
  const key = rnd(32), iv = rnd(16), plain = rnd(len);
  const c = crypto.createCipheriv("chacha20", key, iv);
  push({ name: `chacha20 iv16 len${len}`, alg: "chacha20", key, iv, data: Buffer.concat([c.update(plain), c.final()]), plain });
}
// ChaCha20 12바이트 nonce + counter 1 → OpenSSL 16바이트 IV로 변환해서 생성
{
  const key = rnd(32), nonce = rnd(12), plain = rnd(90);
  const iv16 = Buffer.concat([Buffer.from([1, 0, 0, 0]), nonce]);
  const c = crypto.createCipheriv("chacha20", key, iv16);
  push({ name: "chacha20 nonce12 counter1", alg: "chacha20", key, iv: nonce, counter: 1, data: Buffer.concat([c.update(plain), c.final()]), plain });
}
// ChaCha20-Poly1305
for (const aadLen of [0, 12]) {
  const key = rnd(32), iv = rnd(12), plain = rnd(50), aad = rnd(aadLen);
  const c = crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 });
  if (aadLen) c.setAAD(aad);
  const data = Buffer.concat([c.update(plain), c.final()]);
  push({ name: `chacha20-poly1305 aad${aadLen}`, alg: "chacha20-poly1305", key, iv, data, tag: c.getAuthTag(), aad, plain });
}

// RSA: 직접 복호화 + 하이브리드
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const pkcs8 = privateKey.export({ type: "pkcs8", format: "pem" });
const pkcs1 = privateKey.export({ type: "pkcs1", format: "pem" });
const encPkcs8 = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "test-pass" });
// 구형 OpenSSL 암호화 PEM(Proc-Type: 4,ENCRYPTED)과 PBES2 + ARIA
const legacyAes = privateKey.export({ type: "pkcs1", format: "pem", cipher: "aes-256-cbc", passphrase: "test-pass" });
const legacy3des = privateKey.export({ type: "pkcs1", format: "pem", cipher: "des-ede3-cbc", passphrase: "test-pass" });
const ariaPkcs8 = privateKey.export({ type: "pkcs8", format: "pem", cipher: "aria-256-cbc", passphrase: "test-pass" });
const rsaPads = {
  "oaep-sha1": { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" },
  "oaep-sha256": { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
  "oaep-sha384": { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha384" },
  "oaep-sha512": { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha512" },
  "pkcs1v15": { padding: crypto.constants.RSA_PKCS1_PADDING },
};
const rsa = [];
for (const [pad, opt] of Object.entries(rsaPads)) {
  const plain = Buffer.from(`RSA ${pad} 평문 테스트`, "utf8");
  rsa.push({ name: `rsa ${pad}`, kind: "rsa", rsaPadding: pad, data: hex(crypto.publicEncrypt({ key: publicKey, ...opt }, plain)), plain: hex(plain) });
}
// 하이브리드: RSA-OAEP-SHA256으로 AES-256 키를 감싸고 AES-256-GCM으로 본문 암호화
{
  const aesKey = rnd(32), iv = rnd(12), plain = Buffer.from("하이브리드 복호화 테스트 문장입니다.", "utf8");
  const c = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
  const data = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  rsa.push({ name: "hybrid oaep-sha256 + aes-256-gcm", kind: "hybrid", rsaPadding: "oaep-sha256",
    encKey: hex(crypto.publicEncrypt({ key: publicKey, ...rsaPads["oaep-sha256"] }, aesKey)),
    alg: "aes", mode: "gcm", iv: hex(iv), data: hex(data), plain: hex(plain) });
}
// 하이브리드: PKCS#1 v1.5로 ARIA-128 키를 감싸고 ARIA-128-CBC로 본문 암호화
{
  const k = rnd(16), iv = rnd(16), plain = Buffer.from("ARIA hybrid test", "utf8");
  const c = crypto.createCipheriv("aria-128-cbc", k, iv);
  rsa.push({ name: "hybrid pkcs1v15 + aria-128-cbc", kind: "hybrid", rsaPadding: "pkcs1v15",
    encKey: hex(crypto.publicEncrypt({ key: publicKey, ...rsaPads.pkcs1v15 }, k)),
    alg: "aria", mode: "cbc", iv: hex(iv), data: hex(Buffer.concat([c.update(plain), c.final()])), plain: hex(plain) });
}

// 비밀번호 + 솔트(따로 전달) 방식: Node의 pbkdf2Sync / scryptSync로 키를 만들어 암호화
const password = [];
{
  const pw = "node-비밀번호", salt = rnd(16), iv = rnd(12), plain = Buffer.from("scrypt + AES-256-GCM 테스트", "utf8");
  const key = crypto.scryptSync(Buffer.from(pw, "utf8"), salt, 32, { N: 16384, r: 8, p: 1 });
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  password.push({ name: "scrypt N16384 + aes-256-gcm (IV 직접)", password: pw, salt: hex(salt), iv: hex(iv), kdf: "scrypt", scryptN: 16384, scryptR: 8, scryptP: 1,
    alg: "aes", mode: "gcm", data: hex(Buffer.concat([c.update(plain), c.final(), c.getAuthTag()])), plain: hex(plain) });
}
{
  const pw = "pbkdf2-pass", salt = rnd(8), plain = Buffer.from("PBKDF2-SHA512 key+iv derive, aes-128-cbc", "utf8");
  const m = crypto.pbkdf2Sync(pw, salt, 50000, 32, "sha512");
  const c = crypto.createCipheriv("aes-128-cbc", m.subarray(0, 16), m.subarray(16, 32));
  password.push({ name: "pbkdf2-sha512 50000 + aes-128-cbc (IV 유도)", password: pw, salt: hex(salt), kdf: "pbkdf2", hash: "sha512", iter: 50000, keyLen: 16,
    alg: "aes", mode: "cbc", data: hex(Buffer.concat([c.update(plain), c.final()])), plain: hex(plain) });
}
{
  const pw = "chacha-pass", salt = rnd(16), iv = rnd(12), plain = Buffer.from("PBKDF2-SHA1 + ChaCha20-Poly1305", "utf8");
  const key = crypto.pbkdf2Sync(pw, salt, 1000, 32, "sha1");
  const c = crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 });
  password.push({ name: "pbkdf2-sha1 1000 + chacha20-poly1305 (IV 직접)", password: pw, salt: hex(salt), iv: hex(iv), kdf: "pbkdf2", hash: "sha1", iter: 1000,
    alg: "chacha20-poly1305", data: hex(Buffer.concat([c.update(plain), c.final(), c.getAuthTag()])), plain: hex(plain) });
}

writeFileSync(join(here, "vectors_node.json"), JSON.stringify({ sym: out, rsa, password, keys: { pkcs8, pkcs1, encPkcs8, legacyAes, legacy3des, ariaPkcs8, passphrase: "test-pass" } }, null, 1));
console.log(`sym ${out.length}개, rsa ${rsa.length}개, password ${password.length}개 생성`);
