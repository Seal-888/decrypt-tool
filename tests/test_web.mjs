// HTML용 JS 엔진 테스트: CLI와 같은 벡터를 decrypt-core.js가 모두 복호화하는지 확인
// 실행: node tests/test_web.mjs
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const C = createRequire(import.meta.url)(join(here, "..", "web", "decrypt-core.js"));
const b = (v, k) => (v[k] !== undefined && v[k] !== null ? C.fromHex(v[k]) : null);
const fails = [];
let total = 0;

function check(name, got, want) {
  total++;
  if (C.toHex(got) !== C.toHex(want)) fails.push(`${name}: got ${C.toHex(got).slice(0, 64)} want ${C.toHex(want).slice(0, 64)}`);
}
function tryRun(name, fn) {
  try { return fn(); } catch (e) { total++; fails.push(`${name}: ${e.message}`); return undefined; }
}

const sets = ["vectors_node.json", "vectors_py.json"].map((f) => JSON.parse(readFileSync(join(here, f), "utf8")));
for (const vs of sets) {
  for (const v of vs.sym) {
    const opts = { mode: v.mode || "cbc", padding: v.padding || "pkcs7", tag: b(v, "tag"), aad: b(v, "aad"), counter: v.counter || 0 };
    const want = b(v, "plain");
    const got = tryRun(v.name, () => C.symDecrypt(v.alg, b(v, "key"), b(v, "iv") || new Uint8Array(0), b(v, "data"), opts));
    if (got) check(v.name, got, want);
    if (v.tag) {
      const t = b(v, "tag"), d = new Uint8Array([...b(v, "data"), ...t]);
      const got2 = tryRun(v.name + " (tag appended)", () => C.symDecrypt(v.alg, b(v, "key"), b(v, "iv"), d, { ...opts, tag: null, tagLen: t.length }));
      if (got2) check(v.name + " (tag appended)", got2, want);
    }
  }
}

const nv = sets[0];
for (const kn of ["pkcs8", "pkcs1", "encPkcs8"]) {
  let key;
  try { key = await C.loadPrivateKey(nv.keys[kn], kn === "encPkcs8" ? nv.keys.passphrase : ""); }
  catch (e) { total++; fails.push(`load ${kn}: ${e.message}`); continue; }
  for (const v of nv.rsa) {
    try {
      let got;
      if (v.kind === "rsa") got = await C.rsaDecrypt(key, b(v, "data"), v.rsaPadding);
      else {
        const k = await C.rsaDecrypt(key, b(v, "encKey"), v.rsaPadding);
        got = C.symDecrypt(v.alg, k, b(v, "iv"), b(v, "data"), { mode: v.mode });
      }
      check(`${v.name} [${kn}]`, got, b(v, "plain"));
    } catch (e) { total++; fails.push(`${v.name} [${kn}]: ${e.message}`); }
  }
}

// 비밀번호 방식: 실제 openssl enc 결과(fixture) + Node 생성 벡터
const fx = JSON.parse(readFileSync(join(here, "fixtures", "openssl_enc.json"), "utf8"));
for (const c of fx.cases) {
  try {
    const { plain, info } = await C.passwordDecrypt(c.alg, C.utf8(c.password), C.decode(c.data), { kdf: c.kdf, hash: c.hash, iterations: c.iter, keyLen: c.keyLen, mode: c.mode || "cbc" });
    check("openssl " + c.name, plain, C.fromHex(c.plain));
    check("openssl " + c.name + " (key)", new Uint8Array([...info.key, ...info.iv]), C.fromHex(c.expectKey + c.expectIv));
  } catch (e) { total++; fails.push(`openssl ${c.name}: ${e.message}`); }
}
for (const v of nv.password) {
  try {
    const { plain } = await C.passwordDecrypt(v.alg, C.utf8(v.password), b(v, "data"), {
      salt: b(v, "salt"), iv: b(v, "iv"), kdf: v.kdf, hash: v.hash, iterations: v.iter, keyLen: v.keyLen, mode: v.mode || "cbc",
      scryptN: v.scryptN, scryptR: v.scryptR, scryptP: v.scryptP });
    check(v.name, plain, b(v, "plain"));
  } catch (e) { total++; fails.push(`${v.name}: ${e.message}`); }
}
total++;
try { await C.passwordDecrypt("aes", C.utf8("wrong-password"), C.decode(fx.cases[0].data), { kdf: "evp", hash: "md5" }); fails.push("wrong password: 통과함"); }
catch (e) { if (!(e instanceof C.DecryptError)) fails.push(`wrong password: 예상 밖 오류 ${e}`); }

// 오류가 나야 하는 경우
for (const [name, fn] of [
  ["wrong key cbc", () => C.symDecrypt("aes", new Uint8Array(16).fill(1), new Uint8Array(16), Uint8Array.from({ length: 32 }, (_, i) => i))],
  ["tampered gcm", () => C.symDecrypt("aes", new Uint8Array(16), new Uint8Array(12), new Uint8Array(20), { mode: "gcm" })],
  ["bad key len", () => C.symDecrypt("seed", new Uint8Array(24), new Uint8Array(16), new Uint8Array(16))],
]) {
  total++;
  try { fn(); fails.push(`${name}: 오류가 나야 하는데 통과함`); } catch (e) { if (!(e instanceof C.DecryptError)) fails.push(`${name}: 예상 밖 오류 ${e}`); }
}
// 잘못된 패스프레이즈
total++;
try { await C.loadPrivateKey(nv.keys.encPkcs8, "wrong"); fails.push("wrong passphrase: 통과함"); } catch (e) { /* ok */ }

// IV·태그 위치 (splitLayout)
const av = JSON.parse(readFileSync(join(here, "vectors_auto.json"), "utf8"));
for (const c of av.layout) {
  tryRun("layout " + c.name, () => {
    const ivLen = c.ivPrefix === "auto" ? C.naturalIvLen(c.alg, c.mode) : Number(c.ivPrefix);
    const tagLen = c.tagPos === "after-iv" ? 16 : 0;
    const s = C.splitLayout(C.fromHex(c.data), { ivLen, tagLen, tagPos: c.tagPos });
    const got = C.symDecrypt(c.alg, C.fromHex(c.key), s.iv, s.body, { mode: c.mode, tag: s.tag, aad: c.aad ? C.utf8(c.aad) : null });
    check("layout " + c.name, got, C.fromHex(c.plain));
  });
}

// 자동 탐색: 기대한 1순위 + Python과 같은 순위·점수
for (const c of av.auto) {
  try {
    const datas = C.variants(c.data.trim(), "auto", ["hex", "base64"], "data");
    const opts = c.kind === "key"
      ? { keys: C.variants(c.key, c.keyEnc, ["hex", "base64", "utf8"], "key"), iv: c.iv ? C.fromHex(c.iv) : null }
      : { password: C.utf8(c.password) };
    const { found, tried } = await C.autoSearch(datas, opts);
    total++;
    const top = found[0];
    const bad = top ? Object.entries(c.expect).filter(([k, v]) => top[k] !== v) : [["후보 없음", ""]];
    if (bad.length || C.toHex(top.plain) !== c.plain) fails.push(`auto ${c.name}: ${JSON.stringify(bad)}`);
    total++;
    const sig = found.slice(0, 5).map((r) => [r.alg, r.mode, r.ivSrc, r.kind === "key" ? r.ivLen : null, r.kind === "key" ? r.tagPos : null, r.score, C.toHex(r.plain)]);
    if (tried !== c.py.tried || JSON.stringify(sig) !== JSON.stringify(c.py.top)) fails.push(`auto parity ${c.name}: JS tried=${tried} ${JSON.stringify(sig.map((s) => s.slice(0, 6)))} / PY tried=${c.py.tried} ${JSON.stringify(c.py.top.map((s) => s.slice(0, 6)))}`);
  } catch (e) { total++; fails.push(`auto ${c.name}: ${e.message}`); }
}

console.log(`${total - fails.length}/${total} 통과`);
for (const f of fails) console.log("  FAIL", f);
process.exit(fails.length ? 1 : 0);
