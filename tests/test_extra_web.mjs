// 추가 기능 JS 엔진 테스트: Fernet, JWE, HMAC, 키 해시, 압축·형식·hexdump, 구형 PEM, NPKI·PBES2(SEED/ARIA)
// 실행: node tests/test_extra_web.mjs
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const C = createRequire(import.meta.url)(join(here, "..", "web", "decrypt-core.js"));
const V = JSON.parse(readFileSync(join(here, "vectors_extra.json"), "utf8"));
const NV = JSON.parse(readFileSync(join(here, "vectors_node.json"), "utf8"));
const H = C.fromHex, hex = C.toHex;
const fails = [];
let total = 0;
const check = (name, got, want) => { total++; if (JSON.stringify(got) !== JSON.stringify(want)) fails.push(`${name}: got ${JSON.stringify(got).slice(0, 90)} want ${JSON.stringify(want).slice(0, 90)}`); };
const guard = async (name, fn) => { try { await fn(); } catch (e) { total++; fails.push(`${name}: ${e.message}`); } };
const mustFail = async (name, fn) => { total++; try { await fn(); fails.push(`${name}: 오류가 나야 하는데 통과함`); } catch (e) { if (!(e instanceof C.DecryptError)) fails.push(`${name}: 예상 밖 오류 ${e}`); } };

const rsaKey = await C.loadPrivateKey(V.rsaPem);
for (const c of V.fernet) {
  await guard(c.name, () => {
    const r = C.fernetDecrypt(C.b64url(c.key), c.token);
    check(c.name, hex(r.plain), c.plain); check(c.name + " ts", r.timestamp, c.ts);
  });
}
await mustFail("fernet wrong key", () => C.fernetDecrypt(new Uint8Array(32), V.fernet[0].token));
for (const c of V.jwe) {
  await guard("jwe " + c.name, async () => {
    const r = await C.jweDecrypt(c.token, c.rsa ? { rsaKey } : { key: H(c.key) });
    check("jwe " + c.name, hex(r.plain), c.plain);
  });
}
await mustFail("jwe tampered", () => C.jweDecrypt(V.jweTampered.token, { key: H(V.jweTampered.key) }));

for (const c of V.hmac) {
  await guard("hmac " + c.name, () => {
    const d = H(c.data), L = c.macLen || C.hmacLen(c.hash);
    const rest = d.subarray(0, d.length - L), mac = d.subarray(d.length - L);
    const s = C.splitLayout(rest, { ivLen: c.ivPrefix || 0 });
    const iv = c.ivPrefix ? s.iv : H(c.iv);
    const msg = { all: rest, "iv-ct": new Uint8Array([...iv, ...s.body]), ct: s.body }[c.scope];
    C.hmacVerify(c.hash, H(c.hmacKey), msg, mac);
    check("hmac " + c.name, hex(C.symDecrypt("aes", H(c.key), iv, s.body, { mode: "cbc" })), c.plain);
  });
}
await mustFail("hmac wrong key", () => C.hmacVerify("sha256", new Uint8Array(32), H(V.hmac[0].data).subarray(0, 10), H(V.hmac[0].data).subarray(-32)));

for (const c of V.keyHash) {
  await guard("keyhash " + c.name, () => {
    const key = C.hashKey(c.alg, C.utf8(c.keyText), c.hash, c.len || undefined);
    check("keyhash " + c.name, hex(C.symDecrypt(c.alg, key, H(c.iv), H(c.data), { mode: "cbc" })), c.plain);
  });
}
{
  const a = V.autoKeyHash;
  const keys = [...C.variants(a.keyText, "auto", ["hex", "base64", "utf8"], "key"), ...C.keyHashVariants(C.utf8(a.keyText))];
  const { found, tried } = await C.autoSearch(C.variants(a.data, "auto", ["hex", "base64"], "data"), { keys });
  check("auto keyhash parity", [tried, found.slice(0, 5).map((r) => [r.alg, r.mode, r.ivSrc, r.keyEnc, r.score])], [a.py.tried, a.py.top]);
  check("auto keyhash command", C.autoCommand(found[0]), a.command);
}

for (const c of V.format) check("format " + c.want, C.detectFormat(H(c.data)), c.want);
for (const c of V.compress) await guard("decompress " + c.kind, async () => check("decompress " + c.kind, hex((await C.decompress(H(c.data), c.kind)).data), c.plain));
await guard("decompress auto", async () => check("decompress auto", (await C.decompress(H(V.compress[1].data))).kind, "zlib"));
check("hexdump", C.hexdump(H(V.hexdump.data)), V.hexdump.want);

// 구형 암호화 PEM, PBES2 + ARIA, NPKI(바이너리 DER을 base64로 붙여넣은 경우)
const hv = NV.rsa.find((v) => v.kind === "rsa");
for (const name of ["legacyAes", "legacy3des", "ariaPkcs8"]) {
  await guard(name, async () => {
    const k = await C.loadPrivateKey(NV.keys[name], "test-pass");
    check(name, hex(await C.rsaDecrypt(k, H(hv.data), hv.rsaPadding)), hv.plain);
  });
}
await mustFail("legacy wrong pass", () => C.loadPrivateKey(NV.keys.legacyAes, "nope"));
for (const name of ["seedSha1", "pbes2Seed"]) {
  await guard("npki " + name, async () => {
    const k = await C.loadPrivateKey(C.toB64(H(V.npki[name])), V.npki.password);
    check("npki " + name, hex(await C.rsaDecrypt(k, H(V.npki.probe), "oaep-sha256")), V.npki.probePlain);
  });
}
await mustFail("npki wrong pass", () => C.loadPrivateKey(C.toB64(H(V.npki.seedSha1)), "wrong"));

// JWT(JWS) 서명 확인
for (const c of V.jwt) {
  await guard("jwt " + c.name, async () => {
    const j = C.jwsParse(c.token);
    check("jwt " + c.name + " payload", hex(j.payload), c.payload);
    const opts = c.secret ? { key: C.utf8(c.secret) } : { pub: await C.loadPublicKey(c.pub) };
    check("jwt " + c.name, await C.jwsVerify(j, opts), true);
  });
}
for (const c of V.jwtBad) {
  await mustFail("jwt bad " + c.name, async () => C.jwsVerify(C.jwsParse(c.token), c.secret ? { key: C.utf8(c.secret) } : { pub: await C.loadPublicKey(c.pub) }));
}
await mustFail("ec key for rsa decrypt", () => C.loadPrivateKey(V.ecPrivPem));

// IV만 틀린 CBC: 성공하지만 경고
await guard("ivWarn", async () => {
  const w = V.ivWarn, [k, bad, good, d] = [w.key, w.iv, w.good_iv, w.data].map((x) => C.decode(x, "hex", "x"));
  check("ivWarn 틀린 IV", C.cbcIvWarning("aes", "cbc", C.symDecrypt("aes", k, bad, d, { mode: "cbc" })).includes("IV가 틀린"), true);
  check("ivWarn 맞는 IV", C.cbcIvWarning("aes", "cbc", C.symDecrypt("aes", k, good, d, { mode: "cbc" })), "");
});
// 패딩 오류 진단
for (const c of V.padDiag) {
  await guard("padDiag " + c.name, async () => {
    const [k, iv, d] = [c.key, c.iv, c.data].map((x) => C.decode(x, "hex", "x"));
    let msg = "";
    try { C.symDecrypt("aes", k, iv, d, { mode: "cbc" }); } catch (e) { msg = e.message; }
    check("padDiag " + c.name + " 패딩 오류", /패딩 오류/.test(msg), true);
    check("padDiag " + c.name, C.diagnosePadding("aes", k, iv, d, { mode: "cbc" }).includes(c.expect), true);
  });
}
// PKCS#12(.pfx): 파일 열기로 넣으면 base64가 된다
for (const c of V.pfx) {
  await guard("pfx " + c.name, async () => {
    const k = await C.loadPrivateKey(C.toB64(H(c.data)), c.password);
    check("pfx " + c.name, hex(await C.rsaDecrypt(k, H(V.npki.probe), "oaep-sha256")), V.npki.probePlain);
  });
}
await mustFail("pfx wrong pass", () => C.loadPrivateKey(C.toB64(H(V.pfx[0].data)), "nope"));
await mustFail("pfx legacy wrong pass", () => C.loadPrivateKey(C.toB64(H(V.pfx[1].data)), "nope"));
// 자동 탐색 진행률·중단
{
  const a = V.autoKeyHash;
  const keys = [...C.variants(a.keyText, "auto", ["hex", "base64", "utf8"], "key"), ...C.keyHashVariants(C.utf8(a.keyText))];
  const datas = C.variants(a.data, "auto", ["hex", "base64"], "data");
  let last = null;
  const full = await C.autoSearch(datas, { keys, onProgress: (d, t) => { last = [d, t]; } });
  check("auto progress end", last && last[0] === last[1] && last[1] === full.total, true);
  check("auto not cancelled", full.cancelled, false);
  const signal = { aborted: true };
  const cut = await C.autoSearch(datas, { keys, signal, onProgress: () => {} });
  check("auto cancelled", cut.cancelled && cut.tried < full.tried, true);
}

console.log(`${total - fails.length}/${total} 통과`);
for (const f of fails) console.log("  FAIL", f);
process.exit(fails.length ? 1 : 0);
