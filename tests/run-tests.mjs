// Tests extract the REAL pure logic from index.html (<script id="core">) — no copy to drift.
import { readFileSync } from "node:fs";
import assert from "node:assert";
const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
const core = html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const m = { exports: {} };
new Function("module", "exports", core)(m, m.exports);
const S = m.exports;
let n = 0; const t = (name, fn) => { fn(); n++; console.log("✓", name); };
const at = async (name, fn) => { await fn(); n++; console.log("✓", name); };
// deterministic rng for generator tests
let seed = 42; const rng = (max) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % max; };

t("common password is very weak", () => {
  assert.equal(S.passwordStrength("password").score, 0);
  assert.equal(S.passwordStrength("123456").score, 0);
});
t("long mixed password is strong/excellent", () => {
  assert.ok(S.passwordStrength("Xk9!mQ2#vL8$pR4&zN7@").score >= 3);
});
t("sequence + year penalised with findings", () => {
  const r = S.passwordStrength("abcd2024!XYZ");
  assert.ok(r.findings.some((f) => /sequence/i.test(f.text)));
  assert.ok(r.findings.some((f) => /year/i.test(f.text)));
});
t("generator honours length + classes", () => {
  const pw = S.generatePassword(24, { upper: true, lower: true, digit: true, symbol: true }, rng);
  assert.equal(pw.length, 24);
  assert.match(pw, /[A-Z]/); assert.match(pw, /[a-z]/); assert.match(pw, /[0-9]/); assert.match(pw, /[^A-Za-z0-9]/);
  assert.match(S.generatePassphrase(5, rng), /^(\w+-){5}\d{2}$/);
});
t("phishing: brand impersonation + IP + @ trick scores high", () => {
  const r = S.analyzeURL("http://paypal.secure-login.example-top.xyz@185.220.10.4:8080/account/update.zip");
  assert.ok(r.score >= 60, "score " + r.score);
  assert.ok(r.findings.length >= 4);
});
t("legit URL scores low", () => {
  const r = S.analyzeURL("https://www.paypal.com/signin");
  assert.ok(r.score < 15, "score " + r.score + " " + JSON.stringify(r.findings));
});
t("invalid URL flagged, shortener + punycode flagged", () => {
  assert.equal(S.analyzeURL("not a url").score, 100);
  assert.ok(S.analyzeURL("https://bit.ly/abc").score >= 20);
  assert.ok(S.analyzeURL("https://xn--pple-43d.com/").score >= 25);
});
t("headers: full set = A, empty = F, weak CSP warned", () => {
  assert.equal(S.gradeHeaders(S.RECOMMENDED_HEADERS).grade, "A");
  assert.equal(S.gradeHeaders("content-type: text/html").grade, "F");
  const weak = S.gradeHeaders("content-security-policy: default-src * 'unsafe-inline'");
  assert.ok(weak.findings.some((f) => /unsafe-inline/.test(f.text)));
});
t("header parse is case-insensitive", () => {
  assert.equal(S.parseHeaders("X-Content-Type-Options: nosniff")["x-content-type-options"], "nosniff");
});
await at("WebCrypto SHA-256 of 'hello' matches known vector", async () => {
  assert.equal(await S.hashHex("SHA-256", "hello"),
    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
  assert.equal((await S.hashHex("SHA-512", "hello")).length, 128);
});
console.log(`\n${n} tests passed`);
