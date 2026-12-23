import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { deflateRawSync } from "node:zlib";
import { answerCode, COMPLETE, draw, NOTHING, openLink, READABLE, requestOptions } from "../public/page.js";

const b64 = (b) => Buffer.from(b).toString("base64url");
const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
const pair = () => crypto.subtle.generateKey(algorithm, true, ["sign", "verify"]);
const raw = async (key) => b64(await crypto.subtle.exportKey("raw", key.publicKey));

async function link(key, envelope) {
  const packed = deflateRawSync(JSON.stringify(envelope));
  const text = Buffer.concat([Buffer.from("passgate-page-v1\n"), packed]);
  return `#${b64(packed)}.${b64(await crypto.subtle.sign(algorithm, key.privateKey, text))}`;
}

const sample = (more = {}) => ({
  v: 1,
  id: "00112233445566778899aabbccddeeff",
  expires: Math.floor(Date.now() / 1000) + 60,
  ask: { decide: { approve: "AQID", deny: "BAUG", keys: ["BwgJ"] } },
  title: "Apply a manifest",
  rows: [["Target", "staging"]],
  ...more,
});

test("a signed request opens", async () => {
  const key = await pair();
  const got = await openLink(await link(key, sample()), await raw(key));
  assert.equal(got.title, "Apply a manifest");
  const options = requestOptions(got, "deny", "approve.example.com");
  assert.deepEqual([...options.challenge], [4, 5, 6]);
  assert.equal(options.rpId, "approve.example.com");
  assert.equal(options.userVerification, "required");
});

test("altered, foreign, expired and damaged links show an error", async () => {
  const key = await pair();
  const good = await link(key, sample());
  const at = 12;
  const altered = good.slice(0, at) + (good[at] === "A" ? "B" : "A") + good.slice(at + 1);
  await assert.rejects(openLink(altered, await raw(key)), /does not come from your server/);
  await assert.rejects(openLink(good, await raw(await pair())), /does not come from your server/);
  const other = await link(key, sample({ title: "Other" }));
  const mixed = `${good.split(".")[0]}.${other.split(".")[1]}`;
  await assert.rejects(openLink(mixed, await raw(key)), /does not come from your server/);
  await assert.rejects(openLink(await link(key, sample({ expires: 1 })), await raw(key)), /expired/);
  await assert.rejects(openLink(good.slice(0, -1), await raw(key)), /incomplete or damaged/);
  await assert.rejects(openLink(good.split(".")[0], await raw(key)), /incomplete or damaged/);
  await assert.rejects(openLink(good, ""), /no key built in/);
});

test("everything in a request is drawn as text", () => {
  const evil = `<img src=x onerror=alert(1)><script>alert(1)</script>`;
  // A document that knows only what draw() may use. Setting markup in any way throws.
  class Element {
    children = [];
    append(...c) {
      this.children.push(...c);
    }
    set innerHTML(_) {
      throw new Error("markup");
    }
    get text() {
      return (this.textContent ?? "") + this.children.map((c) => c.text).join("\n");
    }
  }
  const tags = [];
  const document = { createElement: (t) => (tags.push(t), new Element()) };
  const out = draw(
    document,
    sample({ title: evil, rows: [[evil, evil]], reason: evil, lists: [[evil, [evil]]], diff: `+${evil}\n`, preview: evil }),
    [],
  );
  const text = out.map((e) => e.text).join("\n");
  assert.equal(text.split(evil).length - 1, 8);
  assert.ok(tags.every((t) => ["h1", "h2", "dl", "dt", "dd", "blockquote", "ul", "li", "div", "p"].includes(t)));
});

test("each line of the differences is marked by what it is", () => {
  const document = { createElement: () => ({ all: [], append(...c) { this.all.push(...c); } }) };
  const diff = '=== v1 ConfigMap web\ndata["=x"], text from line 1\n- \n+ - a\n["-y"]\n+ 1\nx[0].a\n  "- b"\n';
  const out = draw(document, sample({ diff }), []);
  const box = out.find((e) => e.className === "diff");
  // What is left out and who can read it stands right above.
  const above = out.slice(0, out.indexOf(box)).slice(-2);
  assert.deepEqual(above.map((e) => e.textContent), [COMPLETE, READABLE]);
  assert.ok(!draw(document, sample(), []).some((e) => e.textContent === COMPLETE));
  assert.deepEqual(box.all.map((e) => [e.className, e.textContent]), [
    ["file", "=== v1 ConfigMap web"],
    ["path", 'data["=x"], text from line 1'],
    ["del", "- "],
    ["add", "+ - a"],
    ["path", '["-y"]'],
    ["add", "+ 1"],
    ["path", "x[0].a"],
    ["same", '  "- b"'],
  ]);
});

test("nothing can be drawn over the lines around it", () => {
  const style = readFileSync(new URL("../public/style.css", import.meta.url), "utf8");
  const clipped = [...style.matchAll(/^([^{}\n]*) \{[^}]*overflow: clip;[^}]*\}$/gm)].flatMap((m) => m[1].split(", "));
  // Everything that holds text from a request.
  for (const place of [".diff div", "dd", "li", "blockquote"]) assert.ok(clipped.includes(place), place);
});

test("a login shows its address only as https", () => {
  const document = { createElement: (tag) => ({ tag, append() {} }) };
  const links = (uri) =>
    draw(document, sample({ ask: { login: { uri, code: "ABCD-EFGH" } } }), []).filter((e) => e.tag === "a");
  assert.equal(links("https://device.example/")[0].href, "https://device.example/");
  assert.equal(links("javascript:alert(1)").length, 0);
});

test("the page loads nothing from elsewhere and stores nothing", () => {
  const read = (f) => readFileSync(new URL(`../public/${f}`, import.meta.url), "utf8");
  const code = read("main.js") + read("page.js");
  for (const banned of ["innerHTML", "outerHTML", "insertAdjacent", "document.write", "eval(", "fetch(", "XMLHttp", "localStorage", "sessionStorage", "indexedDB", "document.cookie", "http://"]) {
    assert.ok(!code.includes(banned), banned);
  }
  assert.ok(!/(src|href)="(https?:)?\/\//.test(read("index.html")));
  const policy = /Content-Security-Policy: (.*)/.exec(read("_headers"))[1];
  for (const rule of ["default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"]) {
    assert.ok(policy.includes(rule), rule);
  }
  assert.ok(!policy.includes("unsafe") && !policy.includes("connect-src"));
});

test("without a link there is one neutral line", () => {
  const read = (f) => readFileSync(new URL(`../public/${f}`, import.meta.url), "utf8");
  // The check for a link comes before everything else that could say something.
  const start = read("main.js").split("async function start() {")[1].trim().split("\n")[0];
  assert.equal(start, 'if (location.hash.length < 2) return main.replaceChildren(element("p", NOTHING));');
  assert.equal(NOTHING, "There is nothing to show here.");
  assert.match(read("index.html"), /<title>Page<\/title>/);
});

test("answer codes have the agreed shape", async () => {
  const bytes = (n, v) => new Uint8Array(n).fill(v).buffer;
  const credential = {
    rawId: bytes(20, 1),
    response: { authenticatorData: bytes(37, 2), clientDataJSON: bytes(180, 3), signature: bytes(71, 4) },
  };
  const code = await answerCode("approve", sample(), credential);
  assert.match(code, /^PGA1[A-Z2-7]+$/);
  assert.ok(code.length < 600, String(code.length));
});
