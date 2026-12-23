// What the page does, without the browser wiring (main.js). It checks a link, draws it as text,
// and turns a Passkey answer into the code that goes back through the chat.
// The formats are defined in crates/passgate-server/src/page.rs and passgate-core/src/answer.rs.

// All that anybody sees who opens the page without a link.
export const NOTHING = "There is nothing to show here.";

// Stands above the differences, so that nobody has to guess what is missing there.
export const COMPLETE =
  "Every difference is listed with its full old (-) and new (+) value. Lines without a sign show what stays " +
  "the same in a list item that has no name. Left out is only what the API server and kubectl always write " +
  "themselves: resource version, uid, generation, creation time, managed fields, kubectl's own copy of the " +
  "manifest, and the status of a new object.";

// The requester could read all this before anybody approved anything.
export const READABLE =
  "Everybody who has the link can read this list, old values included. A change that looks like a credential " +
  "is refused, but not every credential can be recognised. If you see one here, replace it.";

const DOMAIN = new TextEncoder().encode("passgate-page-v1\n");

export const fromB64 = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

const join = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

// Only for bytes that passgate has signed; it keeps to a size that a person can read.
const inflate = (bytes) =>
  new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw"))).arrayBuffer();

// Returns the request in the link, or throws an Error whose message is meant for the person.
export async function openLink(fragment, publicKey, now = Date.now()) {
  if (!publicKey) throw new Error("This page has no key built in, so it cannot check any request.");
  const parts = /^#?([\w-]+)\.([\w-]{86})$/.exec(fragment);
  if (!parts) throw new Error("This link is incomplete or damaged. Open it again from the chat, or ask for a new one.");
  const [packed, signature] = [fromB64(parts[1]), fromB64(parts[2])];
  const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("raw", fromB64(publicKey), algorithm, false, ["verify"]);
  if (!(await crypto.subtle.verify(algorithm, key, signature, join(DOMAIN, packed)))) {
    throw new Error("This request does not come from your server, or it was changed on the way. Do not act on it.");
  }
  const envelope = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await inflate(packed)));
  if (envelope.v !== 1) throw new Error("This request needs a newer version of this page.");
  if (envelope.expires * 1000 <= now) throw new Error("This request has expired. Nothing was approved.");
  return envelope;
}

export const requestOptions = (envelope, decision, host) => ({
  challenge: fromB64(envelope.ask.decide[decision]),
  rpId: host,
  allowCredentials: envelope.ask.decide.keys.map((id) => ({ type: "public-key", id: fromB64(id) })),
  userVerification: "required",
  timeout: 120000,
});

export const creationOptions = (envelope) => {
  const o = envelope.ask.register;
  return {
    ...o,
    challenge: fromB64(o.challenge),
    user: { ...o.user, id: fromB64(o.user.id) },
    excludeCredentials: (o.excludeCredentials ?? []).map((c) => ({ ...c, id: fromB64(c.id) })),
  };
};

function base32(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let [out, acc, bits] = ["", 0, 0];
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet[(acc >> bits) & 31];
    }
  }
  return bits ? out + alphabet[(acc << (5 - bits)) & 31] : out;
}

const u16 = (n) => Uint8Array.of(n >> 8, n & 255);

// kind: "approve", "deny" or "register"; credential: what navigator.credentials returned.
export async function answerCode(kind, envelope, credential) {
  const r = credential.response;
  const fields =
    kind === "register"
      ? [credential.rawId, r.attestationObject, r.clientDataJSON]
      : [credential.rawId, r.authenticatorData, r.clientDataJSON, r.signature];
  const id = Uint8Array.from(envelope.id.match(/../g), (h) => parseInt(h, 16));
  const body = join(
    Uint8Array.of({ approve: 1, deny: 2, register: 3 }[kind]),
    id,
    ...fields.map((f) => new Uint8Array(f)).flatMap((f) => [u16(f.length), f]),
  );
  return "PGA1" + base32(join(u16(body.length), body, (await sha256(body)).slice(0, 4)));
}

export async function fingerprint(credential) {
  const digest = await sha256(new Uint8Array(credential.response.attestationObject));
  return hex(digest.slice(0, 10)).match(/.{4}/g).join("-");
}

// Builds the content. Text only ever arrives through textContent, so markup in it stays text.
export function draw(document, envelope, buttons) {
  const make = (tag, text, className) => {
    const e = document.createElement(tag);
    if (text !== undefined) e.textContent = text;
    if (className) e.className = className;
    return e;
  };
  const out = [make("h1", envelope.title)];
  const rows = make("dl");
  for (const [name, value] of envelope.rows) rows.append(make("dt", name), make("dd", value));
  rows.append(make("dt", "Valid until"), make("dd", new Date(envelope.expires * 1000).toLocaleString()));
  out.push(rows);
  if (envelope.reason) {
    out.push(make("h2", "The requester wrote (passgate did not check this)"), make("blockquote", envelope.reason));
  }
  for (const [title, items] of envelope.lists ?? []) {
    const list = make("ul");
    list.append(...items.map((i) => make("li", i)));
    out.push(make("h2", title), list);
  }
  if (envelope.diff) {
    const diff = make("div", undefined, "diff");
    const kinds = { "+": "add", "-": "del", "=": "file", " ": "same" };
    diff.append(...envelope.diff.replace(/\n$/, "").split("\n").map((l) => make("div", l, kinds[l[0]] ?? "path")));
    out.push(make("h2", "Difference to what is there now"), make("p", COMPLETE), make("p", READABLE), diff);
  }
  if (envelope.preview) {
    const hash = make("dl");
    hash.append(make("dt", "Hash of this preview"), make("dd", envelope.preview));
    out.push(hash);
  }
  const login = envelope.ask.login;
  if (login) {
    out.push(make("p", "Open the AWS page, compare the code and allow the access. passgate notices it by itself; nothing has to be copied back."));
    out.push(make("p", login.code, "code big"));
    if (login.uri.startsWith("https://")) {
      const a = make("a", login.uri, "button go");
      a.href = login.uri;
      a.rel = "noopener noreferrer";
      out.push(a);
    }
    out.push(make("p", "Only use a code that you see here, on this page. Never use one that somebody wrote in the chat."));
  }
  out.push(...buttons);
  return out;
}
