import { answerCode, creationOptions, draw, fingerprint, NOTHING, openLink, requestOptions } from "./page.js";

const setting = (name) => document.querySelector(`meta[name="page-${name}"]`).content;
const main = document.getElementById("main");

const element = (tag, text, className) => {
  const e = document.createElement(tag);
  e.textContent = text;
  if (className) e.className = className;
  return e;
};

const button = (text, className, onclick) => {
  const b = element("button", text, className);
  b.addEventListener("click", onclick);
  return b;
};

const fail = (text) => main.replaceChildren(element("p", text, "error"));

function showCode(code, extra) {
  const copy = button("Copy the code", "go", async () => {
    try {
      await navigator.clipboard.writeText(code);
      copy.textContent = "Copied";
    } catch {
      copy.textContent = "Select the code above and copy it";
    }
  });
  const share = navigator.share ? [button("Share…", "", () => navigator.share({ text: code }).catch(() => {}))] : [];
  main.replaceChildren(
    element("h1", "Paste this code into the chat"),
    element("p", "Nothing has happened yet. passgate acts when the code arrives."),
    ...extra,
    element("p", code, "code"),
    copy,
    ...share,
  );
}

async function ceremony(kind, envelope, problem, buttons) {
  buttons.forEach((b) => (b.disabled = true));
  problem.textContent = "";
  try {
    if (kind === "register") {
      const credential = await navigator.credentials.create({ publicKey: creationOptions(envelope) });
      const extra = [
        element("p", "Then compare this fingerprint with `passgate-server passkey list` on the passgate host. The Passkey works only after root has confirmed it there."),
        element("p", await fingerprint(credential), "code big"),
      ];
      showCode(await answerCode(kind, envelope, credential), extra);
    } else {
      // Under a foreign host name the browser refuses to use the Passkey, and passgate refuses what
      // was signed below this one, as on a preview address.
      const publicKey = requestOptions(envelope, kind, setting("host"));
      const credential = await navigator.credentials.get({ publicKey });
      showCode(await answerCode(kind, envelope, credential), []);
    }
  } catch (e) {
    problem.textContent = `The Passkey was not used (${e.name}). Try again. A Passkey made for another address, or not registered with passgate, does not work here.`;
    buttons.forEach((b) => (b.disabled = false));
  }
}

async function start() {
  if (location.hash.length < 2) return main.replaceChildren(element("p", NOTHING));
  if (window.top !== window) return fail("This page does not work inside another page.");
  if (!window.PublicKeyCredential || !window.DecompressionStream) {
    return fail("This browser cannot use Passkeys here. Open the link in Safari or Chrome.");
  }
  const fragment = location.hash;
  // Keep the request out of the browser history, which other devices may share.
  history.replaceState(null, "", location.pathname);
  let envelope;
  try {
    envelope = await openLink(fragment, setting("key"));
  } catch (e) {
    return fail(e.message);
  }
  const problem = element("p", "");
  const buttons = [];
  const add = (text, className, kind) =>
    buttons.push(button(text, className, () => ceremony(kind, envelope, problem, buttons)));
  if (envelope.ask.decide) {
    add("Approve with Passkey", "go", "approve");
    add("Deny with Passkey", "", "deny");
  } else if (envelope.ask.register) {
    add("Register a Passkey on this device", "go", "register");
  }
  main.replaceChildren(...draw(document, envelope, [...buttons, problem]));
}

window.addEventListener("hashchange", start);
start();
