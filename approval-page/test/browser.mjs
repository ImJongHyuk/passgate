// Opens links in a real Chromium with a virtual authenticator, for the server's browser test.
//   CHROME=/path/to/chromium node browser.mjs [screenshot folder]
// Each line on stdin is `<button text>\t<link>` (no text: do not press anything). For each line it
// prints what the page showed, the answer code and everything the browser complained about.
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const shots = process.argv[2];
const profile = mkdtempSync(join(tmpdir(), "page-"));
const flags = ["--headless", "--disable-gpu", "--renderer-process-limit=1", "--no-first-run", "--no-proxy-server"];
const chrome = spawn(process.env.CHROME, [...flags, "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], {
  stdio: ["ignore", "ignore", "pipe"],
});
const address = await new Promise((resolve, reject) => {
  createInterface({ input: chrome.stderr }).on("line", (l) => {
    const m = /DevTools listening on (ws:\S+)/.exec(l);
    if (m) resolve(m[1]);
  });
  chrome.on("exit", () => reject(new Error("the browser did not start")));
});

const socket = new WebSocket(address);
await new Promise((r) => (socket.onopen = r));
const waiting = new Map();
let [next, session, problems] = [1, undefined, []];
socket.onmessage = ({ data }) => {
  const m = JSON.parse(data);
  if (m.id) {
    const { resolve, reject } = waiting.get(m.id);
    m.error ? reject(new Error(m.error.message)) : resolve(m.result);
  } else if (m.method === "Runtime.exceptionThrown") problems.push(m.params.exceptionDetails.text);
  else if (m.method === "Log.entryAdded" && m.params.entry.level === "error") problems.push(m.params.entry.text);
};
const send = (method, params = {}) =>
  new Promise((resolve, reject) => {
    waiting.set(next, { resolve, reject });
    socket.send(JSON.stringify({ id: next++, method, params, sessionId: session }));
  });
const evaluate = async (expression) =>
  (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true })).result.value;
const until = async (expression) => {
  for (let i = 0; i < 100; i++) {
    if (await evaluate(expression)) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`waited in vain for ${expression}: ${await evaluate("document.body.innerText")}`);
};

const { targetId } = await send("Target.createTarget", { url: "about:blank" });
session = (await send("Target.attachToTarget", { targetId, flatten: true })).sessionId;
for (const domain of ["Page", "Runtime", "Log"]) await send(`${domain}.enable`);
await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
await send("WebAuthn.enable", { enableUI: false });
await send("WebAuthn.addVirtualAuthenticator", {
  options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
});

let count = 0;
try {
  for await (const line of createInterface({ input: process.stdin })) {
    const [press, link] = line.split("\t");
    problems = [];
    await send("Page.navigate", { url: "about:blank" });
    await send("Page.navigate", { url: link });
    await until("document.readyState === 'complete' && !document.body.innerText.includes('One moment')");
    const seen = await evaluate("document.body.innerText");
    const shot = async (name) => {
      if (!shots) return;
      const { data } = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
      writeFileSync(join(shots, `${++count}-${name}.png`), Buffer.from(data, "base64"));
    };
    await shot("page");
    let code = null;
    if (press) {
      await evaluate(`[...document.querySelectorAll("button")].find((b) => b.textContent === ${JSON.stringify(press)}).click()`);
      await until("document.querySelector('p.code:not(.big)')");
      code = await evaluate("document.querySelector('p.code:not(.big)').textContent");
      await shot("code");
    }
    const after = await evaluate("document.body.innerText");
    const wide = await evaluate("document.scrollingElement.scrollWidth");
    // Places with text from the request where a mark could reach into the lines around it.
    const open = await evaluate(`[...document.querySelectorAll(".diff div, dd, li, blockquote")].filter((e) => getComputedStyle(e).overflowY !== "clip").length`);
    const [address, elements] = [await evaluate("location.href"), await evaluate("document.querySelectorAll('main *').length")];
    console.log(JSON.stringify({ seen, after, code, wide, open, address, elements, problems }));
  }
} finally {
  chrome.kill();
  await new Promise((r) => chrome.on("exit", r));
  rmSync(profile, { recursive: true, force: true });
}
