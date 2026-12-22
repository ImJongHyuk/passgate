// Runs the page's own code outside a browser, for the server's end-to-end test.
//   node cli.mjs open <link> <page key>                 -> the request as JSON
//   node cli.mjs answer <kind> <link> <page key> <json>  -> the code for a credential in JSON form
import { answerCode, fingerprint, fromB64, openLink } from "../public/page.js";

const [command, ...rest] = process.argv.slice(2);
const fragment = (link) => link.slice(link.indexOf("#"));
if (command === "open") {
  console.log(JSON.stringify(await openLink(fragment(rest[0]), rest[1])));
} else {
  const [kind, link, key, json] = rest;
  const { rawId, response } = JSON.parse(json);
  const bytes = Object.fromEntries(
    Object.entries(response).filter(([, v]) => typeof v === "string").map(([k, v]) => [k, fromB64(v)]),
  );
  const credential = { rawId: fromB64(rawId), response: bytes };
  console.log(await answerCode(kind, await openLink(fragment(link), key), credential));
  if (kind === "register") console.log(await fingerprint(credential));
}
