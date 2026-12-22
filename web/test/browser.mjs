// Loads captures into web/index.html in headless Chrome and checks what the
// page shows and what it requests. Needs web/pkg built (web/build.sh).
//
//   node web/test/browser.mjs
//
// CHROME overrides the browser path.

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const data = fileURLToPath(new URL("../../tests/data/", import.meta.url));
const key = readFileSync(join(data, "usagov.pub"), "utf8").trim();
const capture = readFileSync(join(data, "usagov.oathcap"));
const twoKeys = readFileSync(join(data, "usagov-two.pub"), "utf8").trim();
const twoCapture = readFileSync(join(data, "usagov-two.oathcap"));
const tls13Capture = readFileSync(join(data, "usagov-tls13.oathcap"));

const CHROME =
  process.env.CHROME ??
  (process.platform === "darwin"
    ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    : "google-chrome");
const OWN_FILES = ["/", "/app.js", "/pkg/oathcap_web.js", "/pkg/oathcap_web_bg.wasm"];
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };

// chrome sends every request through this server as a proxy, so one for any
// other host, from any frame or process, is seen here and refused
const requested = [];
const elsewhere = [];
const server = createServer((request, response) => {
  const url = new URL(request.url, `http://${request.headers.host}`);
  if (url.host !== `127.0.0.1:${server.address().port}`) {
    elsewhere.push(url.href);
    response.writeHead(403);
    response.end();
    return;
  }
  const path = url.pathname;
  requested.push(path);
  const file = normalize(join(root, path === "/" ? "index.html" : path));
  try {
    if (!file.startsWith(root)) throw new Error("outside web/");
    const body = readFileSync(file);
    response.writeHead(200, { "Content-Type": TYPES[extname(file)] ?? "application/octet-stream" });
    response.end(body);
  } catch {
    response.writeHead(404);
    response.end();
  }
});
server.on("connect", (request, socket) => {
  elsewhere.push(`https://${request.url}`);
  socket.destroy();
});
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const origin = `http://127.0.0.1:${server.address().port}`;

const profile = mkdtempSync(join(tmpdir(), "oathcap-chrome-"));
const chrome = spawn(
  CHROME,
  [
    "--headless=new",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
    `--proxy-server=${origin}`,
    // loopback is exempt from the proxy unless this says otherwise
    "--proxy-bypass-list=<-loopback>",
    "--no-first-run",
    "--no-default-browser-check",
    "about:blank",
  ],
  { stdio: ["ignore", "ignore", "pipe"] },
);
const failures = [];

try {
  const page = await connect(chrome, profile);

  await check("a valid capture verifies and fetches nothing", async () => {
    requested.length = 0;
    elsewhere.length = 0;
    await page.load(origin, key, capture);
    const verdict = await page.text("#verdict");
    expect(verdict === "Verified", `verdict was ${JSON.stringify(verdict)}`);
    expect((await page.facts()).includes("URL: https://www.usa.gov/"), "URL not shown");
    expect(await page.eval(`!!document.querySelector("#view iframe[sandbox='']")`), "no sandboxed frame");
    // chrome talks to google on its own, so only hosts the captured page names count
    const named = new Set(
      (await page.eval(`document.querySelector("#view iframe").srcdoc`))
        .match(/\/\/[a-z0-9.-]+\.[a-z]{2,}/gi)
        .map((ref) => ref.slice(2).toLowerCase()),
    );
    const leaked = elsewhere.filter((url) => named.has(new URL(url).hostname));
    expect(leaked.length === 0, `captured page reached ${[...new Set(leaked)].join(", ")}`);
    const stray = requested.filter((path) => !OWN_FILES.includes(path));
    expect(stray.length === 0, `captured page requested ${stray.length} files, first ${stray[0]}`);
  });

  await check("a TLS 1.3 capture verifies", async () => {
    await page.load(origin, key, tls13Capture);
    const verdict = await page.text("#verdict");
    expect(verdict === "Verified", `verdict was ${JSON.stringify(verdict)}`);
    expect((await page.facts()).includes("URL: https://www.usa.gov/"), "URL not shown");
  });

  await check("an edited capture is rejected and shows no page", async () => {
    const edited = Buffer.from(capture);
    edited[edited.length - 7000] ^= 1;
    await page.load(origin, key, edited);
    const verdict = await page.text("#verdict");
    expect(verdict.startsWith("Not verified"), `verdict was ${JSON.stringify(verdict)}`);
    expect(!(await page.eval(`!!document.querySelector("#view iframe")`)), "page still shown");
  });

  await check("two notaries verify together when both are required", async () => {
    await page.load(origin, twoKeys, twoCapture, 2);
    const verdict = await page.text("#verdict");
    expect(verdict === "Verified", `verdict was ${JSON.stringify(verdict)}`);
    const facts = await page.facts();
    expect(facts.some((f) => f.startsWith("Notary 2: 04")), "second notary not shown");
    expect(facts.includes("Notaries agree: Yes, every notary saw the same body"), "agreement not shown");
  });

  await check("a notary you didn't list is shown and not counted", async () => {
    await page.load(origin, twoKeys.split("\n")[0], twoCapture, 1);
    const facts = await page.facts();
    expect(facts.some((f) => f.startsWith("Not counted: 04")), "untrusted notary not listed");
    expect(!facts.some((f) => f.startsWith("Notary 2")), "untrusted notary counted");
  });

  await check("requiring more notaries than signed is rejected", async () => {
    const [first] = twoKeys.split("\n");
    await page.load(origin, `${first}\n04${"11".repeat(64)}`, twoCapture, 2);
    const verdict = await page.text("#verdict");
    expect(verdict.includes("signed by 1 of the notaries you trust"), `verdict was ${JSON.stringify(verdict)}`);
  });

  await check("a key you didn't list is rejected", async () => {
    await page.load(origin, `04${"11".repeat(64)}`, capture);
    const verdict = await page.text("#verdict");
    expect(verdict.includes("not one of the keys you trust"), `verdict was ${JSON.stringify(verdict)}`);
  });
} finally {
  const exited = new Promise((resolve) => chrome.once("exit", resolve));
  chrome.kill();
  await exited;
  server.close();
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}

if (failures.length) {
  for (const failure of failures) console.error(`FAIL ${failure}`);
  process.exit(1);
}
console.log("browser tests passed");

async function check(name, body) {
  try {
    await body();
    console.log(`ok ${name}`);
  } catch (error) {
    failures.push(`${name}: ${error.message}`);
  }
}

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

async function connect(chrome, profile) {
  let stderr = "";
  let exited = null;
  chrome.stderr.on("data", (chunk) => (stderr += chunk));
  chrome.on("exit", (code) => (exited = code));
  // chrome writes its debugging port here once it's ready
  const portFile = join(profile, "DevToolsActivePort");
  const readPort = () => (existsSync(portFile) ? /^\d+/.exec(readFileSync(portFile, "utf8"))?.[0] : undefined);
  let port;
  for (let waited = 0; !(port = readPort()); waited += 250) {
    if (exited !== null) throw new Error(`chrome exited ${exited}: ${stderr}`);
    if (waited >= 60000) throw new Error(`chrome didn't start in 60 s: ${stderr}`);
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const socket = new WebSocket(targets.find((t) => t.type === "page").webSocketDebuggerUrl);
  await new Promise((resolve) => socket.addEventListener("open", resolve));

  let id = 0;
  const pending = new Map();
  const loaded = [];
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    if (message.id) pending.get(message.id)?.(message);
    if (message.method === "Page.loadEventFired") loaded.shift()?.();
  });
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const n = ++id;
      pending.set(n, (m) => (m.error ? reject(new Error(`${method}: ${m.error.message}`)) : resolve(m.result)));
      socket.send(JSON.stringify({ id: n, method, params }));
    });
  const evaluate = async (expression) => {
    const { result, exceptionDetails } = await send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  };
  await send("Page.enable");

  return {
    eval: evaluate,
    text: (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)}).textContent`),
    facts: () =>
      evaluate(`[...document.querySelectorAll("#facts dt")].map((d) => d.textContent + ": " + d.nextSibling.textContent)`),
    async load(url, keys, bytes, require = 1) {
      const done = new Promise((resolve) => loaded.push(resolve));
      await send("Page.navigate", { url });
      await done;
      // hands the file to the page's own drop handler, as a dropped file would
      await evaluate(`(async () => {
        const keys = document.getElementById("keys");
        keys.value = ${JSON.stringify(keys)};
        document.getElementById("require").value = ${require};
        const file = new File([Uint8Array.from(atob(${JSON.stringify(bytes.toString("base64"))}), (c) => c.charCodeAt(0))], "test.oathcap");
        const transfer = new DataTransfer();
        transfer.items.add(file);
        document.getElementById("drop").dispatchEvent(new DragEvent("drop", { dataTransfer: transfer, cancelable: true }));
        for (let i = 0; i < 100 && !document.getElementById("verdict").textContent; i++) {
          await new Promise((r) => setTimeout(r, 50));
        }
        // the captured page loads after the verdict, give its requests time to go out
        await new Promise((r) => setTimeout(r, 1000));
      })()`);
    },
  };
}
