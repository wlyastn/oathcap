import init, { verify } from "./pkg/oathcap_web.js";

const keys = document.getElementById("keys");
const required = document.getElementById("require");
const drop = document.getElementById("drop");
const input = document.getElementById("file");
const result = document.getElementById("result");
const verdict = document.getElementById("verdict");
const facts = document.getElementById("facts");
const page = document.getElementById("page");
const view = document.getElementById("view");
const save = document.getElementById("save");

keys.value = localStorage.getItem("oathcap-keys") ?? "";
keys.addEventListener("change", () => localStorage.setItem("oathcap-keys", keys.value));
required.value = localStorage.getItem("oathcap-require") ?? "1";
required.addEventListener("change", () => localStorage.setItem("oathcap-require", required.value));

const CAPTURE_POLICY =
  `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`;

// resource hints and embedded documents make chrome connect even where the
// content policy then blocks the load, and a refresh would navigate the
// frame. None of them are part of a capture, so none survive into it.
const HINTS = new Set(["preconnect", "dns-prefetch", "prefetch", "preload", "modulepreload", "prerender"]);

function inert(html) {
  // a parsed document doesn't load anything until it's shown
  const doc = new DOMParser().parseFromString(html, "text/html");
  for (const link of doc.querySelectorAll("link[rel]")) {
    if ([...link.relList].some((rel) => HINTS.has(rel.toLowerCase()))) link.remove();
  }
  for (const embedded of doc.querySelectorAll("iframe, frame, object, embed")) embedded.remove();
  for (const meta of doc.querySelectorAll("meta[http-equiv]")) {
    if (meta.httpEquiv.toLowerCase() === "refresh") meta.remove();
  }
  const doctype = doc.doctype ? new XMLSerializer().serializeToString(doc.doctype) : "";
  return doctype + doc.documentElement.outerHTML;
}

const ready = init();
let last = null;

input.addEventListener("change", () => input.files[0] && check(input.files[0]));
drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", (e) => {
  e.preventDefault();
  drop.classList.remove("over");
  if (e.dataTransfer.files[0]) check(e.dataTransfer.files[0]);
});
save.addEventListener("click", () => {
  if (!last) return;
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([last.body], { type: last.type }));
  link.download = last.name;
  link.click();
  URL.revokeObjectURL(link.href);
});

async function check(file) {
  await ready;
  const bytes = new Uint8Array(await file.arrayBuffer());
  result.hidden = false;
  facts.replaceChildren();
  view.replaceChildren();
  page.hidden = true;
  last = null;

  let report;
  try {
    report = verify(bytes, keys.value, Number(required.value) || 0);
  } catch (error) {
    verdict.className = "verdict bad";
    verdict.textContent = `Not verified: ${error.message ?? error}`;
    fact("File", file.name);
    return;
  }

  verdict.className = "verdict ok";
  verdict.textContent = "Verified";
  fact("URL", report.url);
  fact("Status", String(report.status));
  const signers = report.signers;
  signers.forEach((signer, i) => {
    const which = signers.length > 1 ? ` ${i + 1}` : "";
    fact(`Notary${which}`, signer.notary, true);
    fact(`Notary${which} time`, utc(signer.time));
    fact(`Timestamp${which}`, signer.stamp_time
      ? `${utc(signer.stamp_time)}, ${signer.stamp_authority}`
      : "None, the time rests on the notary's clock alone");
    signer.free();
  });
  if (signers.length > 1) {
    fact("Notaries agree", report.same_body
      ? "Yes, every notary saw the same body"
      : "No, the bodies differ. The one shown is notary 1's");
  }
  for (const key of report.untrusted) fact("Not counted", `${key}, not a key you trust`, true);
  fact("Content type", report.content_type ?? "None");
  fact("File", file.name);
  show(report, file.name);
  report.free();
}

function fact(name, value, mono = false) {
  const dt = document.createElement("dt");
  const dd = document.createElement("dd");
  dt.textContent = name;
  dd.textContent = value;
  if (mono) dd.className = "mono";
  facts.append(dt, dd);
}

function utc(rfc3339) {
  return new Date(rfc3339).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}

function show(report, name) {
  const body = report.body;
  const type = report.content_type ?? "application/octet-stream";
  last = { body, type, name: name.replace(/\.oathcap$/, "") + ".body" };
  const text = new TextDecoder().decode(body);
  if (/html/i.test(type)) {
    const frame = document.createElement("iframe");
    // no allow-scripts and no allow-same-origin: the page can't run code or reach this one
    frame.sandbox = "";
    // relative urls in a srcdoc frame resolve against this page, so without its own
    // policy the capture would fetch its css and scripts from wherever this is hosted
    frame.srcdoc = CAPTURE_POLICY + inert(text);
    view.append(frame);
  } else {
    const pre = document.createElement("pre");
    pre.textContent = text;
    view.append(pre);
  }
  page.hidden = false;
}
