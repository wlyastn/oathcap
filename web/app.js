import init, { verify } from "./pkg/oathcap_web.js";

const keys = document.getElementById("keys");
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

const CAPTURE_POLICY =
  `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">`;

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
    report = verify(bytes, keys.value);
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
  fact("Notary time", utc(report.time));
  fact("Timestamp", report.stamp_time
    ? `${utc(report.stamp_time)}, ${report.stamp_authority}`
    : "None, the time rests on the notary's clock alone");
  fact("Content type", report.content_type ?? "None");
  fact("Notary key", report.notary, true);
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
    frame.srcdoc = CAPTURE_POLICY + text;
    view.append(frame);
  } else {
    const pre = document.createElement("pre");
    pre.textContent = text;
    view.append(pre);
  }
  page.hidden = false;
}
