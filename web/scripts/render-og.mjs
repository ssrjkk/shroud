/**
 * Re-render the social share card and the raster icons from their sources.
 *
 *   docs/og-card.source.html  ->  web/assets/og-card.png          (1200x630)
 *   web/assets/favicon.svg    ->  web/assets/icon-512.png         (512x512)
 *                             ->  web/assets/apple-touch-icon.png (180x180)
 *
 * These PNGs are committed, and nothing else in the repo produces them, so a copy or
 * palette change silently leaves the card stale. Run this after touching the card
 * source, the tokens or the mark. Zero dependencies: it drives a local Chrome over
 * CDP (Node >= 22 for the global WebSocket). Nothing is uploaded; the browser only
 * reads local files.
 *
 *   SHROUD_CHROME="C:/path/to/chrome.exe" node web/scripts/render-og.mjs
 */
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const ROOT = resolve(here, "..", "..");

const CHROME =
  process.env.SHROUD_CHROME ||
  [
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].find((p) => {
    try {
      readFileSync(p, null);
      return true;
    } catch {
      return false;
    }
  });
if (!CHROME) throw new Error("no Chrome found; set SHROUD_CHROME");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const dir = mkdtempSync(join(tmpdir(), "shroud-og-"));

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    ws.addEventListener("message", (ev) => {
      const m = JSON.parse(typeof ev.data === "string" ? ev.data : ev.data.toString());
      if (m.id && this.pending.has(m.id)) {
        const p = this.pending.get(m.id);
        this.pending.delete(m.id);
        m.error ? p.rej(new Error(JSON.stringify(m.error))) : p.res(m.result);
      }
    });
  }
  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => {
      ws.addEventListener("open", res, { once: true });
      ws.addEventListener("error", rej, { once: true });
    });
    return new CDP(ws);
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((res, rej) => {
      this.pending.set(id, { res, rej });
      this.ws.send(JSON.stringify({ id, method, params }));
      setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          rej(new Error("timeout " + method));
        }
      }, 30000);
    });
  }
  async ev(expression) {
    const r = await this.send("Runtime.evaluate", { expression, returnByValue: true });
    return r.result?.value;
  }
  close() {
    this.ws.close();
  }
}

const chrome = spawn(CHROME, [
  "--headless",
  "--disable-gpu",
  "--disable-crash-reporter",
  "--no-first-run",
  "--hide-scrollbars",
  "--force-device-scale-factor=1",
  `--remote-debugging-port=${await freePort()}`,
  `--user-data-dir=${join(dir, "profile")}`,
  "--remote-allow-origins=*",
], { stdio: ["ignore", "ignore", "pipe"] });

const wsUrl = await new Promise((done, fail) => {
  let buf = "";
  chrome.stderr.on("data", (d) => {
    buf += d;
    const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) done(m[1]);
  });
  chrome.on("error", fail);
  chrome.on("exit", (c) => fail(new Error("chrome exited " + c + "\n" + buf)));
  setTimeout(() => fail(new Error("timeout waiting for DevTools\n" + buf)), 20000);
});

const HTTP = "http://127.0.0.1:" + new URL(wsUrl).port;
const cdp = await CDP.connect(await (await fetch(`${HTTP}/json/new?url=about:blank`, { method: "PUT" })).json().then((t) => t.webSocketDebuggerUrl));

async function shoot(file, width, height, out, source) {
  await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
  await cdp.send("Page.navigate", { url: new URL("file:///" + source.replace(/\\/g, "/")).href });
  for (let i = 0; i < 100; i++) {
    if ((await cdp.ev("document.readyState")) === "complete") break;
    await sleep(50);
  }
  await sleep(250);
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png" });
  const png = Buffer.from(data, "base64");
  const prev = file && safeRead(file);
  writeFileSync(file, png);
  console.log(`${prev && prev.equals(png) ? "unchanged" : "wrote"} ${out}  ${width}x${height}  ${(png.length / 1024).toFixed(1)} KB`);
}

/* a wrapper page so the viewBox-only svg fills the square instead of letterboxing */
const svg = join(dir, "icon.html");
const iconPage = (px) => {
  writeFileSync(svg, `<!doctype html><meta charset="utf-8"><style>html,body{margin:0;width:${px}px;height:${px}px;overflow:hidden}img{width:${px}px;height:${px}px;display:block}</style><img src="${resolve(ROOT, "web/assets/favicon.svg").replace(/\\/g, "/")}" />`);
  return svg;
};

await shoot(join(ROOT, "web/assets/og-card.png"), 1200, 630, "web/assets/og-card.png", join(ROOT, "docs/og-card.source.html"));
await shoot(join(ROOT, "web/assets/icon-512.png"), 512, 512, "web/assets/icon-512.png", iconPage(512));
await shoot(join(ROOT, "web/assets/apple-touch-icon.png"), 180, 180, "web/assets/apple-touch-icon.png", iconPage(180));

/* the 32px favicon used by the pages themselves stays inline svg; keep both in sync */
console.log("favicon.svg is the single source for the mark");
cdp.close();
await stopped();
try {
  rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
} catch {}
process.exit(0);

function stopped() {
  return new Promise((done) => {
    chrome.once("exit", done);
    chrome.kill();
    setTimeout(done, 4000);
  });
}

function safeRead(p) {
  try {
    return readFileSync(p);
  } catch {
    return null;
  }
}

async function freePort() {
  return new Promise((done) => {
    const s = createServer();
    s.listen(0, () => {
      const p = s.address().port;
      s.close(() => done(p));
    });
  });
}
