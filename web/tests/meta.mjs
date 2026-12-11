// web/tests/meta.mjs — метаданные страниц: один источник правды для превью.
//
// Сайт публикуется как есть, без сборки, поэтому canonical/og/twitter/JSON-LD
// просто лежат в каждом HTML и разъезжаются молча: страница переименована, а
// превью показывает старую; canonical ведёт на чужой URL; в sitemap остался
// мёртвый адрес. Google и мессенджеры судят о проекте по этим строкам, а
// проверить их глазами нельзя.
//
// Что проверяет:
//   1. У каждой страницы меню есть canonical, и он указывает на неё же.
//   2. og:url совпадает с canonical, og:title/og:description непустые.
//   3. og:image один на всех, файл лежит в web/assets, размеры объявлены 1200x630.
//   4. twitter:card карточка крупная и twitter:image = тот же файл.
//   5. description в HTML = ru-строка словаря, оба словаря короче 160 символов
//      (длинный срезается в выдаче; расхождение HTML и словаря видно только после
//      переключения языка).
//   6. sitemap.xml покрывает ровно страницы меню, без дублей и лишних.
//   7. JSON-LD на главной читается как JSON и ссылается на репозиторий.
//   8. 404 запрещена к индексации (иначе мусорная страница попадает в выдачу).
//
// Запуск из корня репозитория:  node web/tests/meta.mjs
// Зависимостей нет.
import { readFileSync, existsSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import path from "path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WEB = path.resolve(HERE, "..");
const BASE = "https://ssrjkk.github.io/shroud";
const DESC_LIMIT = 160;

let fails = 0;
const fail = (m) => { fails++; console.log("FAIL:", m); };
const read = (n) => readFileSync(path.join(WEB, n), "utf8");

const pages = readdirSync(WEB).filter((n) => n.endsWith(".html")).sort();
const SERVICE = new Set(["404.html"]);
const live = pages.filter((p) => !SERVICE.has(p));

const attr = (html, re) => {
  const m = html.match(re);
  return m ? m[1].trim() : null;
};

/* словарь: тот же brace-matching, что и в i18n.mjs, без eval'а файла */
const dictSrc = read("assets/i18n.js");
function dict(lang) {
  const i = dictSrc.indexOf(lang + ": {");
  if (i < 0) throw new Error(`в i18n.js нет блока ${lang}`);
  const j = dictSrc.indexOf("{", i);
  let depth = 0, end = -1;
  for (let k = j; k < dictSrc.length; k++) {
    if (dictSrc[k] === "{") depth++;
    else if (dictSrc[k] === "}" && --depth === 0) { end = k; break; }
  }
  const out = {};
  for (const m of dictSrc.slice(j, end).matchAll(/"([^"]+)"\s*:\s*"((?:[^"\\]|\\.)*)"/g)) {
    out[m[1]] = JSON.parse('"' + m[2] + '"');
  }
  return out;
}
const ru = dict("ru"), en = dict("en");

// --- 1..5 построчно ----------------------------------------------------------
const cardImages = new Set();
for (const p of live) {
  const html = read(p);
  const url = p === "index.html" ? BASE + "/" : `${BASE}/${p}`;
  const canonical = attr(html, /<link rel="canonical" href="([^"]+)"/);
  const ogUrl = attr(html, /<meta property="og:url" content="([^"]*)"/);
  const ogTitle = attr(html, /<meta property="og:title" content="([^"]*)"/);
  const ogDesc = attr(html, /<meta property="og:description" content="([^"]*)"/);
  const ogImage = attr(html, /<meta property="og:image" content="([^"]*)"/);
  const twCard = attr(html, /<meta name="twitter:card" content="([^"]*)"/);
  const twImage = attr(html, /<meta name="twitter:image" content="([^"]*)"/);
  const descTag = (html.match(/<meta name="description"[^>]*\/?>/) || [""])[0];
  const desc = (descTag.match(/content="([^"]*)"/) || [])[1];
  const descKey = (descTag.match(/data-i18n-desc="([^"]*)"/) || [])[1];

  if (canonical !== url) fail(`${p}: canonical ${JSON.stringify(canonical)} != ${url}`);
  if (ogUrl !== url) fail(`${p}: og:url ${JSON.stringify(ogUrl)} != canonical`);
  if (!ogTitle) fail(`${p}: пустой og:title`);
  if (!ogDesc) fail(`${p}: пустой og:description`);
  if (!desc) fail(`${p}: пустой description`);
  if (!ogImage) fail(`${p}: нет og:image — превью будет без картинки`);
  else cardImages.add(ogImage);
  if (ogImage && twImage !== ogImage) fail(`${p}: twitter:image ${JSON.stringify(twImage)} != og:image`);
  if (twCard !== "summary_large_image") fail(`${p}: twitter:card ${JSON.stringify(twCard)}, нужно summary_large_image`);
  if (attr(html, /<meta property="og:image:width" content="([^"]*)"/) !== "1200" ||
      attr(html, /<meta property="og:image:height" content="([^"]*)"/) !== "630")
    fail(`${p}: размеры og:image не объявлены как 1200x630`);

  if (descKey) {
    if (ru[descKey] !== desc) fail(`${p}: description в HTML != ru-строка словаря (${descKey})`);
    for (const [lang, val] of [["ru", ru[descKey]], ["en", en[descKey]]]) {
      if (val === undefined) fail(`${p}: в словаре (${lang}) нет ключа ${descKey}`);
      else if (val.length > DESC_LIMIT) fail(`${p}: ${lang} description ${val.length} > ${DESC_LIMIT} — срезается в выдаче`);
    }
  }
}
if (cardImages.size > 1) fail(`og:image разный по страницам: ${[...cardImages].join(", ")}`);
const only = [...cardImages];
if (only.length === 1) {
  const rel = only[0].startsWith(BASE + "/") ? only[0].slice(BASE.length + 1) : null;
  if (!rel || !existsSync(path.join(WEB, rel))) fail(`og:image ${only[0]} не лежит в web/ — превью получит 404`);
  else console.log(`1..5 карточка: ${live.length} страниц, canonical=og:url, description <=${DESC_LIMIT} в обоих словарях, картинка ${rel} есть в дереве`);
}

// --- 6 sitemap ---------------------------------------------------------------
const sm = existsSync(path.join(WEB, "sitemap.xml")) ? read("sitemap.xml") : null;
if (!sm) fail("нет web/sitemap.xml");
else {
  const locs = [...sm.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  const want = live.map((p) => (p === "index.html" ? BASE + "/" : `${BASE}/${p}`)).sort();
  if (new Set(locs).size !== locs.length) fail("sitemap.xml содержит дубли");
  for (const u of want) if (!locs.includes(u)) fail(`sitemap: нет ${u}`);
  for (const u of locs) if (!want.includes(u)) fail(`sitemap: лишний ${u}`);
  if (JSON.stringify([...locs].sort()) === JSON.stringify(want)) console.log(`6. sitemap.xml покрывает ровно ${want.length} страниц`);
}

// --- 7 JSON-LD ---------------------------------------------------------------
const ld = attr(read("index.html"), /<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
if (!ld) fail("index.html: нет JSON-LD");
else {
  try {
    const data = JSON.parse(ld);
    if (!JSON.stringify(data).includes("github.com/ssrjkk/shroud")) fail("index.html: JSON-LD не ссылается на репозиторий");
    console.log(`7. JSON-LD читается: ${data["@graph"] ? data["@graph"].length : 1} объект(а)`);
  } catch (e) {
    fail(`index.html: JSON-LD битый JSON — ${e.message}`);
  }
}

// --- 8 404 -------------------------------------------------------------------
if (SERVICE.has("404.html")) {
  if (!/<meta name="robots" content="[^"]*noindex/.test(read("404.html"))) fail("404.html: не запрещена к индексации");
  else console.log("8. 404.html помечена noindex");
}

console.log(fails ? `META FAIL: ${fails}` : "META OK");
process.exit(fails ? 1 : 0);
