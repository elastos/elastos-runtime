// STAB-REPRO S4: covers on Explore cards and in the offer sheet on Home-7.
// (The "Checking…" card cases left with the per-card access watch in #781.)
//
// Drives the page's real code: `bindRasterIconFallbacks` and `offerSheetIcon`
// are taken verbatim from marketplace.js (they live inside its closure), the
// real `hydrateContentImages`.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { hydrateContentImages } from "./content-reads.js";

const here = (path) => fileURLToPath(new URL(path, import.meta.url));
const PAGE_JS = readFileSync(here("../marketplace.js"), "utf8");
const PAGE_CSS = readFileSync(here("../marketplace.css"), "utf8");

// One `function name(...) { ... }` from the page, exactly as written.
function pageFunction(name) {
  const start = PAGE_JS.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `marketplace.js defines ${name}`);
  let depth = 0;
  for (let i = PAGE_JS.indexOf("{", start); i < PAGE_JS.length; i += 1) {
    if (PAGE_JS[i] === "{") depth += 1;
    if (PAGE_JS[i] === "}" && --depth === 0) return PAGE_JS.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

// The minimum DOM the fallback touches.
function element({ classes = [], dataset = {} } = {}) {
  const listeners = new Map();
  const list = new Set(classes);
  return {
    dataset: { ...dataset },
    hidden: false,
    complete: false,
    style: {},
    src: "",
    classList: {
      add: (name) => list.add(name),
      remove: (name) => list.delete(name),
      contains: (name) => list.has(name),
      toggle: (name, on) => (on ? list.add(name) : list.delete(name)),
    },
    classes: () => [...list],
    removeAttribute(name) {
      if (name === "data-cover") delete this.dataset.cover;
    },
    addEventListener(type, callback) {
      listeners.set(type, [...(listeners.get(type) || []), callback]);
    },
    dispatchEvent(event) {
      for (const callback of listeners.get(event.type) || []) callback(event);
    },
  };
}

const flush = async () => {
  for (let i = 0; i < 5; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// The offer sheet on Home-7: Runtime's `/listing` named the cover
// (`asset.cover_cid`), and `/content/<cover>` answers 404 there (see
// stab_s4_content_route_reads_a_cover_that_a_carrier_holder_serves), so the
// image fails and the sheet falls back. The fallback must still be a visible
// tile -- not a white glyph on no background, i.e. a blank white box.
test("stab_s4: the offer sheet's icon after its cover fails is not a blank white box", async () => {
  const { bindRasterIconFallbacks, offerSheetIcon } = new Function(
    "hydrateContentImages", "contentReader", "icons", "escapeAttr",
    `${pageFunction("bindRasterIconFallbacks")}\n${pageFunction("offerSheetIcon")}\n` +
      "return { bindRasterIconFallbacks, offerSheetIcon };",
  )(
    hydrateContentImages,
    // What the page's reader answers for a cover this Home cannot read.
    { readyImageUrl: () => undefined, imageUrl: async () => "" },
    { media: "<svg></svg>" },
    (value) => String(value),
  );
  const markup = offerSheetIcon({ asset: { coverCid: "QmQRymQvJvzZQmsWurAjabCFENe44BsRneqtrUnxd9hUhM" } });
  const containerClasses = markup.match(/^<span class="([^"]+)"/)[1].split(" ");
  const cid = markup.match(/data-content-cid="([^"]+)"/)[1];

  const container = element({ classes: containerClasses });
  const image = element({ dataset: { contentCid: cid } });
  const glyph = element();
  glyph.hidden = true;
  container.querySelector = (selector) => ({ ".app-icon-img": image, ".app-icon-glyph": glyph }[selector] || null);
  const root = {
    querySelectorAll: (selector) => ({
      ".app-icon-raster": [container],
      "img[data-content-cid]": [image],
    }[selector] || []),
  };
  bindRasterIconFallbacks(root);
  await flush();

  // The fallback ran: the glyph shows instead of the image.
  assert.equal(glyph.hidden, false, "precondition: the fallback replaced the failed cover");
  // `.app-icon svg { fill: white }`: the glyph is white, so the tile needs a
  // background of its own. The page's backgrounds are its `.gradient-*` classes.
  assert.match(PAGE_CSS, /\.app-icon svg \{[^}]*fill: white/);
  const backgrounds = [...PAGE_CSS.matchAll(/^\.(gradient-[a-z]+) \{ background:/gm)].map((m) => m[1]);
  const shown = container.classes();
  assert.ok(
    shown.some((name) => backgrounds.includes(name)),
    `the fallback tile has no background, so its white glyph is invisible on the white sheet: classes ${JSON.stringify(shown)}`,
  );
});
