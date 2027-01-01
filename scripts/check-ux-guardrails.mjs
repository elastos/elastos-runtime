#!/usr/bin/env node
// Permanent UX, CSS token, and regression guardrails for ElastOS 2.1+ capsules.
// Runs in `just product-data` so regressions cannot slip past fixture tests again.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const GUARDED_CAPSULES = [
  "marketplace",
  "creator",
  "wallet",
  "inbox",
  "library",
  "home-gui",
  "system",
];

// Documented pre-existing exceptions deferred to 2.1.1 (must be retired once
// Settings-family and shell token cleanup land; see ux-alignment-and-rc5-audit.md).
const DEFERRED_UNDEFINED_CSS_VARS = new Map([
  ["home-gui", new Set(["--ink"])],
  ["system", new Set(["--ink", "--line", "--accent", "--brand"])],
]);

function stripComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, "");
}

function collectDefinedVars(text) {
  const defs = new Set();
  for (const m of text.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)) {
    defs.add(m[1]);
  }
  for (const m of text.matchAll(/setProperty\(\s*["'](--[a-zA-Z0-9_-]+)["']/g)) {
    defs.add(m[1]);
  }
  return defs;
}

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

export function checkUndefinedCssVars(root = ROOT) {
  const failures = [];
  const sharedCss = stripComments(
    fs.readFileSync(path.join(root, "capsules/_shared/elastos-ui.css"), "utf8"),
  );
  const sharedDefs = collectDefinedVars(sharedCss);

  for (const cap of GUARDED_CAPSULES) {
    const dir = path.join(root, "capsules", cap, "browser");
    if (!fs.existsSync(dir)) continue;
    const defs = new Set(sharedDefs);
    const cssFiles = [];

    for (const full of walkFiles(dir)) {
      const rel = path.relative(root, full);
      if (full.endsWith(".css")) {
        const clean = stripComments(fs.readFileSync(full, "utf8"));
        cssFiles.push({ file: rel, css: clean });
        for (const d of collectDefinedVars(clean)) defs.add(d);
      } else if (full.endsWith(".html")) {
        const html = fs.readFileSync(full, "utf8");
        const styles = [...html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/gi)]
          .map((m) => stripComments(m[1]))
          .join("\n");
        if (styles) {
          cssFiles.push({ file: rel, css: styles });
        }
        for (const d of collectDefinedVars(html)) defs.add(d);
      } else if (full.endsWith(".js") || full.endsWith(".mjs")) {
        const js = fs.readFileSync(full, "utf8");
        for (const d of collectDefinedVars(js)) defs.add(d);
      }
    }

    const allowed = DEFERRED_UNDEFINED_CSS_VARS.get(cap) || new Set();
    for (const { file, css } of cssFiles) {
      for (const m of css.matchAll(/var\(\s*(--[a-zA-Z0-9_-]+)\s*([,)])/g)) {
        const name = m[1];
        const terminator = m[2];
        if (terminator === ")" && !defs.has(name) && !allowed.has(name)) {
          failures.push(`Undefined CSS var ${name} (no fallback) in ${file}`);
        }
      }
    }
  }
  return failures;
}

export function checkMarketplaceGuardrails(root = ROOT) {
  const failures = [];
  const shopCard = fs.readFileSync(
    path.join(root, "capsules/marketplace/browser/src/shop-card.js"),
    "utf8",
  );
  if (/data-action=["']subscribe-channel["']/.test(shopCard)) {
    failures.push(
      "capsules/marketplace/browser/src/shop-card.js exposes unfinished subscribe-channel action",
    );
  }
  const marketJs = fs.readFileSync(
    path.join(root, "capsules/marketplace/browser/marketplace.js"),
    "utf8",
  );
  for (const mime of ["application", "pdf", "ebook"]) {
    const pattern = new RegExp(`\\b${mime}\\s*:\\s*["']Documents["']`);
    if (!pattern.test(marketJs)) {
      failures.push(
        `capsules/marketplace/browser/marketplace.js must map "${mime}" -> "Documents" in channelCategoryLabel`,
      );
    }
  }
  return failures;
}

export function checkRecoveryKitCopy(root = ROOT) {
  const failures = [];
  const sysHtml = fs.readFileSync(
    path.join(root, "capsules/system/browser/index.html"),
    "utf8",
  );
  if (/Add a password\./i.test(sysHtml) && /placeholder=["']Optional password["']/i.test(sysHtml)) {
    failures.push(
      "capsules/system/browser/index.html has contradictory Recovery Kit password copy ('Add a password.' + 'Optional password')",
    );
  }
  return failures;
}

export function runAllGuardrails(root = ROOT) {
  return [
    ...checkUndefinedCssVars(root),
    ...checkMarketplaceGuardrails(root),
    ...checkRecoveryKitCopy(root),
  ];
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const failures = runAllGuardrails(ROOT);
  if (failures.length > 0) {
    console.error("[ux-guardrails] FAIL:");
    for (const f of failures) console.error(`  - ${f}`);
    process.exit(1);
  }
  console.log(JSON.stringify({ ok: true, capsules: GUARDED_CAPSULES.length }));
}
