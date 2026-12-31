import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./test-behaviour.sh", import.meta.url));

function fixture(t, ci = "") {
  const root = mkdtempSync(join(tmpdir(), "behaviour-inputs-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const inputs = join(root, "inputs");
  const log = join(root, "commands.jsonl");
  const npmLog = join(root, "npm.json");
  const sdkNpmLog = join(root, "sdk-npm.json");
  const installer = `const fs = require("node:fs"), path = require("node:path");
    fs.appendFileSync(process.env.INPUTS_LOG, JSON.stringify({
      revision: __BUILD__, args: process.argv.slice(2),
      cache: process.env.PLAYWRIGHT_BROWSERS_PATH, gc: process.env.PLAYWRIGHT_SKIP_BROWSER_GC,
      installerNode: process.env.FIXTURE_NODE_VERSION || "host",
    }) + "\\n");
    if (process.argv.includes("--with-deps") && process.env.BROKEN_EXTRA_INDEX) process.exit(100);
    if (process.argv[2] === "install-deps") process.exit(process.env.MISSING_LIBRARY ? 1 : 0);
    if (process.env.FAIL_REVISION === String(__BUILD__)) process.exit(73);
    fs.mkdirSync(path.join(process.env.PLAYWRIGHT_BROWSERS_PATH, "shell-" + __BUILD__), { recursive: true });
  `;
  for (const [prefix, name, version, revision] of [
    ["browser", "playwright", "1.60.0", 1223],
    ["core", "playwright-core", "1.59.1", 1217],
  ]) {
    const packageRoot = join(inputs, prefix, "node_modules", name);
    mkdirSync(packageRoot, { recursive: true });
    writeFileSync(join(packageRoot, "package.json"), JSON.stringify({ version }));
    writeFileSync(join(packageRoot, "cli.js"), installer.replaceAll("__BUILD__", String(revision)));
    if (name === "playwright") {
      const bin = join(inputs, prefix, "node_modules", ".bin");
      mkdirSync(bin);
      writeFileSync(join(bin, "playwright"), `#!/usr/bin/env node\n${installer.replaceAll("__BUILD__", String(revision))}`, { mode: 0o755 });
    }
  }
  const nodeRoot = join(inputs, "core", "node_modules", "node");
  mkdirSync(join(nodeRoot, "bin"), { recursive: true });
  writeFileSync(join(nodeRoot, "package.json"), JSON.stringify({ version: "24.21.0" }));
  const nodeLauncher = `#!/bin/sh\nexport FIXTURE_NODE_VERSION=24.21.0\nexec "${process.execPath}" "$@"\n`;
  writeFileSync(join(nodeRoot, "bin", "node"), nodeLauncher, { mode: 0o755 });
  const bin = join(root, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "npm"), `#!/usr/bin/env node
    const fs = require("node:fs"), path = require("node:path");
    const args = process.argv.slice(2);
    if (args[0] === "ci") {
      fs.writeFileSync(process.env.SDK_NPM_LOG, JSON.stringify(args));
      const sdk = path.join(args[args.indexOf("--prefix") + 1], "node_modules", "@walletconnect", "sign-client");
      fs.mkdirSync(sdk, { recursive: true });
      fs.writeFileSync(path.join(sdk, "package.json"), JSON.stringify({ version:"2.23.9" }));
      process.exit(0);
    }
    fs.writeFileSync(process.env.NPM_LOG, JSON.stringify(args));
    const nodeRoot = path.join(args[args.indexOf("--prefix") + 1], "node_modules", "node");
    fs.mkdirSync(path.join(nodeRoot, "bin"), { recursive: true });
    fs.writeFileSync(path.join(nodeRoot, "package.json"), JSON.stringify({ version: "24.21.0" }));
    fs.writeFileSync(path.join(nodeRoot, "bin", "node"), process.env.NODE_FIXTURE_BIN, { mode: 0o755 });
  `, { mode: 0o755 });
  const env = { ...process.env, CI: ci, BEHAVIOUR_INPUTS: inputs, INPUTS_LOG: log,
    NPM_LOG: npmLog, SDK_NPM_LOG: sdkNpmLog, NODE_FIXTURE_BIN: nodeLauncher, PATH: `${bin}:${process.env.PATH}`,
    PLAYWRIGHT_BROWSERS_PATH: join(root, "cache"), PLAYWRIGHT_SKIP_BROWSER_GC: "0" };
  delete env.FAIL_REVISION;
  delete env.FIXTURE_NODE_VERSION;
  return { env, log, npmLog, sdkNpmLog, nodeRoot, run: () => spawnSync("bash", [script, "inputs"], { env, encoding: "utf8", timeout: 10_000 }) };
}

for (const ci of ["", "true"]) {
  test(`behaviour inputs install both pinned browser builds${ci ? " in CI" : ""}`, t => {
    const { env, log, run } = fixture(t, ci);
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = run();
      assert.equal(result.status, 0, result.stderr);
      const commands = readFileSync(log, "utf8").trim().split("\n").map(JSON.parse).slice(attempt * 2);
      assert.deepEqual(commands, [
        { revision: 1223, args: ["install", "chromium", "--only-shell", ...(ci ? ["--with-deps"] : [])], cache: env.PLAYWRIGHT_BROWSERS_PATH, gc: "1", installerNode: "host" },
        { revision: 1217, args: ["install", "chromium"], cache: env.PLAYWRIGHT_BROWSERS_PATH, gc: "1", installerNode: "24.21.0" },
      ]);
      assert.deepEqual(readdirSync(env.PLAYWRIGHT_BROWSERS_PATH).sort(), ["shell-1217", "shell-1223"]);
    }
  });
}

test("Ubuntu browser setup isolates package sources and checks dependencies before installing either pin", t => {
  const { env, log } = fixture(t, "true");
  const scripts = join(env.BEHAVIOUR_INPUTS, "scripts");
  mkdirSync(scripts);
  const setup = join(scripts, "test-behaviour.sh");
  writeFileSync(setup, readFileSync(script));
  mkdirSync(join(scripts, "walletconnect"));
  for (const name of ["package.json", "package-lock.json"]) {
    writeFileSync(join(scripts, "walletconnect", name), readFileSync(new URL("./walletconnect/" + name, import.meta.url)));
  }
  writeFileSync(join(scripts, "ci-apt-prerequisites.sh"), `set -eu
    test -n "$CI_APT_PACKAGES"
    echo "$CI_APT_PACKAGES" >> "$INPUTS_LOG"
    exit "$APT_RESULT"`);
  env.BROKEN_EXTRA_INDEX = "1";
  const run = () => spawnSync("bash", [setup, "inputs", "--ubuntu-24.04"], { env, encoding: "utf8", timeout: 10_000 });
  env.APT_RESULT = "0";
  const first = run();
  assert.equal(first.status, 0, first.stderr);
  writeFileSync(log, "");
  env.APT_RESULT = "100";
  assert.equal(run().status, 100);
  assert.equal(readFileSync(log, "utf8").trim().split("\n").length, 1);
  env.APT_RESULT = "0";
  env.MISSING_LIBRARY = "1";
  assert.equal(run().status, 1);
  delete env.MISSING_LIBRARY;
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  const [failed, missing, check, restored, ...commands] = readFileSync(log, "utf8").trim().split("\n");
  assert.equal(failed, restored);
  assert.equal(missing, restored);
  assert.match(restored, /\blibnss3\b/);
  assert.match(restored, /\bxvfb\b/);
  assert.deepEqual(JSON.parse(check).args, ["install-deps", "chromium", "--dry-run"]);
  assert.deepEqual(commands.map(JSON.parse).map(({revision, args}) => [revision, args]), [
    [1223, ["install-deps", "chromium", "--dry-run"]],
    [1223, ["install", "chromium", "--only-shell"]],
    [1217, ["install", "chromium"]],
  ]);
});

test("behaviour inputs fail when the older browser build cannot install", t => {
  const { env, run } = fixture(t);
  env.FAIL_REVISION = "1217";
  assert.equal(run().status, 73);
});

test("behaviour inputs install the pinned older CLI and installer runtime together", t => {
  const { env, npmLog, nodeRoot, run } = fixture(t);
  rmSync(nodeRoot, { recursive: true });
  const result = run();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(readFileSync(npmLog, "utf8")), [
    "install", "--prefix", join(env.BEHAVIOUR_INPUTS, "core"), "--no-save", "--package-lock=false",
    "playwright-core@1.59.1", "node@24.21.0",
  ]);
});

test("behaviour inputs reject a missing pinned installer binary instead of using host Node", t => {
  const { nodeRoot, run } = fixture(t);
  rmSync(join(nodeRoot, "bin", "node"));
  const result = run();
  assert.notEqual(result.status, 0, result.stderr);
  assert.match(result.stderr, /node\/bin\/node.*(?:No such file|not found)/);
});


test("behaviour inputs install the locked WalletConnect graph for a clean checkout", t => {
  const {env,sdkNpmLog,run}=fixture(t);
  const result=run();
  assert.equal(result.status,0,result.stderr);
  const prefix=join(env.BEHAVIOUR_INPUTS,"walletconnect");
  assert.deepEqual(JSON.parse(readFileSync(sdkNpmLog,"utf8")),[
    "ci","--prefix",prefix,"--ignore-scripts","--no-audit","--no-fund",
  ]);
  assert.equal(readFileSync(join(prefix,"package-lock.json"),"utf8"),readFileSync(new URL("./walletconnect/package-lock.json",import.meta.url),"utf8"));
});

test("behaviour sharding partitions the full suite with zero duplicates or omissions", () => {
  const list = args => {
    const result = spawnSync("bash", [script, "--list", ...args], { encoding: "utf8", timeout: 10_000 });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim().split("\n").filter(Boolean);
  };
  const full = list([]);
  assert.ok(full.length > 50, `expected full behaviour list, got ${full.length}`);
  assert.ok(full.includes("scripts/release-publish.test.mjs"), "outlier file is present");

  for (const total of [1, 2, 3, 4]) {
    const seen = [];
    for (let index = 1; index <= total; index++) {
      const part = list([`--shard=${index}/${total}`]);
      assert.ok(part.length > 0, `shard ${index}/${total} must be non-empty`);
      assert.ok(
        part.length <= Math.ceil(full.length / total),
        `shard ${index}/${total} must remain balanced (${part.length} vs ${full.length})`,
      );
      seen.push(...part);
    }
    assert.equal(new Set(seen).size, seen.length, `shards for N=${total} must be disjoint`);
    assert.deepEqual([...seen].sort(), [...full].sort(), `shards for N=${total} must equal full suite`);
  }
});

test("behaviour sharded execution runs serial browser and parallel node lanes", t => {
  const root = mkdtempSync(join(tmpdir(), "behaviour-shard-lanes-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const inputs = join(root, "inputs");
  for (const [prefix, pkg, version] of [
    ["browser", "playwright", "1.60.0"],
    ["core", "playwright-core", "1.59.1"],
  ]) {
    const dir = join(inputs, prefix, "node_modules", pkg);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ version }));
  }
  mkdirSync(join(root, "scripts"), { recursive: true });
  writeFileSync(join(root, "scripts", "a.test.mjs"), "// pure node\n");
  writeFileSync(join(root, "scripts", "b.test.mjs"), "// pure node\n");
  writeFileSync(join(root, "scripts", "c-smoke.mjs"), "// browser smoke\n");
  const executed = join(root, "executed.txt");
  writeFileSync(join(root, "scripts", "run-node-tests.mjs"), `
    import { appendFileSync } from "node:fs";
    const files = process.argv.slice(2).filter(arg => !arg.startsWith("-"));
    appendFileSync(${JSON.stringify(executed)}, files.join(",") + "\\n");
  `);
  const customScript = join(root, "scripts", "test-behaviour.sh");
  const patched = readFileSync(script, "utf8")
    .replace(
      /all_files=\([\s\S]*?\n\)/,
      "all_files=(scripts/a.test.mjs scripts/b.test.mjs scripts/c-smoke.mjs)",
    );
  writeFileSync(customScript, patched, { mode: 0o755 });
  const env = { ...process.env, BEHAVIOUR_INPUTS: inputs };
  delete env.ELASTOS_BROWSER_LAUNCH_LEDGER;
  delete env.ELASTOS_BEHAVIOUR_LANES;
  const result = spawnSync("bash", [customScript, "--shard=1/2"], { cwd: root, env, encoding: "utf8", timeout: 10_000 });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Browser launch summary: 0 relaunch\(es\); limit 3; PASS/);
  assert.deepEqual(readFileSync(executed, "utf8").trim().split("\n").sort(), [
    "scripts/a.test.mjs",
    "scripts/c-smoke.mjs",
  ]);
});

test("behaviour sharding rejects malformed or out-of-range shard arguments", () => {
  for (const bad of ["--shard=0/4", "--shard=5/4", "--shard=abc", "--shard=1/0", "--unknown"]) {
    const result = spawnSync("bash", [script, "--list", bad], { encoding: "utf8", timeout: 10_000 });
    assert.notEqual(result.status, 0, `expected failure for ${bad}`);
  }
});

test("behaviour lanes form an exact disjoint partition keeping browser tests serial", () => {
  const full = spawnSync("bash", [script, "--list"], { encoding: "utf8", timeout: 10_000 });
  assert.equal(full.status, 0, full.stderr);
  const all = full.stdout.trim().split("\n").filter(Boolean);

  const lanesResult = spawnSync("bash", [script, "--lanes"], { encoding: "utf8", timeout: 10_000 });
  assert.equal(lanesResult.status, 0, lanesResult.stderr);
  const lanes = JSON.parse(lanesResult.stdout);

  assert.deepEqual(lanes["release-publish"], ["scripts/release-publish.test.mjs"]);
  assert.ok(lanes.browser.length > 50, "expected browser lane to contain browser/smoke tests");
  assert.ok(lanes.node.length > 20, "expected pure-node lane to contain non-browser tests");

  const combined = [...lanes.browser, ...lanes["release-publish"], ...lanes.node];
  assert.equal(new Set(combined).size, combined.length, "lanes must be disjoint");
  assert.deepEqual([...combined].sort(), [...all].sort(), "lanes must equal full suite");

  for (const runtimeBrowserTest of ["scripts/wallet-runtime-fix1.test.mjs", "scripts/wallet-runtime-lane.test.mjs"]) {
    assert.ok(lanes.browser.includes(runtimeBrowserTest), `${runtimeBrowserTest} must stay in serial browser lane`);
    assert.ok(!lanes.node.includes(runtimeBrowserTest), `${runtimeBrowserTest} must not leak into parallel node lane`);
  }
  for (const file of lanes.browser) {
    if (!file.endsWith("-smoke.mjs")) {
      continue;
    }
    assert.ok(lanes.browser.includes(file), `smoke ${file} must stay in serial browser lane`);
  }
  const collectImports = (entry, seen = new Set()) => {
    const abs = new URL(`../${entry}`, import.meta.url).pathname;
    if (seen.has(abs)) return [];
    seen.add(abs);
    const text = readFileSync(abs, "utf8");
    const out = [{ path: entry, text }];
    const dir = entry.includes("/") ? entry.slice(0, entry.lastIndexOf("/")) : ".";
    for (const match of text.matchAll(/(?:from\s*|import\s*\(\s*|require\s*\(\s*)["'](\.[^"']+\.m?js)["']/g)) {
      const target = new URL(match[1], `file://${new URL(`../${dir}/`, import.meta.url).pathname}`).pathname;
      const rootDir = new URL("..", import.meta.url).pathname;
      if (target.startsWith(rootDir)) {
        try {
          out.push(...collectImports(target.slice(rootDir.length), seen));
        } catch {}
      }
    }
    return out;
  };
  for (const file of lanes.node) {
    assert.ok(!file.endsWith("-smoke.mjs"), `smoke ${file} leaked into node lane`);
    for (const member of collectImports(file)) {
      assert.doesNotMatch(member.text, /\b(playwright|chromium|webkit|firefox|launchBrowser)\b/, `${file} -> ${member.path}`);
    }
  }
});

test("behaviour explicit file mode rejects invalid combinations and paths", () => {
  for (const args of [
    ["--shard=1/4", "--", "scripts/test-behaviour.test.mjs"],
    ["--lanes", "--", "scripts/test-behaviour.test.mjs"],
    ["--", "../outside.mjs"],
    ["--", "scripts/does-not-exist-test.mjs"],
  ]) {
    const result = spawnSync("bash", [script, ...args], { encoding: "utf8", timeout: 10_000 });
    assert.notEqual(result.status, 0, `expected failure for ${args.join(" ")}`);
  }
  const subset = spawnSync("bash", [script, "--list", "--", "scripts/test-behaviour.test.mjs"], {
    encoding: "utf8",
    timeout: 10_000,
  });
  assert.equal(subset.status, 0, subset.stderr);
  assert.deepEqual(subset.stdout.trim().split("\n"), ["scripts/test-behaviour.test.mjs"]);
});

test("behaviour lanes enforce the global limit-3 relaunch budget across lanes", t => {
  const root = mkdtempSync(join(tmpdir(), "behaviour-lanes-budget-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const inputs = join(root, "inputs");
  for (const [prefix, pkg, version] of [
    ["browser", "playwright", "1.60.0"],
    ["core", "playwright-core", "1.59.1"],
  ]) {
    const dir = join(inputs, prefix, "node_modules", pkg);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ version }));
  }
  mkdirSync(join(root, "scripts"), { recursive: true });
  writeFileSync(join(root, "scripts", "release-publish.test.mjs"), "// pure node\n");
  writeFileSync(join(root, "scripts", "a.test.mjs"), "// pure node\n");
  writeFileSync(join(root, "scripts", "b-smoke.mjs"), "// browser smoke\n");
  writeFileSync(join(root, "scripts", "run-node-tests.mjs"), `
    import { appendFileSync } from "node:fs";
    const ledger = process.env.ELASTOS_BROWSER_LAUNCH_LEDGER;
    const files = process.argv.slice(2).filter(arg => !arg.startsWith("-"));
    if (files.some(f => f.includes("b-smoke"))) {
      appendFileSync(ledger, "relaunch-1\\nrelaunch-2\\n");
    } else if (files.some(f => f.includes("release-publish"))) {
      appendFileSync(ledger, "relaunch-3\\nrelaunch-4\\n");
    }
  `);
  const customScript = join(root, "scripts", "test-behaviour.sh");
  const patched = readFileSync(script, "utf8")
    .replace(
      /all_files=\([\s\S]*?\n\)/,
      "all_files=(scripts/a.test.mjs scripts/release-publish.test.mjs scripts/b-smoke.mjs)",
    );
  writeFileSync(customScript, patched, { mode: 0o755 });
  const env = { ...process.env, BEHAVIOUR_INPUTS: inputs };
  delete env.ELASTOS_BROWSER_LAUNCH_LEDGER;
  delete env.ELASTOS_BEHAVIOUR_LANES;
  const result = spawnSync("bash", [customScript], { cwd: root, env, encoding: "utf8", timeout: 10_000 });
  assert.notEqual(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /Browser launch summary: 4 relaunch\(es\); limit 3; FAIL/);
});

test("behaviour lanes kill detached TERM-resistant descendants on SIGTERM to script PID", async t => {
  const { spawn } = await import("node:child_process");
  const root = mkdtempSync(join(tmpdir(), "behaviour-lanes-sigterm-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const inputs = join(root, "inputs");
  for (const [prefix, pkg, version] of [["browser", "playwright", "1.60.0"], ["core", "playwright-core", "1.59.1"]]) {
    const dir = join(inputs, prefix, "node_modules", pkg);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ version }));
  }
  mkdirSync(join(root, "scripts"), { recursive: true });
  const pidFile = join(root, "descendant.pid");
  writeFileSync(join(root, "scripts", "a.test.mjs"), "// pure node\n");
  writeFileSync(join(root, "scripts", "run-node-tests.mjs"), `
    import { writeFileSync } from "node:fs";
    import { spawn } from "node:child_process";
    const child = spawn(process.execPath, ["-e", 'process.on("SIGTERM", () => {}); setInterval(() => {}, 1000);'], { stdio: "ignore" });
    writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
    setInterval(() => {}, 1000);
  `);
  const customScript = join(root, "scripts", "test-behaviour.sh");
  writeFileSync(
    customScript,
    readFileSync(script, "utf8").replace(/all_files=\([\s\S]*?\n\)/, "all_files=(scripts/a.test.mjs)"),
    { mode: 0o755 },
  );
  const env = { ...process.env, BEHAVIOUR_INPUTS: inputs };
  delete env.ELASTOS_BROWSER_LAUNCH_LEDGER;
  delete env.ELASTOS_BEHAVIOUR_LANES;
  const proc = spawn("bash", [customScript], { cwd: root, env, stdio: "ignore" });
  const deadline = Date.now() + 8000;
  let childPid = null;
  while (Date.now() < deadline) {
    try {
      const raw = readFileSync(pidFile, "utf8").trim();
      if (raw) {
        childPid = Number(raw);
        break;
      }
    } catch {}
    await new Promise(r => setTimeout(r, 50));
  }
  assert.ok(childPid > 0, "descendant process must start");
  process.kill(proc.pid, "SIGTERM");
  const code = await new Promise(resolve => proc.once("exit", status => resolve(status)));
  assert.notEqual(code, 0);
  assert.throws(() => process.kill(childPid, 0), { code: "ESRCH" }, "detached descendant must be dead");
});

test("source gate preserves stdout/stderr, drains peers on failure, and reaps SIGTERM descendants", async t => {
  const { spawn } = await import("node:child_process");
  const sourceGateScript = fileURLToPath(new URL("./test-source-gate.sh", import.meta.url));
  const raw = readFileSync(sourceGateScript, "utf8");
  const fnStart = raw.indexOf("run_parallel()");
  const fnEnd = raw.indexOf("\nrelease()", fnStart);
  const runParallelFn = raw.slice(fnStart, fnEnd);

  const root = mkdtempSync(join(tmpdir(), "source-gate-drain-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const peerMarker = join(root, "peer-cleanup.done");
  writeFileSync(join(root, "job0.mjs"), 'console.log("job0-out"); console.error("job0-err");\n');
  writeFileSync(join(root, "job1.mjs"), 'console.log("job1-out"); console.error("job1-err"); process.exit(3);\n');
  writeFileSync(
    join(root, "job2.mjs"),
    `import { writeFileSync } from "node:fs"; console.log("job2-out"); setTimeout(() => { writeFileSync(${JSON.stringify(peerMarker)}, "cleaned"); }, 250);\n`,
  );
  const harness = join(root, "harness.sh");
  writeFileSync(harness, `#!/usr/bin/env bash
set -euo pipefail
${runParallelFn}
run_parallel \\
  "node ${join(root, "job0.mjs")}" \\
  "node ${join(root, "job1.mjs")}" \\
  "node ${join(root, "job2.mjs")}"
`, { mode: 0o755 });
  const res = spawnSync("bash", [harness], { encoding: "utf8", env: { ...process.env, ELASTOS_SOURCE_GATE_JOBS: "4" }, timeout: 10_000 });
  assert.equal(res.status, 3, res.stderr);
  assert.match(res.stdout, /job0-out/);
  assert.match(res.stdout, /job1-out/);
  assert.match(res.stdout, /job2-out/);
  assert.doesNotMatch(res.stdout, /job0-err|job1-err/);
  assert.match(res.stderr, /job0-err/);
  assert.match(res.stderr, /job1-err/);
  assert.match(res.stderr, /source-gate FAILED \(exit 3\)/);
  assert.equal(readFileSync(peerMarker, "utf8"), "cleaned", "peer job must drain instead of being killed mid-cleanup");

  const pidFile = join(root, "term-resistant.pid");
  writeFileSync(
    join(root, "term.mjs"),
    `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); process.on("SIGTERM", () => {}); setInterval(() => {}, 1000);\n`,
  );
  const termHarness = join(root, "term.sh");
  writeFileSync(termHarness, `#!/usr/bin/env bash
set -euo pipefail
${runParallelFn}
run_parallel "node ${join(root, "term.mjs")}"
`, { mode: 0o755 });
  const termProc = spawn("bash", [termHarness], { env: { ...process.env, ELASTOS_SOURCE_GATE_JOBS: "2" }, stdio: "ignore" });
  const deadline = Date.now() + 8000;
  let jobPid = null;
  while (Date.now() < deadline) {
    try {
      const s = readFileSync(pidFile, "utf8").trim();
      if (s) {
        jobPid = Number(s);
        break;
      }
    } catch {}
    await new Promise(r => setTimeout(r, 50));
  }
  assert.ok(jobPid > 0, "release job must start");
  process.kill(termProc.pid, "SIGTERM");
  const exitCode = await new Promise(resolve => termProc.once("exit", code => resolve(code)));
  assert.notEqual(exitCode, 0);
  assert.throws(() => process.kill(jobPid, 0), { code: "ESRCH" }, "TERM-resistant job must be killed on SIGTERM");
});

test("source gate runs each isolated pre-push case once and rejects missing or failing cases", t => {
  const root = mkdtempSync(join(tmpdir(), "source-gate-cases-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const scripts = join(root, "scripts");
  mkdirSync(scripts);
  const gate = join(scripts, "test-source-gate.sh");
  writeFileSync(gate, readFileSync(new URL("./test-source-gate.sh", import.meta.url)));
  writeFileSync(join(scripts, "run-node-tests.mjs"), "console.log('capsule check');");
  writeFileSync(join(scripts, "ci-local-prepush-test.py"), `
import os, time, unittest
from pathlib import Path

class Parent(unittest.TestCase):
    if os.environ.get("SHARED_SETUP"):
        @classmethod
        def setUpClass(cls):
            pass

class Fixture(Parent):
    def check(self):
        name = self.id().split(".", 1)[1]
        Path(name).touch(exist_ok=False)
        if name == "Fixture.test_0":
            deadline = time.monotonic() + 3
            while not Path("Fixture.test_1").exists():
                self.assertLess(time.monotonic(), deadline, "independent case did not start")
                time.sleep(.02)
        self.assertNotEqual(name, os.environ.get("FAIL_CASE"))

for i in range(int(os.environ["CASES"])):
    setattr(Fixture, "test_" + str(i), Fixture.check)
if __name__ == "__main__":
    unittest.main()
`);
  const run = (cases, fail = "", shared = "") => spawnSync("bash", [gate, "prepush"], {
    encoding: "utf8", timeout: 10_000,
    env: { ...process.env, ELASTOS_SOURCE_GATE_JOBS: "2", CASES: String(cases), FAIL_CASE: fail, SHARED_SETUP: shared },
  });
  const result = run(5);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(readdirSync(root).sort(), [...Array.from({ length: 5 }, (_, i) => "Fixture.test_" + i), "scripts"]);
  assert.equal(result.stdout.match(/capsule check/g)?.length, 1);
  for (const name of readdirSync(root)) if (name.startsWith("Fixture.")) rmSync(join(root, name));
  assert.notEqual(run(0).status, 0);
  const unsafe = run(5, "", "1");
  assert.equal(unsafe.status, 1);
  assert.match(unsafe.stderr, /requires a single process/);
  assert.equal(run(5, "Fixture.test_2").status, 1);
});

test("the combined source gate runs each section once and propagates UI failure", t => {
  const root = mkdtempSync(join(tmpdir(), "source-gate-sections-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const scripts = join(root, "scripts");
  mkdirSync(scripts);
  const gate = join(scripts, "test-source-gate.sh");
  writeFileSync(gate, readFileSync(new URL("./test-source-gate.sh", import.meta.url)));
  for (const suite of ["ci-local-prepush-test.py", "setup-source-home-native-browser-test.py", "prepare-release-platform-test.py"]) {
    writeFileSync(join(scripts, suite), "import unittest\nclass Cases(unittest.TestCase):\n    def test_example(self): pass\n");
  }
  // Exercise the real scheduler and discovery. Only replace the individual commands.
  for (const command of ["bash", "node", "python3"]) {
    writeFileSync(join(root, command), `#!/bin/bash
if [[ "${command}" == python3 && "$1" == - ]]; then exec "$(PATH="$REAL_PATH" command -v python3)" "$@"; fi
if [[ "${command}" == bash && "$1" == scripts/test-source-gate.sh ]]; then exec /bin/bash "$@"; fi
echo "${command} $*"
if [[ "$FAIL_UI" == yes && "$1" == --version ]]; then exit 17; fi
`, { mode: 0o755 });
  }
  const run = (args, fail = false) => {
    const result = spawnSync("/bin/bash", [gate, ...args], {
      encoding: "utf8", timeout: 12_000,
      env: { ...process.env, REAL_PATH: process.env.PATH, PATH: root + ":" + process.env.PATH,
        ELASTOS_SOURCE_GATE_JOBS: fail ? "1" : "3", FAIL_UI: fail ? "yes" : "no" },
    });
    assert.equal(result.status, fail ? 17 : 0, result.stderr);
    if (fail) assert.match(result.stderr, /Stopped before starting [1-9]\d* remaining checks/);
    return result.stdout.trim().split("\n");
  };
  const steps = ["product-data", "prepush", "product-ui", "release"].flatMap(section => run([section]));
  assert.equal(new Set(steps).size, steps.length);
  assert.deepEqual(run([]).sort(), steps.sort());
  run([], true);
});
