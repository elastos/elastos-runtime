import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const scripts = dirname(fileURLToPath(import.meta.url));
const fixtures = join(scripts, "fixtures/node-test-runner");
const env = { ...process.env };
delete env.NODE_TEST_CONTEXT;
// A pull request's behaviour job sets this; each suite chooses its own.
delete env.ELASTOS_TEST_BAIL;
delete env.ELASTOS_BEHAVIOUR_LANES;

// Exercise the actual shell entry point with its real discovery arguments.
// Only its test files and Browser package receipts are replaced by tiny fixtures.
function suite(t, name, timeout = 10_000, overrides = {}, extraEnv = {}, args = [], run = spawnSync) {
  const root = mkdtempSync(join(tmpdir(), "node-runner-guard-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "scripts/lib"), { recursive: true });
  for (const file of ["test-behaviour.sh", "run-node-tests.mjs", "lib/node-test-events.mjs", "lib/owned-test-worker.mjs", "lib/node-test-worker-lifetime.mjs", "lib/browser-launch-recovery.mjs", "lib/webkit-macos-sandbox.mjs", "lib/owned_removal.py"]) {
    cpSync(join(scripts, file), join(root, "scripts", file));
  }
  const script = readFileSync(join(root, "scripts/test-behaviour.sh"), "utf8");
  const match = script.match(/all_files=\(([\s\S]*?)\)/);
  assert.ok(match, "the suite supplies its explicit file list");
  const paths = match[1].trim().split(/\s+/);
  assert.equal(paths[0], "elastos/esp/projections.test.mjs", "the suite supplies its explicit file list");

  for (const pattern of paths) {
    const file = join(root, pattern.replaceAll("*", "fixture"));
    mkdirSync(dirname(file), { recursive: true });
    cpSync(join(fixtures, overrides[pattern] ?? (pattern === "scripts/*.test.mjs" ? name : "pass.mjs")), file);
  }
  const inputs = join(root, "inputs");
  for (const [prefix, pkg, version] of [["browser", "playwright", "1.60.0"], ["core", "playwright-core", "1.59.1"]]) {
    const path = join(inputs, prefix, "node_modules", pkg);
    mkdirSync(path, { recursive: true });
    writeFileSync(join(path, "package.json"), JSON.stringify({ version }));
  }
  // Short timeouts belong only to this isolated copy of the runner.
  if (timeout !== 10_000) {
    const path = join(root, "scripts/test-behaviour.sh");
    const runner = "scripts/run-node-tests.mjs ";
    assert.ok(script.includes(runner), "fixture can shorten the ordinary runner budget");
    writeFileSync(path, script.replace(runner, `scripts/run-node-tests.mjs --timeout=${timeout} `));
  }
  const flags = typeof args === "function" ? args(paths) : args;
  return run("bash", [join(root, "scripts/test-behaviour.sh"), ...flags], {
    cwd: root, env: { ...env, BEHAVIOUR_INPUTS: inputs, ...extraEnv }, encoding: "utf8", timeout: 60_000, maxBuffer: 5 * 1024 * 1024,
  });
}

for (const name of ["cut-off.mjs", "early-exit.mjs"]) {
  test(`behaviour gate rejects incomplete file: ${name}`, t => {
    const result = suite(t, name);
    assert.ifError(result.error);
    assert.notEqual(result.status, 0, result.stdout);
    assert.match(result.stderr, /scripts\/fixture.test.mjs: incomplete results/);
    if (name === "cut-off.mjs") assert.match(result.stderr, /first unfinished: first unfinished test/);
  });
}

const followSmoke = "scripts/assistant-follow-input-browser-smoke.mjs";
// A later smoke in the same serial browser lane reveals whether that lane continued.
const laterSmoke = "scripts/home-update-reload-browser-smoke.mjs";

test("behaviour gate rejects an incomplete dedicated follow smoke", t => {
  const result = suite(t, "pass.mjs", 10_000, {
    [followSmoke]: "early-exit.mjs",
  });
  assert.ifError(result.error);
  assert.notEqual(result.status, 0, result.stdout);
  assert.match(result.stderr, /scripts\/assistant-follow-input-browser-smoke\.mjs: incomplete results/);
});

test("behaviour gate forwards bail to the dedicated follow smoke", t => {
  const result = suite(t, "pass.mjs", 10_000, {
    [laterSmoke]: "assertions.mjs",
    [followSmoke]: "fail.mjs",
  }, { ELASTOS_TEST_BAIL: "1" });
  assert.ifError(result.error);
  assert.notEqual(result.status, 0, result.stdout);
  assert.match(result.stderr, /--bail: .*scripts\/assistant-follow-input-browser-smoke\.mjs failed/);
  assert.doesNotMatch(result.stdout, /plain assertions completed/);
});

test("behaviour gate forwards the CLI bail flag to the dedicated follow smoke", t => {
  const result = suite(t, "pass.mjs", 10_000, {
    [laterSmoke]: "assertions.mjs",
    [followSmoke]: "fail.mjs",
  }, {}, ["--bail"]);
  assert.ifError(result.error);
  assert.notEqual(result.status, 0, result.stdout);
  assert.match(result.stderr, /--bail: .*scripts\/assistant-follow-input-browser-smoke\.mjs failed/);
  assert.doesNotMatch(result.stdout, /plain assertions completed/);
});

for (const follow of ["fail.mjs", "early-exit.mjs"]) {
  test(`non-bail behaviour continues after ${follow} in the dedicated follow smoke and still fails`, t => {
    const result = suite(t, "pass.mjs", 10_000, {
      [laterSmoke]: "assertions.mjs",
      [followSmoke]: follow,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stdout + result.stderr, /scripts\/assistant-follow-input-browser-smoke\.mjs/);
    assert.match(result.stdout, /plain assertions completed/);
    assert.doesNotMatch(result.stderr, /--bail/);
  });
}

test("non-bail behaviour reports remaining failures after the dedicated follow smoke fails", t => {
  const result = suite(t, "pass.mjs", 10_000, {
    [laterSmoke]: "fail.mjs",
    [followSmoke]: "fail.mjs",
  }, { ELASTOS_BEHAVIOUR_LANES: "1" });
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout + result.stderr, /scripts\/assistant-follow-input-browser-smoke\.mjs/);
  assert.match(result.stdout + result.stderr, /scripts\/home-update-reload-browser-smoke\.mjs/);
});

test("non-bail behaviour stops on SIGINT instead of starting remaining files", { timeout: 30_000 }, async t => {
  let ready, laterStarted;
  const child = suite(t, "pass.mjs", 10_000, {}, {}, [], (command, args, options) => {
    ready = join(options.cwd, "follow-ready");
    laterStarted = join(options.cwd, "later-started");
    writeFileSync(join(options.cwd, laterSmoke),
      `import { writeFileSync } from 'node:fs'; writeFileSync(${JSON.stringify(laterStarted)}, 'started');`);
    writeFileSync(join(options.cwd, followSmoke),
      `import { writeFileSync } from 'node:fs';writeFileSync(${JSON.stringify(ready)}, 'ready');setInterval(() => {}, 1000);`);
    // A new session confines the signal to this fixture and its own workers.
    return spawn(command, args, { ...options, detached: true });
  });
  let stderr = "";
  child.stdout.resume();
  child.stderr.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
  const closed = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  t.after(async () => {
    // Let the coordinator terminate and reap its detached lane workers.
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await closed;
  });
  const deadline = Date.now() + 10_000;
  while (!existsSync(ready) && Date.now() < deadline && child.exitCode === null && child.signalCode === null) {
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  assert.ok(existsSync(ready), `the dedicated smoke started: ${stderr}`);
  process.kill(-child.pid, "SIGINT");
  const result = await closed;
  assert.notEqual(result.code, 0, stderr);
  assert.equal(existsSync(laterStarted), false, "a cancelled lane must leave its next file unstarted");
});

test("a failed follow-only shard retains its failure without an empty runner", t => {
  const result = suite(t, "pass.mjs", 10_000, {
    [followSmoke]: "fail.mjs",
  }, {}, paths => {
    const index = paths.indexOf(followSmoke);
    assert.ok(index >= 0);
    return [`--shard=${index + 1}/${paths.length}`];
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stderr);
  assert.equal((result.stdout.match(/Node test guard: FAIL/g) ?? []).length, 1);
  assert.doesNotMatch(result.stdout, /Node test guard: PASS/);
});

test("behaviour shards execute the dedicated follow smoke exactly once across the suite", t => {
  const counts = [1, 2].map(index => {
    const result = suite(t, "pass.mjs", 10_000, {
      [followSmoke]: "assertions.mjs",
    }, {}, [`--shard=${index}/2`]);
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    return (result.stdout.match(/plain assertions completed/g) ?? []).length;
  });
  assert.deepEqual(counts.sort(), [0, 1]);
});

test("a shard containing only the dedicated follow smoke completes without an empty runner", t => {
  const result = suite(t, "pass.mjs", 10_000, {
    [followSmoke]: "assertions.mjs",
  }, {}, paths => {
    const index = paths.indexOf(followSmoke);
    assert.ok(index >= 0);
    return [`--shard=${index + 1}/${paths.length}`];
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal((result.stdout.match(/plain assertions completed/g) ?? []).length, 1);
  assert.equal((result.stdout.match(/Node test guard: PASS/g) ?? []).length, 1);
});

test("non-bail behaviour continues after the dedicated follow smoke times out", t => {
  const result = suite(t, "pass.mjs", 3000, {
    [followSmoke]: "open-handle.mjs",
    [laterSmoke]: "assertions.mjs",
  }, {}, [], (command, args, options) => {
    // Shorten the dedicated watchdog only in the copied script.
    const source = readFileSync(args[0], "utf8");
    writeFileSync(args[0], source.replace("--timeout=240000", "--timeout=3000"));
    return spawnSync(command, args, options);
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /scripts\/assistant-follow-input-browser-smoke\.mjs: timed out after 6000ms/);
  assert.match(result.stdout, /plain assertions completed/);
});

test("explicit files give the slow Assistant smoke its own budget", t => {
  // These scripts take 3.6s and hang, respectively. The ordinary file must
  // still reach its 3s inactivity deadline after the Assistant file completes.
  const result = suite(t, "pass.mjs", 1500, {
    [followSmoke]: "slow-assertions.mjs",
    [laterSmoke]: "open-handle.mjs",
  }, {}, ["--", followSmoke, laterSmoke]);
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stdout, /whole-file assertions completed/);
  assert.match(result.stderr, /scripts\/home-update-reload-browser-smoke\.mjs: timed out after 3000ms/);
});

test("behaviour gate accepts duplicates, nested tests, skips and todos", t => {
  const result = suite(t, "pass.mjs");
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /skipped [1-9]/);
  assert.match(result.stdout, /todo [1-9]/);
});

test("behaviour gate waits for tests declared by a live handle", t => {
  const result = suite(t, "late-declaration.mjs");
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /later declared test/);
});

test("runner bounds a hung test and names it", () => {
  const result = spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), "--timeout=3000", join(fixtures, "hang.mjs")], {
    encoding: "utf8", timeout: 30_000,
  });
  assert.ifError(result.error);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /hang.mjs: timed out.*first unfinished: hung test/);
});

for (const [name, title] of [["blocked.mjs", "blocked event loop"], ["open-handle.mjs", "test with leaked interval"]]) {
  test(`runner stops ${name}`, () => {
    const result = spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), "--timeout=3000", join(fixtures, name)], {
      encoding: "utf8", timeout: 30_000,
    });
    assert.ifError(result.error);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /timed out after 6000ms/);
    assert.ok(result.stderr.includes(title), result.stderr);
  });
}

test("runner names a killed test", () => {
  const result = spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), join(fixtures, "killed.mjs")], { encoding: "utf8", timeout: 30_000 });
  assert.ifError(result.error);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /first unfinished: killed test/);
});

test("behaviour gate reports every result under pipe backpressure", t => {
  const result = suite(t, "pressure.mjs");
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal((result.stdout.match(/✔ declared /g) ?? []).length, 1000);
});

test("runner accepts a completed plain assertion script", () => {
  const result = spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), join(fixtures, "assertions.mjs")], { encoding: "utf8", timeout: 30_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /plain assertions completed/);
});

test("repository gate entry points keep the completion supervisor", () => {
  for (const file of ["scripts/test-behaviour.sh", "scripts/test-source-gate.sh", "justfile", "elastos/esp/package.json"]) {
    const source = readFileSync(join(scripts, "..", file), "utf8");
    assert.doesNotMatch(source, /node (?:--experimental-strip-types )?--test(?:\s|$)/, file);
    assert.ok(source.includes("scripts/run-node-tests.mjs"), file);
  }
});

test("runner permits a whole-file assertion journey beyond one test budget", () => {
  const result = spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), "--timeout=3000", join(fixtures, "slow-assertions.mjs")], {
    encoding: "utf8", timeout: 30_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /whole-file assertions completed/);
});

test("completed worker stays complete when its summary is buffered behind another file", t => {
  const result = suite(t, "pass.mjs", 3000, {
    "capsules/*/browser/*.test.mjs": "progress.mjs",
    "scripts/model-preparation-failure-smoke.mjs": "long-progress.mjs",
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /long progress 15/);
});

test("two stalled workers shut down without a second process-group kill", t => {
  const root = mkdtempSync(join(tmpdir(), "node-runner-two-stalls-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const files = ["one.mjs", "two.mjs"].map(name => join(root, name));
  for (const file of files) cpSync(join(fixtures, "open-handle.mjs"), file);
  const result = spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), "--timeout=3000", ...files], { encoding: "utf8", timeout: 30_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /timed out after 6000ms/);
  assert.doesNotMatch(result.stderr, /kill EPERM|run-node-tests.mjs:\d/);
});

test("supervisor delegates group signals to the ownership-checked worker", () => {
  const source = readFileSync(join(scripts, "run-node-tests.mjs"), "utf8");
  assert.doesNotMatch(source, /process\.kill\(-child\.pid/);
  assert.match(source, /spawnOwnedTestWorker/);
});

test("synchronous test starts refresh the deadline while reporter events are buffered", () => {
  const result = spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), "--timeout=3000", join(fixtures, "synchronous-progress.mjs")], {
    encoding: "utf8", timeout: 30_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /pass 16/);
});

test('runner limits simultaneous files so Browser processes have a fixed memory bound', t => {
  const directory=mkdtempSync(join(tmpdir(),'node-runner-concurrency-'));
  t.after(()=>rmSync(directory,{recursive:true,force:true}));
  const log=join(directory,'events.jsonl');
  const files=[0,1,2].map(i=>{
    const file=join(directory,`case-${i}.mjs`);
    writeFileSync(file,`import test from 'node:test';import {appendFileSync} from 'node:fs';test('bounded file ${i}',async()=>{appendFileSync(${JSON.stringify(log)},JSON.stringify({kind:'start'})+'\\n');await new Promise(r=>setTimeout(r,200));appendFileSync(${JSON.stringify(log)},JSON.stringify({kind:'end'})+'\\n');});`);
    return file;
  });
  const result=spawnSync(process.execPath,[join(scripts,'run-node-tests.mjs'),...files],{encoding:'utf8',timeout:30000});
  assert.ifError(result.error);assert.equal(result.status,0,result.stderr);
  let active=0,max=0;for(const line of readFileSync(log,'utf8').trim().split('\n')){active+=JSON.parse(line).kind==='start'?1:-1;max=Math.max(max,active);}
  assert.equal(max,1);assert.equal(active,0);
});

test("runner --bail stops after the first failed file and names its failure", t => {
  const directory = mkdtempSync(join(tmpdir(), "node-runner-bail-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  // Keep both files in the same temp directory with explicit order prefixes so
  // Node's lexicographical test file sort always runs fail.mjs before later.mjs,
  // even when the checkout lives under a path that sorts after tmpdir() (e.g. /work/src vs /tmp).
  const firstFail = join(directory, "01-fail.mjs");
  writeFileSync(firstFail, readFileSync(join(fixtures, "fail.mjs"), "utf8"));
  const later = join(directory, "02-later.mjs");
  writeFileSync(later, `import test from 'node:test';test('later file', async () => { await new Promise(r => setTimeout(r, 2000)); console.log('LATER FILE RAN'); });`);
  const run = (...flags) => spawnSync(process.execPath, [join(scripts, "run-node-tests.mjs"), ...flags, firstFail, later], {
    env, encoding: "utf8", timeout: 30_000,
  });
  const bailed = run("--bail");
  assert.ifError(bailed.error);
  assert.notEqual(bailed.status, 0);
  assert.doesNotMatch(bailed.stdout, /LATER FILE RAN/);
  assert.match(bailed.stderr, /--bail: .*fail\.mjs failed; stopping before the remaining files/);
  assert.match(bailed.stderr, /--bail: failed: fails with a named cause .*: bail fixture failure/);
  assert.match(bailed.stderr, /--bail: 1 file\(s\) stopped or not run/);
  assert.doesNotMatch(bailed.stderr, /incomplete results/);
  const full = run();
  assert.ifError(full.error);
  assert.notEqual(full.status, 0);
  assert.match(full.stdout, /LATER FILE RAN/);
  assert.doesNotMatch(full.stderr, /--bail/);
});

test("behaviour gate bails only when ELASTOS_TEST_BAIL is set", t => {
  const bailed = suite(t, "fail.mjs", 10_000, {}, { ELASTOS_TEST_BAIL: "1" });
  assert.ifError(bailed.error);
  assert.notEqual(bailed.status, 0);
  assert.match(bailed.stderr, /--bail: .*scripts\/fixture\.test\.mjs failed/);
  for (const extraEnv of [{}, { ELASTOS_TEST_BAIL: "0" }]) {
    const full = suite(t, "fail.mjs", 10_000, {}, extraEnv);
    assert.ifError(full.error);
    assert.notEqual(full.status, 0);
    assert.doesNotMatch(full.stderr, /--bail/);
  }
});
