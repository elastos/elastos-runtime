import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { extname } from "node:path";
import { jsonResponse, startSystemFixtureServer } from "./system-uiux-fixture.mjs";
import { productSmokeLaunchOptions, requireProductSmokePlaywright } from "./product-smoke-browser.mjs";

const mint = "a".repeat(64), handle = "b".repeat(64);
const root = new URL("../", import.meta.url);
const media = new URL("./lib/elacity-player-dash-fixture/", import.meta.url);
// Same wire shape as WalletProviderRequestV2. A bare slug hides a real routing bug.
const requestId = "wallet-request:" + "c".repeat(32);
const playback = {
  id: "wallet-approval-request:" + requestId, kind: "wallet_approval_request", title: "Playback access",
  body: "Approve playback of Sample Film.", read: false, severity: "attention", created_at: 1,
  passkey_approval: true, source_app: "", action_ref: { app: "wallet", action_id: "wallet-approve-request:" + requestId },
};

const prices = {
  id: "external-http-request:wallet-prices", source_app: "wallet", kind: "external_http_request",
  title: "Allow price updates?", body: "Read prices from CoinGecko.", severity: "attention", read: false,
  action_ref: { app: "inbox", action_id: "wallet-price-http-approve:coingecko" },
};
const sharing = {
  id: "public-metadata", source_app: "creator", kind: "public_metadata_consent",
  title: "Share listing details?", body: "Details will be public.", severity: "info", read: true,
  action_ref: { app: "inbox", action_id: "public-metadata-enable" }, passkey_approval: true,
  step_up_request: { wording_version: 3, wording_sha256: "d".repeat(64) },
};
const permission = {
  id: sharing.id, approval_section: "permission", decision_status: "active", source_app: "creator", kind: "public_metadata_sharing", read: true, severity: "info",
  title: "Sharing is on", body: "Listing details are public.", action_ref: { app: "inbox", action_id: "public-metadata-stop" },
};
const contact = {
  id: "contact-request:peer", source_app: "people", kind: "contact_request",
  title: "Contact request", body: "A person wants to connect.", severity: "attention", read: false,
  action_ref: { app: "inbox", action_id: "contact-accept-request:peer" },
};
const dismissedCopy = "Request dismissed. This does not cancel the transaction in your wallet. Check your wallet before making a new request.";

async function startFixture(outcome, target, entry) {
  const reader = target === "elacity-reader";
  const documentBytes = Buffer.from("The light on the hill.");
  const state = { actions: [], reads: 0, signed: false, rejected: false, heldSummaries: [] };
  const server = await startSystemFixtureServer({ title: "Playback review", async onApiRequest({request, response, url}) {
    const { pathname } = url;
    const html = text => { response.writeHead(200,{"content-type":"text/html"}); response.end(text); };
    const body = async () => { let input = ""; for await (const p of request) input += p; return JSON.parse(input); };
    if (/^\/icons\/assistant-mark\/(orange|glass)\/icon-128.png$/.test(pathname)) {
      response.writeHead(200, {"content-type": "image/png"});
      response.end(await readFile(new URL("capsules/home-gui/browser" + pathname, root)));
      return true;
    }
    if (pathname === "/apps/wallet/" && url.searchParams.get("presentation") === "rail") {
      html('<script>parent.postMessage({type:"wallet:pending-count",count:0},"*")</script>');
      return true;
    }
    if (pathname === "/apps/creator/" || pathname === "/apps/wallet/") {
      const query = pathname === "/apps/creator/" ? { notification_id: sharing.id } : {};
      html(`<button onclick='top.postMessage({type:"home:open-target",target:"inbox",query:${JSON.stringify(query)}},"*")'>Open Inbox</button>`);
      return true;
    }
    if (pathname === "/fixture") {
      html(`<style>html,body,iframe{margin:0;border:0;width:100%;height:100%}</style>
        <iframe id="gui" sandbox="allow-scripts allow-forms allow-modals" allow="autoplay" src="/gui"></iframe>
        <script>window.steps=0;
        addEventListener("message",e=>{
          if(e.data?.type==="elastos.home.passkey-step-up.request/v1"){
            window.steps++;
            e.source.postMessage({type:"elastos.home.passkey-step-up.result/v1",requestId:e.data.requestId,
              ...(window.cancelPasskey?{error:"Passkey cancelled."}:{stepUpToken:"fixture-approval"})},"*");
          }
          if(e.data?.type==="home:open-target")document.querySelector("iframe").contentWindow.postMessage({open:e.data},"*");
        });</script>`);return true;
    }
    if (pathname === "/gui") {
      const template=await readFile(new URL("capsules/home-gui/browser/home-gui-template.html",root),"utf8");
      html(`<link rel="stylesheet" href="/apps/home-gui/elastos-ui.css"><link rel="stylesheet" href="/apps/home-gui/style.css">
        ${template}<script src="/apps/home-gui/elastos-theme.js"></script><script type="module">
        import * as core from "/apps/home-gui/shell-core.js?v=home-20261101d";
        import * as windows from "/apps/home-gui/shell-windows.js?v=home-20261101d";
        import * as surface from "/apps/home-gui/shell-surface.js?v=home-20261226a";
        import * as rail from "/apps/home-gui/shell-inbox-rail.js?v=home-20261226a";
        import * as wallet from "/apps/home-gui/shell-wallet-rail.js?v=home-20261226a";
        import { bindFormFactor } from "/apps/home-gui/shell-form-factor.js?v=home-20261101d";
        bindFormFactor();
        let counter=0;
        for(const node of document.querySelectorAll("[data-home-gui-hidden-by-host]")) {node.hidden=false;node.inert=false;}
        const summary={targets:["inbox","${target}"].map(target=>({target,title:target==="inbox"?"Inbox":"${reader ? "Reader" : "Player"}",window_policy:"single"})),
          notifications:{entries:[],attention_count:0,unread_count:0}};
        core.shellState.currentSummary=summary;
        windows.configureWindowHooks({clearIdentitySurface(){},refreshLauncherIfVisible(){},hideLauncher(){},renderDesktop(){},
          renderTaskbar(){surface.renderTaskbar(summary)},updateTaskbarState(){},syncMenubar(){},
          launchTarget:async(target,query={})=>({target,title:target==="inbox"?"Inbox":"${reader ? "Reader" : "Player"}",attach_kind:"iframe",
            launch_status:"launched",route:"/apps/"+target+"/?"+new URLSearchParams({...query,home_origin:location.origin})
             +"#home_token="+btoa(JSON.stringify({payload:{launch_id:"launch:"+String(++counter).padStart(32,"0")}})).replace(/=+$/,"")})});
        rail.bindInboxRail();
        document.querySelector("#toolbar-inbox").addEventListener("click",rail.toggleInboxRail);
        addEventListener("message",e=>{if(e.source===top && e.data?.open)windows.openTarget(e.data.open.target,{query:e.data.open.query,inboxCaller:core.shellState.activeWindowId});});
        window.notify=async()=>{
          const previous=structuredClone(summary);
          summary.notifications=(await fetch("/api/apps/inbox/summary").then(r=>r.json())).notifications;
          surface.renderInboxBadge(summary);
          surface.maybeShowInboxRequestToast(previous,summary);
        };
        window.fixture={core,windows,rail,wallet};
        windows.openTarget("${target}",{query:{mint_id:"${mint}"}});
        </script>`);return true;
    }
    if (pathname === "/api/apps/inbox/summary") {
      if (state.holdSummaries) {
        await new Promise(resolve => state.heldSummaries.push(resolve));
      }
      const settled = state.signed || state.rejected;
      const entries = !settled || outcome === "unchanged" ? [entry] : entry === sharing ? [permission] : [];
      if (outcome === "reenable" && !settled) {
        entries[0] = { ...sharing, kind: "public_metadata_off", approval_section: "permission", decision_status: "off" };
        entries.unshift({ ...permission, id: "other-permission" });
      }
      if (outcome === "more") entries.push(contact);
      if (outcome === "standing") entries.push(sharing);
      if (outcome === "stopping") entries.push({ ...permission, kind: "public_metadata_stopping",
        approval_section: "pending", title: "Stopping metadata sharing" });
      if (state.freshPrices && !state.signed) entries.push(prices);
      jsonResponse(response,{wallet_session:true,notifications:{entries,attention_count:entries.length,unread_count:entries.length}});
      return true;
    }
    if (pathname === "/api/apps/inbox/actions") {
      const action=await body();
      if (action.action_id.startsWith("notification-read:")) {
        jsonResponse(response, {});return true;
      }
      state.actions.push(action.action_id);
      if (state.paused) {
        await state.paused;
      }
      if (outcome === "error") {
        jsonResponse(response, {message: "Try again."}, 503);
        return true;
      }
      if (action.action_id === (state.freshPrices ? prices : entry).action_ref.action_id && action.step_up_token === "fixture-approval") state.signed=true;
      else if(action.action_id==="wallet-reject-request:"+requestId || action.action_id==="wallet-price-http-deny:coingecko")state.rejected=true;
      else throw new Error("Unexpected test decision");
      jsonResponse(response,{message: outcome === "dismissed" && !state.freshPrices ? dismissedCopy : "Done."});return true;
    }
    if (pathname === "/api/provider/object/open_viewer") {
      if (!state.signed || outcome === "other") {
        jsonResponse(response,{status:"error",code:"library_error",message:"Playback access",
          open_progress:{schema:"elastos.protected-content.open-progress/v1",stage:state.rejected?"denied":"rights_approval",
            awaits_person:!state.rejected,resumable:!state.rejected,approval_request_id:outcome === "other" ? "wallet-request:" + "d".repeat(32) : requestId,
            expires_at:Math.floor(Date.now()/1000)+300}},409);
      } else if (reader) {
        jsonResponse(response, { status: "ok", data: { schema: "elastos.library.runtime-custody-viewer/v1",
          mint_id: mint, viewer_session_handle: handle, content_kind: "object", content_type: "text/plain",
          plaintext_bytes: documentBytes.length, chunk_count: 1, chunk_plaintext_bytes: 1024 * 1024,
          expires_at: Math.floor(Date.now() / 1000) + 300 } });
      } else jsonResponse(response,{status:"ok",data:{schema:"elastos.library.runtime-custody-viewer/v1",mint_id:mint,
        viewer_session_handle:handle,content_kind:"media",mime_type:"video/mp4",codecs:"avc1.640028",has_init_segment:true,
        expires_at:Math.floor(Date.now()/1000)+300,segment_count:3}});
      return true;
    }
    if (pathname === "/api/provider/object/read_viewer") {
      const {segment_index:index}=await body();
      assert.ok(state.signed);
      state.reads++;
      if (reader) {
        jsonResponse(response, { status: "ok", data: { schema: "elastos.library.runtime-custody-viewer-part/v1",
          mint_id: mint, viewer_session_handle: handle, content_kind: "object", chunk_index: 0, encoding: "base64",
          data: documentBytes.toString("base64") } });
        return true;
      }
      const file=index===undefined?"init-0.m4s":"chunk-0-0000"+(index+1)+".m4s";
      jsonResponse(response,{status:"ok",data:{schema:"elastos.library.runtime-custody-viewer-part/v1",mint_id:mint,
        viewer_session_handle:handle,encoding:"base64",data:(await readFile(new URL(file,media))).toString("base64")}});
      return true;
    }
    if(pathname==="/api/provider/object/close_viewer"){jsonResponse(response,{status:"ok",data:{}});return true;}
    const match=pathname.match(/^\/apps\/(inbox|home-gui|elacity-player|elacity-reader|home)\/([a-z0-9._/-]*)$/i);
    if(!match||match[2].includes(".."))return false;
    const name=match[2]||"index.html";
    const type={".html":"text/html",".js":"text/javascript",".mjs":"text/javascript",".css":"text/css",".svg":"image/svg+xml"}[extname(name)];
    const bytes=await readFile(new URL(`capsules/${match[1]}/browser/${name}`,root));
    response.writeHead(200,{"content-type":type||"application/octet-stream","access-control-allow-origin":"*"});
    response.end(bytes);return true;
  }});
  return {...server,state};
}

async function exercise(browser, via, width, outcome = "approve", target = "elacity-player") {
  const entry = target === "wallet" ? prices : target === "creator" ? sharing : playback;
  const f = await startFixture(outcome, target, entry);
  const page = await browser.newPage({ viewport: { width, height: width === 390 ? 844 : 850 } });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/*", route => route.request().url().startsWith(f.baseUrl + "/") ? route.continue() : route.abort());
  try {
    await page.goto(f.baseUrl + "/fixture");
    const gui = await (await page.waitForSelector("#gui")).contentFrame();
    const viewer = await (await gui.waitForSelector(`iframe[src*="/apps/${target}/"]`)).contentFrame();
    const open = viewer.getByRole("button", { name: "Open Inbox" });
    await open.waitFor();
    await gui.evaluate(() => notify());
    if (via === "wallet rail") {
      await gui.evaluate(() => { fixture.wallet.bindWalletRail(); fixture.wallet.showWalletRail(); });
      await gui.locator("#wallet-rail-frame.is-ready").waitFor();
      await gui.locator("#toolbar-inbox").click();
    } else if (via === "bell") await gui.locator("#toolbar-inbox").click();
    else if (via === "notification") await gui.locator("#home-notification-action").click();
    else if (via === "standalone") await gui.evaluate(() => fixture.windows.openTarget("inbox"));
    else {
      if (via === "reuse") {
        await gui.evaluate(() => fixture.windows.openTarget("inbox", { newWindow: true }));
        await gui.locator('iframe[src*="/apps/inbox/"]').waitFor();
        await gui.evaluate(() => fixture.windows.focusWindow(fixture.windows.browserWindowEntries().find(e => e.targetId === "creator").id));
      }
      await open.click();
    }
    const inbox = await (await gui.waitForSelector('iframe[src*="/apps/inbox/"]')).contentFrame();
    if (via === "window" && (entry === playback || entry === sharing)) {
      await inbox.waitForURL(url => url.pathname === "/apps/inbox/");
      assert.equal(new URL(inbox.url()).searchParams.get("notification_id"), entry.id);
    }
    if (outcome === "stopping") await inbox.getByRole("button", { name: "Try again", exact: true }).waitFor();
    if (outcome === "cancel") await page.evaluate(() => { window.cancelPasskey = true; });
    const reject = outcome === "reject";
    const action = inbox.getByRole("button", { name: reject ? "Reject" : entry === sharing ? "Turn on sharing" : "Approve", exact: true }).first();
    await action.waitFor();
    assert.equal(f.state.reads, 0);
    const refreshed = outcome === "unchanged" && page.waitForResponse(response =>
      f.state.signed && response.url().endsWith("/api/apps/inbox/summary"));
    const interrupt = ["reopen", "another desktop", "renew"].includes(outcome);
    if (interrupt) {
      const started = page.waitForRequest(r => r.url().endsWith("/api/apps/inbox/actions"));
      f.state.paused = new Promise(resolve => { f.state.resume = resolve; });
      await action.click();
      await started;
      await gui.evaluate(outcome => {
        const { rail, core: { shellState } } = fixture;
        const current = shellState.windows.get(shellState.activeWindowId);
        if (outcome === "reopen") {
          rail.hideInboxRail({ animate: false });
          rail.showInboxRail();
        } else if (outcome === "renew") {
          current.node.querySelector(".window-frame").dataset.route += "-renewed";
        } else {
          current.desktopSpaceId = "desktop-2";
        }
      }, outcome);
      f.state.resume();
    } else {
      await action.click();
    }
    if (outcome === "cancel" || outcome === "error") {
      await inbox.waitForFunction(() => document.querySelector("#status-text").textContent &&
        document.querySelector(".entry-action:not([disabled])"));
    } else if (outcome === "unchanged") {
      assert.ok((await refreshed).ok());
      await inbox.waitForFunction(() => document.querySelector("#refresh")?.disabled === false &&
        document.querySelector(".entry-action:not([disabled])"));
    } else if (entry !== playback || outcome === "other") {
      if (via !== "window") await action.waitFor({ state: "hidden" });
    } else if (reject) {
      await inbox.getByText("Request rejected.", { exact: true }).first().waitFor({ state: "attached" });
    } else if (target === "elacity-reader") {
      await viewer.getByText("The light on the hill.", { exact: true }).waitFor();
    } else {
      await viewer.waitForFunction(() => document.querySelector("video").currentTime > 0.1);
    }
    if (via === "window") {
      await gui.locator('iframe[src*="/apps/inbox/"]').waitFor({ state: "detached" });
    }
    // Observe the shell after the decision. Leave the controls and playback alone.
    await gui.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    const result = await gui.evaluate(target => {
      const { shellState } = fixture.core;
      const current = shellState.windows.get(shellState.activeWindowId);
      const rail = document.querySelector("#inbox-rail");
      const host = document.querySelector(`iframe[src*="/apps/${target}/"]`);
      const a = host.getBoundingClientRect(), b = rail.getBoundingClientRect();
      return {
        target: current?.targetId, railVisible: !rail.hidden, viewerFocused: document.activeElement === host,
        covered: Math.round(Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left))),
      };
    }, target);
    if (process.env.PROOF_DIR) {
      console.log(via, width, outcome, JSON.stringify(result), "reads", f.state.reads);
      await page.screenshot({ path: process.env.PROOF_DIR + "/" + target + "-" + via + "-" + width + "-" + outcome + ".png" });
    }
    assert.equal(await page.evaluate(() => window.steps), reject ? 0 : 1);
    const expected = !reject ? entry.action_ref.action_id :
      entry === prices ? "wallet-price-http-deny:coingecko" : "wallet-reject-request:" + requestId;
    assert.deepEqual(f.state.actions, outcome === "cancel" ? [] : [expected]);
    assert.equal(f.state.reads > 0, entry === playback && (interrupt || outcome === "approve"));
    if (via === "wallet rail") {
      assert.equal(result.railVisible, false);
      await gui.locator("#wallet-rail:not([hidden]) #wallet-rail-frame.is-ready").waitFor({ timeout: 1000 });
      assert.equal(await gui.evaluate(() => document.activeElement === fixture.wallet.walletRailFrame()), true);
    } else if (via === "standalone") {
      assert.equal(result.target, "inbox");
    } else if (via === "reuse") {
      assert.equal(result.viewerFocused, true);
      assert.equal(inbox.isDetached(), false);
    } else if (reject || outcome === "approve" || outcome === "reenable" || outcome === "renew" || outcome === "standing" || outcome === "stopping") {
      assert.deepEqual(result, { target, railVisible: false, viewerFocused: true, covered: 0 });
    } else {
      assert.equal(result.railVisible, true);
      assert.equal(result.viewerFocused, false);
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(f.requestFailures, []);
  } finally {
    f.state.resume?.();
    await page.close();
    await f.close();
  }
}

test("Inbox returns to the waiting viewer only after its own decision", async t => {
  const browser = await requireProductSmokePlaywright().chromium.launch({ headless: true, ...productSmokeLaunchOptions() });
  try {
    for (const width of [1280, 390]) {
      for (const via of ["bell", "notification", "window"]) {
        await t.test(via + " at " + width, () => exercise(browser, via, width));
      }
    }
    await t.test("Reader", () => exercise(browser, "bell", 1280, "approve", "elacity-reader"));
    for (const outcome of ["reject", "cancel", "error", "other", "renew", "reopen", "another desktop"]) {
      await t.test(outcome, () => exercise(browser, "bell", 1280, outcome));
    }
  } finally {
    await browser.close();
  }
});


test("Inbox returns after the last decision and preserves unfinished work", async t => {
  const browser = await requireProductSmokePlaywright().chromium.launch({ headless: true, ...productSmokeLaunchOptions() });
  try {
    for (const target of ["creator", "wallet"]) {
      await t.test(target + " bell", () => exercise(browser, "bell", 390, "approve", target));
      // Wallet requests a price read through the bell, Creator can also open Inbox directly.
      if (target === "creator") await t.test("Creator window", () => exercise(browser, "window", 1280, "approve", target));
    }
    await t.test("notification", () => exercise(browser, "notification", 1280, "approve", "wallet"));
    await t.test("Wallet side panel", () => exercise(browser, "wallet rail", 1280, "approve", "wallet"));
    await t.test("reuse existing Inbox", () => exercise(browser, "reuse", 1280, "approve", "creator"));
    await t.test("standalone", () => exercise(browser, "standalone", 1280, "approve", "creator"));
    for (const outcome of ["reject", "more", "cancel", "error", "unchanged", "reopen", "another desktop"]) {
      await t.test(outcome, () => exercise(browser, "bell", 1280, outcome, "wallet"));
    }
    await t.test("standing consent", () => exercise(browser, "bell", 1280, "standing", "wallet"));
    await t.test("Creator reopens its saved sharing permission", () => exercise(browser, "window", 1280, "reenable", "creator"));
    await t.test("same consent pending", () => exercise(browser, "bell", 1280, "unchanged", "creator"));
  } finally {
    await browser.close();
  }
});

test("Inbox review corrections keep return, warning and Dock focus honest", async t => {
  const browser = await requireProductSmokePlaywright().chromium.launch({ headless: true, ...productSmokeLaunchOptions() });
  try {
    await t.test("inbox.changed race still returns", async () => {
      const f = await startFixture("approve", "wallet", prices);
      const page = await browser.newPage({ viewport: { width: 1280, height: 850 } });
      page.setDefaultTimeout(6000);
      await page.route("**/*", route => route.request().url().startsWith(f.baseUrl + "/") ? route.continue() : route.abort());
      try {
        await page.goto(f.baseUrl + "/fixture");
        const gui = await (await page.waitForSelector("#gui")).contentFrame();
        const viewer = await (await gui.waitForSelector('iframe[src*="/apps/wallet/"]')).contentFrame();
        await viewer.getByRole("button", { name: "Open Inbox" }).waitFor();
        await gui.evaluate(() => notify());
        await gui.locator("#toolbar-inbox").click();
        const inbox = await (await gui.waitForSelector('iframe[src*="/apps/inbox/"]')).contentFrame();
        const action = inbox.getByRole("button", { name: "Approve", exact: true }).first();
        await action.waitFor();
        f.state.holdSummaries = true;
        await action.click();
        const started = Date.now();
        while (!f.state.signed && Date.now() - started < 4000) await new Promise(r => setTimeout(r, 20));
        assert.equal(f.state.signed, true);
        const held = Date.now();
        while (f.state.heldSummaries.length < 1 && Date.now() - held < 4000) await new Promise(r => setTimeout(r, 20));
        assert.ok(f.state.heldSummaries.length >= 1);
        await inbox.evaluate(() => {
          window.dispatchEvent(new MessageEvent("message", {
            data: { type: "elastos:runtime-events", events: [{ kind: "inbox.changed", scope: "inbox" }] },
            origin: new URLSearchParams(location.search).get("home_origin"),
            source: window.top,
          }));
        });
        await inbox.evaluate(() => new Promise(resolve => requestAnimationFrame(() => resolve())));
        f.state.heldSummaries.shift()?.();
        await gui.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
        const queued = Date.now();
        while (f.state.heldSummaries.length < 1 && Date.now() - queued < 1500) await new Promise(r => setTimeout(r, 20));
        while (f.state.heldSummaries.length) f.state.heldSummaries.shift()?.();
        f.state.holdSummaries = false;
        await gui.locator("#inbox-rail").waitFor({ state: "hidden" });
        const result = await gui.evaluate(() => {
          const { shellState } = fixture.core;
          const current = shellState.windows.get(shellState.activeWindowId);
          const host = document.querySelector('iframe[src*="/apps/wallet/"]');
          return { target: current?.targetId, viewerFocused: document.activeElement === host };
        });
        assert.deepEqual(result, { target: "wallet", viewerFocused: true });
      } finally {
        f.state.holdSummaries = false;
        while (f.state.heldSummaries.length) f.state.heldSummaries.shift()?.();
        await page.close();
        await f.close();
      }
    });

    await t.test("dismissed wallet warning stays", async () => {
      const f = await startFixture("dismissed", "elacity-player", playback);
      const page = await browser.newPage({ viewport: { width: 1280, height: 850 } });
      page.setDefaultTimeout(6000);
      await page.route("**/*", route => route.request().url().startsWith(f.baseUrl + "/") ? route.continue() : route.abort());
      try {
        await page.goto(f.baseUrl + "/fixture");
        const gui = await (await page.waitForSelector("#gui")).contentFrame();
        await gui.evaluate(() => {
          window.decisionPhases = [];
          addEventListener("message", event => {
            if (event.data?.type === "inbox:decision") window.decisionPhases.push(event.data.phase);
          });
        });
        await gui.evaluate(() => notify());
        await gui.locator("#toolbar-inbox").click();
        const inbox = await (await gui.waitForSelector('iframe[src*="/apps/inbox/"]')).contentFrame();
        await inbox.getByRole("button", { name: "Reject", exact: true }).first().click();
        const warning = inbox.getByText(dismissedCopy, { exact: true }).first();
        await warning.waitFor();
        await gui.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
        assert.equal(await gui.locator("#inbox-rail").isHidden(), false);
        assert.equal(await inbox.evaluate(() => document.activeElement?.textContent), dismissedCopy);
        assert.equal((await gui.evaluate(() => window.decisionPhases || [])).includes("done"), false);
        assert.equal(await gui.evaluate(() => fixture.core.shellState.windows.get(fixture.core.shellState.activeWindowId)?.targetId), "elacity-player");
      } finally {
        await page.close();
        await f.close();
      }
    });

    await t.test("unrelated stopping metadata keeps its retry without blocking Wallet", () =>
      exercise(browser, "bell", 1280, "stopping", "wallet"));

    await t.test("a dismissal warning lasts for this rail visit only", async () => {
      const f = await startFixture("dismissed", "wallet", { ...playback, passkey_approval: false });
      const page = await browser.newPage();
      page.setDefaultTimeout(5000);
      await page.route("**/*", route => route.request().url().startsWith(f.baseUrl + "/") ? route.continue() : route.abort());
      try {
        await page.goto(f.baseUrl + "/fixture");
        const gui = await (await page.waitForSelector("#gui")).contentFrame();
        await gui.waitForSelector('iframe[src*="/apps/wallet/"]');
        await gui.locator("#toolbar-inbox").click();
        const inbox = await (await gui.waitForSelector('iframe[src*="/apps/inbox/"]')).contentFrame();
        await inbox.getByRole("button", { name: "Reject", exact: true }).click();
        const warning = inbox.getByText(dismissedCopy, { exact: true });
        await warning.waitFor();
        await inbox.waitForFunction(() => !document.querySelector("#refresh").disabled);
        const refreshed = page.waitForResponse(r => r.url().endsWith("/api/apps/inbox/summary"));
        await gui.locator("#inbox-rail-refresh").click();
        await refreshed;
        await inbox.waitForFunction(() => !document.querySelector("#refresh").disabled);
        assert.equal(await warning.isVisible(), true);
        await gui.locator("#inbox-rail-close").click();
        await gui.locator("#inbox-rail").waitFor({state:"hidden"});
        f.state.freshPrices = true;
        await gui.locator("#toolbar-inbox").click();
        const approve = inbox.getByRole("button", { name: "Approve", exact: true });
        await approve.waitFor();
        assert.equal(await warning.count(), 0);
        await approve.click();
        await gui.locator("#inbox-rail").waitFor({state:"hidden"});
        assert.deepEqual(f.state.actions, ["wallet-reject-request:" + requestId, prices.action_ref.action_id]);
        assert.equal(await gui.evaluate(() => document.activeElement === document.querySelector('iframe[src*="/apps/wallet/"]')), true);
      } finally {
        await page.close();
        await f.close();
      }
    });

    await t.test("a failed background read still drains the queued post-decision summary", async () => {
      const f = await startFixture("approve", "wallet", prices);
      const page = await browser.newPage();
      page.setDefaultTimeout(5000);
      await page.route("**/*", route => route.request().url().startsWith(f.baseUrl + "/") ? route.continue() : route.abort());
      try {
        await page.goto(f.baseUrl + "/fixture");
        const gui = await (await page.waitForSelector("#gui")).contentFrame();
        await gui.waitForSelector('iframe[src*="/apps/wallet/"]');
        await gui.locator("#toolbar-inbox").click();
        const inbox = await (await gui.waitForSelector('iframe[src*="/apps/inbox/"]')).contentFrame();
        const approve = inbox.getByRole("button", {name:"Approve",exact:true});
        await approve.waitFor();
        let failedRead;
        await page.route("**/api/apps/inbox/summary", route => { failedRead = route; }, { times: 1 });
        const read = page.waitForRequest(r => r.url().endsWith("/api/apps/inbox/summary"));
        await inbox.evaluate(() => window.dispatchEvent(new MessageEvent("message", {
          data: { type: "elastos:runtime-events", events: [{ kind: "inbox.changed", scope: "inbox" }] },
          origin: new URLSearchParams(location.search).get("home_origin"), source: window.top,
        })));
        await read;
        await approve.click();
        await inbox.waitForFunction(() => state.refreshAgain);
        await failedRead.fulfill({status:503,body:"Refresh failed."});
        await gui.locator("#inbox-rail").waitFor({state:"hidden"});
        assert.deepEqual(f.state.actions, [prices.action_ref.action_id]);
      } finally {
        await page.close();
        await f.close();
      }
    });

    for (const leave of ["Dock", "Show Desktop", "return before selection", "return after selection"]) {
      await t.test(leave + " keeps the Inbox window", async () => {
        const f = await startFixture("approve", "wallet", prices);
        const page = await browser.newPage({ viewport: { width: 1280, height: 850 } });
        page.setDefaultTimeout(6000);
        await page.route("**/*", route => route.request().url().startsWith(f.baseUrl + "/") ? route.continue() : route.abort());
        try {
          await page.goto(f.baseUrl + "/fixture");
          const gui = await (await page.waitForSelector("#gui")).contentFrame();
          const viewer = await (await gui.waitForSelector('iframe[src*="/apps/wallet/"]')).contentFrame();
          await viewer.getByRole("button", { name: "Open Inbox" }).waitFor();
          await gui.evaluate(() => notify());
          const delayed = leave.endsWith("selection");
          if (delayed) await gui.evaluate(() => fixture.windows.openTarget("inbox", { newWindow: true }));
          else await viewer.getByRole("button", { name: "Open Inbox" }).click();
          const inboxHost = gui.locator('iframe[src*="/apps/inbox/"]');
          await inboxHost.waitFor();
          const inbox = await (await inboxHost.elementHandle()).contentFrame();
          await inbox.getByRole("button", { name: "Approve", exact: true }).waitFor();
          let releaseSelection;
          if (delayed) {
            const held = new Promise(resolve => { releaseSelection = resolve; });
            await page.route("**/api/apps/inbox/summary", async route => {
              await held;
              await route.continue();
            }, { times: 1 });
            const selecting = page.waitForRequest(r => r.url().endsWith("/api/apps/inbox/summary"));
            await gui.evaluate(id => {
              const wallet = fixture.windows.browserWindowEntries().find(e => e.targetId === "wallet");
              fixture.windows.focusWindow(wallet.id);
              fixture.windows.openTarget("inbox", {inboxCaller:wallet.id,query:{notification_id:id}});
            }, prices.id);
            await selecting;
          }
          await gui.evaluate(leave => {
            const windows = fixture.windows.browserWindowEntries();
            if (leave === "Show Desktop") fixture.windows.showDesktopHome();
            fixture.windows.focusWindow(windows.find(entry => entry.targetId === "wallet").id);
            if (leave !== "return after selection") fixture.windows.focusWindow(windows.find(entry => entry.targetId === "inbox").id);
          }, leave);
          if (delayed) {
            releaseSelection();
            await gui.waitForFunction(() => !fixture.windows.browserWindowEntries().find(e => e.targetId === "inbox").selectionRequest);
            if (leave === "return after selection") {
              await gui.evaluate(() => fixture.windows.focusWindow(fixture.windows.browserWindowEntries().find(e => e.targetId === "inbox").id));
            }
          }
          await inbox.getByRole("button", { name: "Approve", exact: true }).first().click();
          await inbox.getByRole("button", { name: "Approve", exact: true }).first().waitFor({ state: "hidden" });
          await gui.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
          assert.equal(await inboxHost.count(), 1);
          assert.equal(await gui.evaluate(() => fixture.core.shellState.windows.get(fixture.core.shellState.activeWindowId)?.targetId), "inbox");
        } finally {
          await page.close();
          await f.close();
        }
      });
    }
  } finally {
    await browser.close();
  }
});
