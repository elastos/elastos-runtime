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
const entry = {
  id: "wallet-approval-request:" + requestId, kind: "wallet_approval_request", title: "Playback access",
  body: "Approve playback of Sample Film.", read: false, severity: "attention", created_at: 1,
  passkey_approval: true, source_app: "", action_ref: { app: "wallet", action_id: "wallet-approve-request:" + requestId },
};

async function startFixture(outcome, target) {
  const reader = target === "elacity-reader";
  const documentBytes = Buffer.from("The light on the hill.");
  const state = { actions: [], reads: 0, signed: false, rejected: false };
  const server = await startSystemFixtureServer({ title: "Playback review", async onApiRequest({request, response, url}) {
    const { pathname } = url;
    const html = text => { response.writeHead(200,{"content-type":"text/html"}); response.end(text); };
    const body = async () => { let input = ""; for await (const p of request) input += p; return JSON.parse(input); };
    if (/^\/icons\/assistant-mark\/(orange|glass)\/icon-128.png$/.test(pathname)) {
      response.writeHead(200, {"content-type": "image/png"});
      response.end(await readFile(new URL("capsules/home-gui/browser" + pathname, root)));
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
        addEventListener("message",e=>{if(e.source===top && e.data?.open)windows.openTarget(e.data.open.target,{query:e.data.open.query});});
        window.notify=async()=>{
          const previous=structuredClone(summary);
          summary.notifications=(await fetch("/api/apps/inbox/summary").then(r=>r.json())).notifications;
          surface.renderInboxBadge(summary);
          surface.maybeShowInboxRequestToast(previous,summary);
        };
        window.fixture={core,windows,rail};
        windows.openTarget("${target}",{query:{mint_id:"${mint}"}});
        </script>`);return true;
    }
    if (pathname === "/api/apps/inbox/summary") {
      const entries=state.signed||state.rejected?[]:[entry];
      jsonResponse(response,{notifications:{entries,attention_count:entries.length,unread_count:entries.length}});
      return true;
    }
    if (pathname === "/api/apps/inbox/actions") {
      const action=await body();
      state.actions.push(action.action_id);
      if (state.paused) {
        await state.paused;
      }
      if (outcome === "error") {
        jsonResponse(response, {message: "Try again."}, 503);
        return true;
      }
      if(action.action_id===entry.action_ref.action_id && action.step_up_token==="fixture-approval") state.signed=true;
      else if(action.action_id==="wallet-reject-request:"+requestId)state.rejected=true;
      else throw new Error("Unexpected test decision");
      jsonResponse(response,{message:"Done."});return true;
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
  const f = await startFixture(outcome, target);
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
    if (via === "bell") await gui.locator("#toolbar-inbox").click();
    else if (via === "notification") await gui.locator("#home-notification-action").click();
    else await open.click();
    const inbox = await (await gui.waitForSelector('iframe[src*="/apps/inbox/"]')).contentFrame();
    if (via === "window") {
      assert.equal(new URL(inbox.url()).searchParams.get("notification_id"), entry.id);
    }
    if (outcome === "cancel") await page.evaluate(() => { window.cancelPasskey = true; });
    const reject = outcome === "reject";
    const action = inbox.getByRole("button", { name: reject ? "Reject" : "Approve", exact: true }).first();
    await action.waitFor();
    assert.equal(f.state.reads, 0);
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
    } else if (outcome === "other") {
      await action.waitFor({ state: "hidden" });
    } else if (reject) {
      await inbox.getByText("Request rejected.", { exact: true }).first().waitFor({ state: "attached" });
    } else if (target === "elacity-reader") {
      await viewer.getByText("The light on the hill.", { exact: true }).waitFor();
    } else {
      await viewer.waitForFunction(() => document.querySelector("video").currentTime > 0.1);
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
    const expected = reject ? "wallet-reject-request:" + requestId : entry.action_ref.action_id;
    assert.deepEqual(f.state.actions, outcome === "cancel" ? [] : [expected]);
    assert.equal(f.state.reads > 0, interrupt || outcome === "approve");
    if (reject || outcome === "approve" || outcome === "renew") {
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
