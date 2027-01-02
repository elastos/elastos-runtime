#!/usr/bin/env node

import { createServer } from "node:http";
import { productSmokeLaunchOptions, requireProductSmokePlaywright } from "./product-smoke-browser.mjs";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { PHONE_VIEWPORT, setPhoneFormFactor } from "./lib/phone-drawer-assert.mjs";

const repoRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const browserRoot = join(repoRoot, "capsules/inbox/browser");
const { chromium } = requireProductSmokePlaywright();

function assert(condition, message, details = undefined) {
  if (!condition) {
    throw new Error(`${message}${details ? `\n${JSON.stringify(details, null, 2)}` : ""}`);
  }
}

function json(response, value, status = 200, headers = {}) {
  const body = Buffer.from(JSON.stringify(value));
  response.writeHead(status, {
    "access-control-allow-origin": "*",
    "cache-control": "no-store",
    "content-length": body.length,
    "content-type": "application/json",
    ...headers,
  });
  response.end(body);
}

let hostedRouteStatus = null;
const hostedRouteActions = [];
let fixtureMode = "default";

function inboxSummary() {
  const now = Math.floor(Date.now() / 1000);
  if (fixtureMode === "single-pending") {
    return {
      approval_history: [],
      hosted_routes: [],
      notifications: {
        attention_count: 1,
        unread_count: 1,
        entries: [
          {
            id: "request-single-wallet",
            kind: "wallet_approval_request",
            title: "Spending limit",
            body: "Marketplace asks to approve an 8.00 USDC spending limit on Base for Sample Film so checkout can complete cleanly.",
            severity: "attention",
            read: false,
            created_at: now - 30,
            source_app: "marketplace",
            action_ref: { action_id: "wallet-review-request:single-wallet-1" },
          },
        ],
      },
    };
  }
  if (fixtureMode === "single-history") {
    return {
      approval_history: [
        {
          id: "history-single-pending-tx",
          kind: "wallet_approval_history",
          title: "Purchase payment · Sample Film",
          body: "Paid 0.15 USDC on Base for Sample Film. Approved — awaiting network confirmation.",
          outcome: "Approved — awaiting network confirmation",
          decision_status: "approved",
          severity: "info",
          read: true,
          created_at: now - 60,
          source_app: "marketplace",
        },
      ],
      hosted_routes: [],
      notifications: { attention_count: 0, unread_count: 0, entries: [] },
    };
  }
  return {
    approval_history: [
      {
        id: "history-approved",
        kind: "wallet_approval_history",
        title: "Purchase payment · Sample Film",
        body: "Paid 0.15 USDC on Base for Sample Film. Confirmed on Base.",
        outcome: "Confirmed on Base",
        decision_status: "approved",
        severity: "info",
        read: true,
        created_at: now - 300,
        source_app: "marketplace",
      },
      {
        id: "history-pending-tx",
        kind: "wallet_approval_history",
        title: "Purchase payment · Alpine Route",
        body: "Paid 0.15 USDC on Base for Alpine Route. Approved — awaiting network confirmation.",
        outcome: "Approved — awaiting network confirmation",
        decision_status: "approved",
        severity: "info",
        read: true,
        created_at: now - 450,
        source_app: "marketplace",
      },
      {
        id: "history-declined",
        kind: "wallet_approval_history",
        title: "Spending limit · Sample Book",
        body: "Request to approve 8.00 USDC spending limit on Base. Declined by user.",
        outcome: "Declined by user",
        decision_status: "declined",
        severity: "info",
        read: true,
        created_at: now - 600,
        source_app: "marketplace",
      },
      {
        id: "history-failed",
        kind: "wallet_approval_history",
        title: "Purchase payment · Field Notes",
        body: "Attempted to pay 0.15 USDC on Base for Field Notes. Transaction reverted on Base.",
        outcome: "Transaction reverted on Base",
        decision_status: "failed",
        severity: "attention",
        read: true,
        created_at: now - 900,
        source_app: "marketplace",
      },
    ],
    hosted_routes: hostedRouteStatus ? [{
      id: "model-egress-fixture", provider: "Venice", offer_id: "validation:venice",
      method: "GET", origin: "https://api.venice.ai", path: "/api/v1/models",
      url_sha256: "a".repeat(64), recipient: "api.venice.ai", payer: "this Home",
      purpose: "Load hosted model choices", status: hostedRouteStatus,
      requested_at: now, expires_at: now + 600,
    }] : [],
    notifications: {
      attention_count: 1,
      unread_count: 0,
      entries: [
        {
          id: "request-review",
          kind: "contact_request",
          title: "Contact request",
          body: "Jordan wants to connect.",
          severity: "attention",
          read: true,
          created_at: now - 90,
          source_app: "people",
          action_ref: { action_id: "contact-accept-request:request-review" },
        },
        {
          id: "request-wallet",
          kind: "wallet_approval_request",
          title: "Review request",
          body: "Review the exact wallet request.",
          severity: "info",
          read: true,
          created_at: now - 3600,
          source_app: "wallet",
          action_ref: { action_id: "wallet-review-request:wallet-request-1" },
        },
      ],
    },
  };
}

async function serveFile(response, pathname) {
  const relative = pathname === "/apps/inbox/" ? "index.html" : pathname.slice("/apps/inbox/".length);
  const path = join(browserRoot, relative);
  assert(path.startsWith(`${browserRoot}/`) || path === join(browserRoot, "index.html"), "invalid Inbox asset path");
  const body = await readFile(path);
  const contentType = {
    ".css": "text/css",
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript",
    ".woff2": "font/woff2",
    ".png": "image/png",
  }[extname(path)] || "application/octet-stream";
  response.writeHead(200, {
    "access-control-allow-origin": "*",
    "cache-control": "no-store",
    "content-length": body.length,
    "content-type": contentType,
  });
  response.end(body);
}

function startServer() {
  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url, "http://localhost");
      if (url.pathname === "/api/apps/inbox/summary") {
        json(response, inboxSummary());
        return;
      }
      if (url.pathname === "/api/apps/inbox/actions") {
        const chunks = [];
        for await (const chunk of request) chunks.push(chunk);
        const action = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (action.action_id === "model-egress-end:model-egress-fixture") {
          hostedRouteActions.push(action.action_id);
          hostedRouteStatus = "ended";
        }
        json(response, {});
        return;
      }
      if (url.pathname.startsWith("/apps/inbox/")) {
        await serveFile(response, url.pathname);
        return;
      }
      response.writeHead(404).end("not found");
    } catch (error) {
      response.writeHead(500).end(String(error.stack || error));
    }
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

async function launchPage(page, baseUrl, presentation = "window") {
  const query = presentation === "rail"
    ? `?home_origin=${encodeURIComponent(baseUrl)}&presentation=rail`
    : `?home_origin=${encodeURIComponent(baseUrl)}`;
  await page.goto(`${baseUrl}/apps/inbox/${query}#home_token=inbox-layout-token`, {
    waitUntil: "networkidle",
  });
  await page.waitForSelector("#inbox-shell:not(.hidden)");
}

async function noHorizontalOverflow(page, label) {
  const overflow = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  assert(
    overflow.scrollWidth <= overflow.clientWidth,
    `${label}: Inbox overflowed horizontally`,
    overflow,
  );
}

async function run() {
  const server = await startServer();
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({
    ...productSmokeLaunchOptions(),
    headless: true,
  });

  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    await launchPage(page, baseUrl);

    const desktop = await page.evaluate(() => {
      const entryRows = document.getElementById("entry-rows");
      const entryDetail = document.getElementById("entry-detail");
      const rowCount = entryRows?.querySelectorAll(".entry-row").length || 0;
      const detailTitle = entryDetail?.querySelector(".entry-title")?.textContent?.trim() || "";
      return {
        rowCount,
        detailTitle,
        splitColumns: getComputedStyle(document.getElementById("entry-split")).gridTemplateColumns,
        detailHidden: getComputedStyle(entryDetail).display === "none",
      };
    });
    assert(desktop.rowCount === 2, "desktop window must render two request rows", desktop);
    assert(desktop.detailTitle === "Contact request", "desktop detail must select the first request", desktop);
    assert(desktop.splitColumns.split(" ").length >= 2, "desktop window must keep a list/detail split", desktop);
    assert(desktop.detailHidden === false, "desktop detail must stay visible in window mode", desktop);
    await noHorizontalOverflow(page, "desktop");

    await page.locator('[data-filter="review"]').click();
    const reviewFilter = await page.evaluate(() => ({
      listTitle: document.getElementById("list-title")?.textContent?.trim() || "",
      rowCount: document.querySelectorAll("#entry-rows .entry-row").length,
      detailTitle: document.querySelector("#entry-detail .entry-title")?.textContent?.trim() || "",
    }));
    assert(reviewFilter.listTitle === "Pending", "pending filter must update the list title", reviewFilter);
    assert(reviewFilter.rowCount === 2, "pending filter must include both pending requests", reviewFilter);
    assert(reviewFilter.detailTitle === "Contact request", "pending filter must keep the matching detail entry", reviewFilter);

    await page.getByRole("button", { name: "All, 2 pending requests", exact: true }).click();
    await page.getByRole("option").nth(1).click();
    const secondSelection = await page.evaluate(() => ({
      rowCount: document.querySelectorAll("#entry-rows .entry-row").length,
      detailTitle: document.querySelector("#entry-detail .entry-title")?.textContent?.trim() || "",
    }));
    assert(secondSelection.rowCount === 2, "pending filter must restore all current entries", secondSelection);
    assert(secondSelection.detailTitle === inboxSummary().notifications.entries[1].title, "row selection must drive the detail panel", secondSelection);

    await page.setViewportSize({ width: 820, height: 760 });
    const compact = await page.evaluate(() => {
      const box = (node) => {
        const rect = node.getBoundingClientRect();
        return {
          top: Math.round(rect.top),
          bottom: Math.round(rect.bottom),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
        };
      };
      const sidebar = document.querySelector(".sidebar");
      const split = document.getElementById("entry-split");
      return {
        splitColumns: getComputedStyle(split).gridTemplateColumns,
        splitTop: Math.round(split.getBoundingClientRect().top),
        sidebarDisplay: getComputedStyle(sidebar).display,
        segments: [...document.querySelectorAll(".summary-card[data-filter]")].map(box),
        detailHidden: getComputedStyle(document.getElementById("entry-detail")).display === "none",
      };
    });
    assert(compact.sidebarDisplay !== "none", "compact window must show the filter bar", compact);
    assert(
      compact.segments.length === 4 &&
        compact.segments.every((segment) =>
          segment.width > 0 &&
          segment.height > 0 &&
          segment.top === compact.segments[0].top &&
          segment.bottom <= compact.splitTop),
      "compact window must show all 4 filters in one unclipped row above the split",
      compact,
    );
    assert(compact.splitColumns.split(" ").length >= 2, "compact window must keep list/detail visible", compact);
    assert(!compact.detailHidden, "compact window must keep the detail panel visible", compact);
    await noHorizontalOverflow(page, "compact");

    await page.setViewportSize({ width: 520, height: 900 });
    const mobile = await page.evaluate(() => {
      const box = (node) => {
        const rect = node.getBoundingClientRect();
        return {
          top: Math.round(rect.top),
          bottom: Math.round(rect.bottom),
          width: Math.round(rect.width),
          height: Math.round(rect.height),
        };
      };
      const sidebar = document.querySelector(".sidebar");
      const rows = document.getElementById("entry-rows").getBoundingClientRect();
      const detail = document.getElementById("entry-detail").getBoundingClientRect();
      return {
        sidebarDisplay: getComputedStyle(sidebar).display,
        segments: [...document.querySelectorAll(".summary-card[data-filter]")].map(box),
        splitColumns: getComputedStyle(document.getElementById("entry-split")).gridTemplateColumns,
        rowsTop: Math.round(rows.top),
        detailTop: Math.round(detail.top),
      };
    });
    assert(mobile.sidebarDisplay !== "none", "mobile must show the filter bar", mobile);
    assert(
      mobile.segments.length === 4 &&
        mobile.segments.every((segment) => segment.width > 0 && segment.height > 0) &&
        mobile.segments[0].top === mobile.segments[1].top &&
        mobile.segments[2].top > mobile.segments[0].top &&
        mobile.segments[2].top === mobile.segments[3].top &&
        mobile.segments[3].bottom <= mobile.rowsTop,
      "mobile must arrange the 4 filters in a 2x2 grid above the list",
      mobile,
    );
    assert(mobile.splitColumns === "520px" || mobile.splitColumns.split(" ").length === 1, "mobile must stack the list/detail split", mobile);
    assert(mobile.detailTop > mobile.rowsTop, "mobile detail must sit below the list", mobile);
    await noHorizontalOverflow(page, "mobile");

    // Phone stage: the phone bar carries no app menu, so the filters are a
    // two-segment row of 44 px targets above the list.
    await page.setViewportSize(PHONE_VIEWPORT);
    await setPhoneFormFactor(page);
    const phone = await page.evaluate(() => {
      const box = (node) => {
        const rect = node.getBoundingClientRect();
        return { top: Math.round(rect.top), left: Math.round(rect.left), right: Math.round(rect.right), bottom: Math.round(rect.bottom), height: Math.round(rect.height) };
      };
      const lastRow = [...document.querySelectorAll("#entry-rows .entry-row")].at(-1);
      return {
        segments: [...document.querySelectorAll(".summary-card[data-filter]")].map(box),
        rows: box(document.getElementById("entry-rows")),
        lastRow: box(lastRow),
        detail: box(document.getElementById("entry-detail")),
      };
    });
    // On a phone (only) the list is as tall as its requests, so the detail
    // reads directly beneath; a narrow desktop window keeps its fixed split.
    assert(
      phone.rows.bottom - phone.lastRow.bottom <= 16 && phone.detail.top - phone.rows.bottom <= 1,
      "phone list must fit its requests so the detail reads directly beneath, not mid-screen",
      phone,
    );
    const phoneActions = await page.evaluate(() =>
      [...document.querySelectorAll("#refresh, #entry-detail .entry-action")].map((button) => Math.round(button.getBoundingClientRect().height)));
    assert(phoneActions.length >= 2 && phoneActions.every((height) => height >= 44), "phone Refresh and request actions must be 44 px targets", phoneActions);
    const [allSegment, reviewSegment] = phone.segments;
    assert(
      phone.segments.length === 4 &&
        phone.segments.every((segment) => segment.height >= 44) &&
        allSegment.top === reviewSegment.top &&
        reviewSegment.left >= allSegment.right &&
        phone.segments[2].bottom <= phone.rows.top,
      "phone filters must be 44 px segments above the list",
      phone,
    );
    await page.locator('[data-filter="review"]').click();
    const phoneReview = await page.evaluate(() => ({
      listTitle: document.getElementById("list-title")?.textContent?.trim() || "",
      rowCount: document.querySelectorAll("#entry-rows .entry-row").length,
    }));
    assert(phoneReview.listTitle === "Pending" && phoneReview.rowCount === 2, "phone pending filter must show both pending requests", phoneReview);
    await page.locator('[data-filter="permissions"]').click();
    const phonePermissions = await page.evaluate(() => document.getElementById("list-title")?.textContent?.trim() || "");
    assert(phonePermissions === "Permissions", "phone permissions filter must open Permissions", phonePermissions);
    await page.locator('[data-filter="history"]').click();
    const phoneHistory = await page.evaluate(() => document.getElementById("list-title")?.textContent?.trim() || "");
    assert(phoneHistory === "History", "phone history filter must open History", phoneHistory);
    await page.getByRole("button", { name: /^All, \d+ pending requests?$/ }).click();
    await noHorizontalOverflow(page, "phone");
    await page.screenshot({ path: "/tmp/inbox-phone-390x844.png" });
    await setPhoneFormFactor(page, false);

    const railPage = await browser.newPage({ viewport: { width: 420, height: 900 } });
    await launchPage(railPage, baseUrl, "rail");
    const rail = await railPage.evaluate(() => ({
      presentation: document.documentElement.dataset.inboxPresentation,
      sidebarHidden: getComputedStyle(document.querySelector(".sidebar")).display === "none",
      toolbarHidden: getComputedStyle(document.querySelector(".toolbar")).display === "none",
      detailHidden: getComputedStyle(document.getElementById("entry-detail")).display === "none",
      railCards: document.querySelectorAll(".entry-rail-card").length,
      rows: document.querySelectorAll(".entry-row").length,
    }));
    assert(rail.presentation === "rail", "rail view must set the presentation dataset", rail);
    assert(rail.sidebarHidden, "rail view must hide capsule sidebar chrome", rail);
    assert(rail.toolbarHidden, "rail view must hide capsule toolbar chrome", rail);
    assert(rail.detailHidden, "rail view must hide the detail panel", rail);
    assert(rail.railCards === 2, "rail view must render inline request cards", rail);
    assert(rail.rows === 0, "rail view must not render window-mode rows", rail);
    await noHorizontalOverflow(railPage, "rail");

    hostedRouteStatus = "approved";
    await page.getByRole("button", { name: "Refresh" }).click();
    await page.getByRole("option", { name: /Venice route · Approved/ }).click();
    const routeDetail = page.locator("#entry-detail");
    assert(await routeDetail.getByText("Origin: https://api.venice.ai", { exact: false }).count() === 1,
      "hosted route origin must be visible");
    const endButton = routeDetail.getByRole("button", { name: "End", exact: true });
    await endButton.focus();
    await page.keyboard.press("Enter");
    await page.getByRole("option", { name: /Venice route · Ended/ }).waitFor();
    assert(hostedRouteActions.length === 1, "keyboard End must send one exact Inbox action", hostedRouteActions);
    assert(await routeDetail.getByRole("button", { name: "End", exact: true }).count() === 0,
      "ended route must have no End action");
    await noHorizontalOverflow(page, "hosted route history");

    await page.setViewportSize({ width: 1280, height: 900 });
    await page.locator('[data-filter="history"]').click();
    const readOutcome = async (optionName) => {
      await page.getByRole("option", { name: optionName }).click();
      return page.evaluate(() => {
        const detail = document.getElementById("entry-detail");
        const outcome = detail?.querySelector(".entry-outcome");
        const probe = document.createElement("span");
        probe.style.color = "var(--outcome-approved)";
        const dangerProbe = document.createElement("span");
        dangerProbe.style.color = "var(--danger)";
        const mutedProbe = document.createElement("span");
        mutedProbe.style.color = "var(--muted)";
        document.body.append(probe, dangerProbe, mutedProbe);
        const approvedColor = getComputedStyle(probe).color;
        const dangerColor = getComputedStyle(dangerProbe).color;
        const mutedColor = getComputedStyle(mutedProbe).color;
        probe.remove();
        dangerProbe.remove();
        mutedProbe.remove();
        return {
          classes: [...(detail?.classList || [])],
          outcomeColor: outcome ? getComputedStyle(outcome).color : "",
          approvedColor,
          dangerColor,
          mutedColor,
        };
      });
    };
    const approvedOutcome = await readOutcome(/Purchase payment · Sample Film/);
    assert(approvedOutcome.classes.includes("is-approved") && approvedOutcome.outcomeColor === approvedOutcome.approvedColor,
      "approved history outcome must use approved green color", approvedOutcome);
    const pendingTxOutcome = await readOutcome(/Purchase payment · Alpine Route/);
    assert(!pendingTxOutcome.classes.includes("is-approved")
      && !pendingTxOutcome.classes.includes("is-failed")
      && pendingTxOutcome.outcomeColor === pendingTxOutcome.mutedColor
      && pendingTxOutcome.outcomeColor !== pendingTxOutcome.approvedColor
      && pendingTxOutcome.outcomeColor !== pendingTxOutcome.dangerColor,
      "pending-confirmation history outcome must stay neutral until mined confirmation", pendingTxOutcome);
    const declinedOutcome = await readOutcome(/Spending limit · Sample Book/);
    assert(declinedOutcome.classes.includes("is-declined")
      && !declinedOutcome.classes.includes("is-approved")
      && !declinedOutcome.classes.includes("is-failed")
      && declinedOutcome.outcomeColor === declinedOutcome.mutedColor
      && declinedOutcome.outcomeColor !== declinedOutcome.approvedColor
      && declinedOutcome.outcomeColor !== declinedOutcome.dangerColor,
      "declined history outcome must use muted color, not approved green or failed red", declinedOutcome);
    const failedOutcome = await readOutcome(/Purchase payment · Field Notes/);
    assert(failedOutcome.classes.includes("is-failed") && failedOutcome.outcomeColor === failedOutcome.dangerColor,
      "failed history outcome must use danger color", failedOutcome);

    // Single-entry 390px verification (both phone form-factor and plain narrow viewport).
    for (const mode of ["single-pending", "single-history"]) {
      fixtureMode = mode;
      for (const phoneMode of [true, false]) {
        const singlePage = await browser.newPage({
          viewport: !phoneMode && mode === "single-history" ? { width: 1280, height: 900 } : PHONE_VIEWPORT,
        });
        await launchPage(singlePage, baseUrl);
        if (phoneMode) {
          await setPhoneFormFactor(singlePage);
        }
        if (mode === "single-history") {
          await singlePage.locator('[data-filter="history"]').click();
          if (!phoneMode) {
            await singlePage.setViewportSize(PHONE_VIEWPORT);
          }
        }
        const singleState = await singlePage.evaluate(() => {
          const rows = document.getElementById("entry-rows");
          const row = rows?.querySelector(".entry-row");
          const snippet = row?.querySelector(".entry-row-snippet");
          const detail = document.getElementById("entry-detail");
          const buttons = [...(detail?.querySelectorAll(".entry-action") || [])];
          const rowRect = row?.getBoundingClientRect();
          const rowsRect = rows?.getBoundingClientRect();
          const detailRect = detail?.getBoundingClientRect();
          return {
            rowsVisible: rows ? getComputedStyle(rows).display !== "none" : false,
            rowCount: rows?.querySelectorAll(".entry-row").length || 0,
            detailVisible: detail ? getComputedStyle(detail).display !== "none" : false,
            detailClasses: [...(detail?.classList || [])],
            detailTop: detailRect ? Math.round(detailRect.top) : 0,
            rowsBottom: rowsRect ? Math.round(rowsRect.bottom) : 0,
            rowsGap: rowsRect && rowRect ? Math.round(rowsRect.bottom - rowRect.bottom) : 0,
            snippetClipped: snippet ? getComputedStyle(snippet).webkitLineClamp !== "none" : false,
            overflowX: document.documentElement.scrollWidth > document.documentElement.clientWidth,
            buttonHeights: buttons.map((b) => Math.round(b.getBoundingClientRect().height)),
            buttonBottomsInViewport: buttons.every((b) => b.getBoundingClientRect().bottom <= window.innerHeight + 1),
          };
        });
        assert(singleState.rowsVisible && singleState.rowCount === 1, `${mode} (phone=${phoneMode}) must show its single row`, singleState);
        assert(singleState.detailVisible && singleState.detailTop >= singleState.rowsBottom - 1, `${mode} (phone=${phoneMode}) must show detail below row`, singleState);
        assert(!singleState.snippetClipped, `${mode} (phone=${phoneMode}) must not clamp single-entry snippet`, singleState);
        assert(!singleState.overflowX, `${mode} (phone=${phoneMode}) must not overflow horizontally at 390px`, singleState);
        if (phoneMode) {
          assert(singleState.rowsGap <= 16, `${mode} phone list must hug single row without dead gap`, singleState);
          assert(singleState.buttonHeights.every((h) => h >= 44), `${mode} phone buttons must be >=44px`, singleState);
        }
        assert(singleState.buttonBottomsInViewport, `${mode} (phone=${phoneMode}) action buttons must sit in viewport`, singleState);
        if (mode === "single-history") {
          assert(!singleState.detailClasses.includes("is-approved"), `single-history pending tx (phone=${phoneMode}) must stay neutral`, singleState);
        }
        await singlePage.screenshot({
          path: `/tmp/inbox-${mode}-${phoneMode ? "phone" : "narrow"}-390x844.png`,
        });
        await singlePage.close();
      }
    }
    fixtureMode = "default";
  } finally {
    server.close();
    await browser.close();
  }
}

await run();
console.log("inbox-product-layout-smoke: PASS");
