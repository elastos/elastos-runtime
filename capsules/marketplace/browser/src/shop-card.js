// One Shops channel card, from the channel list alone.
//
// The gateway reads the index once, with this person's account, and sends
// each channel's `state` ("owned", "subscribed" or "none") and its plans.
// The card shows that answer; it asks the chain nothing. Subscribe opens the
// channel's plans in a sheet, and Runtime pays the chosen plan through this
// Home's Wallet (`subscribe_plan`). There is no Unsubscribe: a plan runs to
// its end, and Subscribe returns once the index reports it expired.

const ADDRESS_HEX = /^0x[0-9a-f]{40}$/;
const UINT256_HEX = /^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/;
const CONTENT_CID = /^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/;
const SHOP_STATES = ["owned", "subscribed", "none"];
const MAX_PLANS = 16;
const ELA_CITY_ORIGIN = "https://base.ela.city";

/** One channel in the page's own shape. */
export function shopFromAnswer(entry) {
  return {
    address: String(entry?.address || ""),
    name: String(entry?.name || ""),
    description: String(entry?.description || ""),
    categories: (Array.isArray(entry?.categories) ? entry.categories : [])
      .map((value) => String(value || ""))
      .filter(Boolean),
    // A CID and nothing else. The page never takes a URL from the directory:
    // this Home serves the picture from its own node.
    imageCid: CONTENT_CID.test(String(entry?.imageCid || "").trim()) ? String(entry.imageCid).trim() : "",
    itemsCount: Number.isSafeInteger(entry?.itemsCount) && entry.itemsCount >= 0 ? entry.itemsCount : 0,
    // A state this page does not know offers Subscribe, which ela.city
    // answers truthfully; it never claims the channel is this person's.
    state: SHOP_STATES.includes(entry?.state) ? entry.state : "none",
    plans: shopPlans(entry?.plans),
  };
}

/** True only when the gateway reported an active subscription for this account. */
export function isSubscribedShop(shop) {
  return shop?.state === "subscribed";
}

function shopPlans(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.slice(0, MAX_PLANS)
    // The gateway sends a plan id as a number, the channel's u8 index.
    .filter((plan) => Number.isSafeInteger(plan?.planId) && plan.planId >= 0 && plan.planId <= 255
      && UINT256_HEX.test(String(plan.price || ""))
      && ADDRESS_HEX.test(String(plan.payToken || "")))
    .map((plan) => {
      const shaped = {
        planId: plan.planId,
        label: String(plan.label || "").slice(0, 64),
        price: plan.price,
        payToken: plan.payToken,
      };
      const duration = plan.duration;
      if (duration && Number.isSafeInteger(duration.value) && typeof duration.unit === "string") {
        shaped.duration = { value: duration.value, unit: duration.unit.slice(0, 16) };
      }
      return shaped;
    });
}

/** The plan with the lowest price, or `null` when there is none. */
export function cheapestPlan(plans) {
  let best = null;
  for (const plan of plans || []) {
    if (!best || BigInt(plan.price) < BigInt(best.price)) {
      best = plan;
    }
  }
  return best;
}

export function formatPlanDuration(duration) {
  if (!duration || !Number.isSafeInteger(duration.value) || duration.value <= 0) {
    return "";
  }
  const unit = String(duration.unit || "").trim().toLowerCase();
  if (!unit) {
    return "";
  }
  if (duration.value === 1) {
    if (unit === "month" || unit === "months") return "/ mo";
    if (unit === "year" || unit === "years") return "/ yr";
    if (unit === "week" || unit === "weeks") return "/ wk";
    if (unit === "day" || unit === "days") return "/ day";
  }
  return `/ ${duration.value} ${unit}`;
}

/**
 * The card's control. `formatPrice({price, payToken})` is the page's own
 * price formatter, so a plan reads like every other price on the page.
 */
export function shopActionMarkup(shop, formatPrice) {
  if (shop.state === "owned") {
    return `<span class="store-row-state">Yours</span>`;
  }
  if (shop.state === "subscribed") {
    return `<span class="store-row-state">Subscribed</span>`;
  }
  const plans = subscribablePlans(shop);
  if (plans.length === 0) {
    return "";
  }
  const plan = cheapestPlan(plans);
  const money = plan && typeof formatPrice === "function"
    ? formatPrice({ price: plan.price, payToken: plan.payToken })
    : null;
  const duration = formatPlanDuration(plan?.duration);
  const price = money
    ? ` · ${money.value}${money.unit ? ` ${money.unit}` : ""}${duration ? ` ${duration}` : ""}`
    : "";
  return `<button class="store-pill" type="button" data-action="subscribe-channel" data-shop="${escapeAttr(shop.address)}" title="See this channel's plans">Subscribe${escapeHtml(price)}</button>`;
}

/** The plans a subscription can name: plan 0 is "no plan" on chain. */
export function subscribablePlans(shop) {
  return (shop?.plans || []).filter((plan) => plan.planId >= 1);
}

/**
 * The sheet's rows: every plan the index offers, with the subscription this
 * page holds (running, or recorded by Runtime) shown on the terms it pays,
 * even once the index no longer lists that plan. The index's duration words
 * stay only beside the index's own price.
 */
export function sheetPlans(shop, view) {
  const plans = subscribablePlans(shop);
  const agreed = view?.pending?.body?.agreed;
  const held = agreed
    ? { planId: view.pending.planId, price: agreed.price, payToken: agreed.pay_token }
    : view?.recorded || null;
  if (!held) {
    return plans;
  }
  const index = plans.findIndex((plan) => plan.planId === held.planId);
  const listed = index === -1 ? null : plans[index];
  if (listed && listed.price === held.price && listed.payToken === held.payToken) {
    return plans;
  }
  const shown = {
    planId: held.planId,
    label: listed?.label || `Plan ${held.planId}`,
    price: held.price,
    payToken: held.payToken,
  };
  return listed ? plans.map((plan, at) => (at === index ? shown : plan)) : [...plans, shown];
}

const SECONDS_PER_DAY = 86400n;

/**
 * A plan after Runtime answered `terms_changed`: the chain's price and token,
 * or `null` once the plan is no longer offered. The index's own duration
 * words are kept only while the chain's seconds are whole days.
 */
export function planWithCurrentTerms(plan, current) {
  if (!current?.active) {
    return null;
  }
  const shaped = { ...plan, price: current.price, payToken: current.payToken };
  delete shaped.duration;
  const seconds = BigInt(current.duration);
  if (seconds > 0n && seconds % SECONDS_PER_DAY === 0n && seconds / SECONDS_PER_DAY <= 36500n) {
    shaped.duration = { value: Number(seconds / SECONDS_PER_DAY), unit: "days" };
  }
  return shaped;
}

function durationText(duration) {
  return duration ? `${duration.value} ${duration.unit}` : "";
}

/**
 * One plan row. A running subscription holds every other plan; a recorded
 * one is continued on its own plan only.
 */
function planRowMarkup(plan, view, deps) {
  const id = plan.planId;
  const money = deps.formatPrice({ price: plan.price, payToken: plan.payToken });
  const price = money ? `${money.value}${money.unit ? ` ${money.unit}` : ""}` : "";
  const { pending, recorded } = view;
  let action;
  if (pending && pending.planId === id && !pending.paused) {
    action = `<button class="modal-btn secondary" type="button" aria-disabled="true" aria-busy="true" data-plan="${id}">${escapeHtml(deps.stateLabel(pending))}</button>`;
    if (pending.awaitsPerson) {
      action += `<button class="modal-btn secondary" type="button" data-action="open-wallet">Approve in wallet</button>`;
    }
  } else if (pending && pending.planId === id) {
    action = `<button class="modal-btn primary" type="button" data-action="subscribe-plan" data-plan="${id}">Check status</button>`;
  } else if (!pending && recorded && recorded.planId === id) {
    action = `<button class="modal-btn primary" type="button" data-action="subscribe-plan" data-plan="${id}">Continue</button>`;
  } else if (pending || recorded) {
    action = `<button class="modal-btn secondary" type="button" aria-disabled="true" data-plan="${id}">Subscribe</button>`;
  } else {
    action = `<button class="modal-btn primary" type="button" data-action="subscribe-plan" data-plan="${id}" aria-label="${escapeAttr(`Subscribe to ${plan.label || "this plan"} for ${price}`)}">Subscribe</button>`;
  }
  return `
      <li class="offer-row" data-plan="${id}">
        <div class="offer-row-text">
          <div class="offer-row-seller">${escapeHtml(plan.label || `Plan ${id}`)}</div>
          <div class="offer-row-meta">${escapeHtml(durationText(plan.duration))}</div>
        </div>
        <div class="offer-row-price">${escapeHtml(price)}</div>
        <div class="offer-row-action">${action}</div>
      </li>`;
}

/**
 * The Subscribe sheet's content. `view` is `{pending, recorded, note,
 * walletMissing}`; `deps` is `{formatPrice, stateLabel, closeIcon}`.
 */
export function subscribeSheetMarkup(shop, view, deps) {
  const plans = sheetPlans(shop, view);
  const notes = [view.note, view.pending?.paused ? "Runtime keeps this subscription open. Check its status." : ""]
    .filter(Boolean)
    .map((note) => `<p class="store-inline-note offer-terms-note">${escapeHtml(note)}</p>`)
    .join("");
  return `
      <header class="modal-header">
        <div class="modal-title-section">
          <div class="modal-title">${escapeHtml(shop.name || shop.address)}</div>
          <div class="modal-developer">Channel subscription</div>
        </div>
        <button class="modal-close" type="button" data-action="close-detail" aria-label="Close">${deps.closeIcon}</button>
      </header>
      <div class="modal-body">
        <div class="offer-sheet-status" role="status">${notes}</div>
        <section class="modal-section">
          <div class="modal-section-title">Plans</div>
          <ul class="offer-list">
            ${plans.length
              ? plans.map((plan) => planRowMarkup(plan, view, deps)).join("")
              : `<li class="offer-row offer-row-empty">No plans offered.</li>`}
          </ul>
        </section>
      </div>
      <footer class="modal-footer">
        <div class="modal-footer-price"></div>
        <div class="modal-footer-actions">
          ${view.walletMissing
            ? `<button class="modal-btn primary" type="button" data-action="open-wallet">Open Wallet</button>`
            : ""}
          <button class="modal-btn secondary" type="button" data-action="open-channel-web" data-shop="${escapeAttr(shop.address)}">View on ela.city</button>
          <button class="modal-btn secondary" type="button" data-action="close-detail">Close</button>
        </div>
      </footer>`;
}

/** The channel's own page on ela.city, or "" for anything but an address. */
export function elaCityChannelUrl(address) {
  const value = String(address || "").toLowerCase();
  return ADDRESS_HEX.test(value) ? `${ELA_CITY_ORIGIN}/channels/${value}` : "";
}

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function escapeAttr(value) {
  return escapeHtml(value);
}
