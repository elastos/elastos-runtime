// One Shops channel card, from the channel list alone.
//
// The gateway reads the index once, with this person's account, and sends
// each channel's `state` ("owned", "subscribed" or "none") and its plans.
// The card shows that answer; it asks the chain nothing. Subscribing is a
// payment, and until this Home can make it, Subscribe opens the channel on
// ela.city.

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
  const plan = cheapestPlan(shop.plans);
  const money = plan ? formatPrice({ price: plan.price, payToken: plan.payToken }) : null;
  const interval = plan ? formatPlanDuration(plan.duration) : "";
  const price = money ? ` · ${money.value}${money.unit ? ` ${money.unit}` : ""}${interval ? ` ${interval}` : ""}` : "";
  return `<button class="store-pill" type="button" data-action="subscribe-channel" data-shop="${escapeAttr(shop.address)}" title="Subscribe on ela.city">Subscribe${escapeHtml(price)}</button>`;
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
