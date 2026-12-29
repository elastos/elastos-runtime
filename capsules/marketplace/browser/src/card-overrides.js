// What this page learned about one Explore card, from a click or from the
// background access check.
//
// A card's state comes from the catalog's `cardAction` (the index's own
// `access` answer). The index can trail the chain, and a click can learn
// more than it says: a Buy finds the item already owned, an Open finds the
// pool not connected. That answer is kept here, for this page's life, so the
// card shows it at once without asking anything again.
//
// Nothing here reads anything. A value is set only from the answer to a
// person's own click, or from the chain granting this account the item
// (`checkShownCards`), for that one item.

/**
 * The answers a click can leave on a card:
 * - `already_owned`: this person has access (the background check or a Buy
 *   found it, or a purchase completed); the card offers Open.
 * - `no_access`: Open found no access; the card offers Buy.
 * - `custody_elsewhere`: this Home cannot reach the item's hosting pool.
 * - `unavailable`: no reachable Home serves the item's document now.
 * - `foreign`: the item opens on ela.city, not here.
 * - `no_wallet`: this Home has no Wallet account to buy with.
 */
export const CARD_OVERRIDES = Object.freeze([
  "already_owned",
  "no_access",
  "custody_elsewhere",
  "unavailable",
  "foreign",
  "no_wallet",
]);

// A purchase is a chain fact the index will report in time; everything else
// describes reach or setup, which a Refresh should be allowed to ask again.
const DURABLE_OVERRIDES = new Set(["already_owned"]);

/**
 * `<chain>|<ledger>|<token_id>`, lowercase, with the token id in canonical
 * hex. The same key for a catalog row (`chainNamespace`, `ledger`,
 * `tokenId`), a listing's `item`, and a request claim (`chain_namespace`,
 * `token_id`), so a click on any of them reaches the same card.
 */
export function cardIdentityKey(item) {
  const chain = String(item?.chainNamespace ?? item?.chain_namespace ?? "").toLowerCase();
  const ledger = String(item?.ledger ?? "").toLowerCase();
  return `${chain}|${ledger}|${canonicalTokenId(item?.tokenId ?? item?.token_id)}`;
}

function canonicalTokenId(value) {
  const text = String(value ?? "").trim();
  if (!/^(?:0x[0-9a-fA-F]{1,64}|[0-9]{1,78})$/.test(text)) {
    return text.toLowerCase();
  }
  return `0x${BigInt(text).toString(16)}`;
}

/** The page's one map of click results, keyed by `cardIdentityKey`. */
export function createCardOverrides() {
  const values = new Map();
  return {
    get(item) {
      return values.get(cardIdentityKey(item)) || "";
    },
    set(item, value) {
      if (!CARD_OVERRIDES.includes(value)) {
        throw new Error(`unknown card override: ${value}`);
      }
      values.set(cardIdentityKey(item), value);
    },
    clear(item) {
      values.delete(cardIdentityKey(item));
    },
    // Another Wallet account: nothing learned for the last one holds.
    clearAll() {
      values.clear();
    },
    // A Refresh asks again about reach and setup; a purchase stays Open
    // until the index reports the same.
    clearTransient() {
      for (const [key, value] of values) {
        if (!DURABLE_OVERRIDES.has(value)) {
          values.delete(key);
        }
      }
    },
  };
}

/** Open or Buy: the catalog's answer, unless a click learned otherwise. */
export function effectiveCardAction(row, override = "") {
  if (override === "already_owned") {
    return "open";
  }
  if (override === "no_access") {
    return "buy";
  }
  return row?.cardAction === "open" ? "open" : "buy";
}

/** The override a `buy_offer` outcome leaves on its card, or "". */
export function overrideFromBuyOutcome(kind) {
  switch (kind) {
    case "complete":
    case "already_owned":
      return "already_owned";
    case "wallet_default":
      return "no_wallet";
    default:
      return "";
  }
}

/**
 * The override a listing read leaves on its card, or "". Only an item this
 * person holds gets one: Open (or "Opens on ela.city"), or `custody_elsewhere`
 * when this Home cannot reach its pool. An item not owned keeps its Buy (D1).
 */
export function overrideFromListing(listing) {
  if (listing.accessState !== "purchased" && listing.accessState !== "creator") {
    return "";
  }
  if (listing.custodyRoute === "unresolved") {
    return "custody_elsewhere";
  }
  return listing.asset?.readability === "foreign" ? "foreign" : "already_owned";
}

/** The override a refused `download_owned_copy` leaves on its card, or "". */
export function overrideFromOpenRefusal(code) {
  switch (code) {
    case "no_access":
      return "no_access";
    case "custody_elsewhere":
      return "custody_elsewhere";
    case "no_holder":
      return "unavailable";
    case "foreign":
      return "foreign";
    default:
      return "";
  }
}
