#!/usr/bin/env node

import { createServer } from "node:http";
import { productSmokeLaunchOptions, requireProductSmokePlaywright } from "./product-smoke-browser.mjs";
import { readFile } from "node:fs/promises";
import { extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { assertPhoneDrawer, DRAWER_SETTLE_MS, PHONE_VIEWPORT, setPhoneFormFactor } from "./lib/phone-drawer-assert.mjs";

const repoRoot = resolve(fileURLToPath(new URL("../", import.meta.url)));
const browserRoot = join(repoRoot, "capsules/marketplace/browser");
const homeNavigationClientPath = join(repoRoot, "capsules/home/browser/home-navigation-client.js");
const { chromium } = requireProductSmokePlaywright();

const normalToken = "marketplace-layout-token";
const errorToken = "marketplace-error-token";
const mediaErrorToken = "marketplace-media-error-token";
const mediaMalformedToken = "marketplace-media-malformed-token";
const mediaEmptyToken = "marketplace-media-empty-token";
const mediaPendingBuyToken = "marketplace-media-pending-buy-token";
const expiredHandoffMessage = "Check your external wallet for the result. Runtime keeps this purchase open.";
// A fresh page whose first market read fails once, and one whose market
// cannot be reached at all. Both hold one listing of this Home's own.
const marketRetryToken = "marketplace-market-retry-token";
const marketDownToken = "marketplace-market-down-token";
const marketUnpricedToken = "marketplace-unpriced-token";
const marketCardOpenToken = "marketplace-card-open-token";
const marketSortPaginationToken = "marketplace-sort-pagination-token";
const marketNavLibraryToken = "marketplace-nav-library-token";
const marketNavNoSubToken = "marketplace-nav-no-sub-token";
const mediaCreatorMint = "a".repeat(64);
const mediaPurchasedMint = "b".repeat(64);
const mediaAvailableMint = "c".repeat(64);
const mediaImportedMint = "d".repeat(64);
const mediaSongMint = "e".repeat(64);
const mediaPaperMint = "f".repeat(64);
const mediaSoldOutMint = "1".repeat(64);
const mediaCoverCid = "QmYtisnG1wCaUCAGp3hi2xKKeaTzMFhvxyFf1crWaTyoRH";
const mediaMetadataCid = "QmX1KSGkt3fLX5GsuN7wVWrCj55PSnfbk4JJ2BTY2QRJ7F";
const mediaBareMetadataCid = "QmUwdnvSofKYGnBSWwqtgnEJLWMPD9fDv9ZdvSrbFSg7ov";
// What a creator hands out: `elastos://` and the listing package's CID.
const importedListingUri = "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76";
const importedPreviewCid = "Qm" + "T".repeat(44);
const importedMetadataPath = `/content/${importedPreviewCid}/metadata.json`;
const mediaPayToken = "0x1111111111111111111111111111111111111111";
const mediaSellerAddress = "0x2222222222222222222222222222222222222222";
const localMediaLedger = "0x2222222222222222222222222222222222222223";
// A market whose items Base has not finalized yet. Its page runs on a held
// clock, so waiting for finality takes no real time.
const marketFinalityToken = "marketplace-market-finality-token";
// The lag an installed Runtime sends with every catalog answer
// (`finalityLagSecs`, its RUNTIME_CUSTODY_EXPECTED_FINALITY_LAG_SECS).
const RUNTIME_FINALITY_LAG_SECS = 20 * 60;
const finalityNowSecs = 1_790_000_000;
const finalityLedger = `0x${"f1".repeat(20)}`;
// Published two minutes ago: the card starts waiting before any read.
const finalityFreshItem = {
  ledger: finalityLedger,
  tokenId: "0x51",
  sellerAddress: `0x${"f2".repeat(20)}`,
  // A title is the minter's text. It reaches the card as text, never markup.
  displayName: '<img src="x" onerror="window.__finalityInjected = 1">Fresh <b>Film</b>',
  contentCategory: "video",
  quantity: 2,
  price: "5",
  payToken: mediaPayToken,
  publishedAt: finalityNowSecs - 120,
  // The index lists no live offer and the market chain is unknown, so a Buy
  // click reads the item's listing first -- the read Runtime answers
  // `pending_finality` for.
  offers: [],
  cardAction: "buy",
};
// Published long ago, so its Buy starts enabled; Runtime still answers that
// it is not final when it is pressed.
const finalityPressedItem = {
  ...finalityFreshItem,
  tokenId: "0x52",
  displayName: "Pressed Film",
  publishedAt: finalityNowSecs - 7_200,
};
const finalityKey = (item) => `${item.ledger}|${item.tokenId}`;

// Task 9 / Task 10: `elastos.marketplace.listing/v1`, exactly as
// `src/market-listing.js` and its test pin it against Runtime's producer.
// The asset CID is distinct from `importedListingUri`'s so the same page can
// tell a live `ListingObject` apart from a link Runtime still answers with
// `legacy_listing: true`.
const marketAssetLinkCid = "QmgaWiKs3sjiZNuzFXvZMkvqj5Ksa6vMZhfFgDv5yK7oP6";
const marketForeignAssetCid = "Qme9vpu7iwjJxBCG2sZM1xRjmmeoM3NAefahEqUFDDzwE5";
const marketAssetLink = `elastos://${marketAssetLinkCid}`;
const marketForeignAssetLink = `elastos://${marketForeignAssetCid}`;
const marketListingLedger = "0x0000000000000000000000000000000051515151";
const marketListingTokenId = "0x2a";
const marketListingOperative = "0x0000000000000000000000000000000062626262";
const marketListingKid = "0x00000000000000000000000091929394";
const marketForeignLedger = "0x0000000000000000000000000000000095959595";
const marketForeignTokenId = "0x2b";
const marketSellerA = "0x0000000000000000000000000000000073737373";
const marketSellerB = "0x0000000000000000000000000000000084848484";
// The Explore catalog item Task 10's Buy resolves through the market path --
// `catalogItems[0]` below ("Someone Else's Film"), named by its own ledger
// and token id.
const marketExploreLedger = "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41";
const marketExploreTokenId = "0x1f";

function marketOfferFixture(overrides = {}) {
  return {
    seller: marketSellerA,
    quantity: "0x3",
    price: "0x2dc6c0", // 3,000,000 base units of `mediaPayToken` (USDC, 6dp): $3
    pay_token: mediaPayToken,
    payment_processor: marketListingOperative,
    ...overrides,
  };
}

function marketListingFixture(overrides = {}) {
  return {
    schema: "elastos.marketplace.listing/v1",
    item: {
      chain_namespace: "eip155:8453",
      network: "base",
      ledger: marketListingLedger,
      token_id: marketListingTokenId,
      operative: marketListingOperative,
      kid: marketListingKid,
    },
    asset: {
      uri: marketAssetLink,
      title: "Shared Documentary",
      description: "",
      cover_cid: null,
      category: "video",
      mime_type: "video/mp4",
      readability: "verified",
    },
    offers: [
      marketOfferFixture(),
      marketOfferFixture({ seller: marketSellerB, quantity: "0x1", price: "0x1e8480" }), // $2
    ],
    access_state: "available",
    source: { start: "token_uri", read_at_block: "0x2a" },
    ...overrides,
  };
}

function marketForeignListingFixture() {
  return marketListingFixture({
    item: {
      chain_namespace: "eip155:8453",
      network: "base",
      ledger: marketForeignLedger,
      token_id: marketForeignTokenId,
      operative: marketListingOperative,
    },
    asset: {
      uri: marketForeignAssetLink,
      title: "Foreign Mint",
      description: "",
      cover_cid: null,
      category: "video",
      mime_type: "video/mp4",
      readability: "foreign",
    },
    offers: [marketOfferFixture()],
    source: { start: "token_uri", read_at_block: "0x2b" },
  });
}

function marketExploreListingFixture() {
  return marketListingFixture({
    item: {
      chain_namespace: "eip155:8453",
      network: "base",
      ledger: marketExploreLedger,
      token_id: marketExploreTokenId,
      operative: marketListingOperative,
    },
    asset: {
      uri: `elastos://${mediaBareMetadataCid}`,
      title: "Someone Else's Film",
      description: "",
      cover_cid: null,
      category: "video",
      mime_type: "video/mp4",
      readability: "verified",
    },
    offers: [marketOfferFixture({ seller: "0x34daf3000000000000000000000000000000beef", quantity: "0xc" })],
    source: { start: "item", read_at_block: "0x2c" },
  });
}

// `catalogItems[1]` ("Someone Else's Paper"), once bought: foreign, so it
// opens on ela.city and never in this Home's Library.
const marketExplorePaperTokenId = "0x20";
const marketExplorePaperOperative = "0x1aa4dd2cb9c9b784eaccedf5c679fd267cab1033";

function marketExplorePaperListingFixture() {
  return marketListingFixture({
    item: {
      chain_namespace: "eip155:8453",
      network: "base",
      ledger: marketExploreLedger,
      token_id: marketExplorePaperTokenId,
      operative: marketExplorePaperOperative,
    },
    asset: {
      uri: `elastos://${mediaBareMetadataCid}`,
      title: "Someone Else's Paper",
      description: "A <b>paper</b> minted elsewhere.",
      cover_cid: null,
      category: "document",
      mime_type: "application/pdf",
      readability: "foreign",
    },
    offers: [marketOfferFixture({ seller: "0x34daf3000000000000000000000000000000beef", quantity: "0x2" })],
    access_state: "purchased",
    source: { start: "item", read_at_block: "0x2d" },
  });
}

// Links whose `/listing` read is refused, one per refusal the page words for
// a person. Any `Qm` + 44 base58 characters is a folder CID to the page.
const marketMismatchLink = `elastos://Qm${"M".repeat(44)}`;
const marketUnboundLink = `elastos://Qm${"U".repeat(44)}`;
const marketUnavailableLink = `elastos://Qm${"V".repeat(44)}`;
const marketInvalidStartLink = `elastos://Qm${"S".repeat(44)}`;
// Items whose sheets carry one seller per `buy_offer` answer the page must
// word: the scenario item, an item with a purchase in progress through the
// other path (`current: null`), and two items this Home already holds.
const marketScenarioLink = `elastos://Qm${"A".repeat(44)}`;
const marketOtherAssetLink = `elastos://Qm${"X".repeat(44)}`;
const marketNullRaceLink = `elastos://Qm${"B".repeat(44)}`;
const marketPurchasedLink = `elastos://Qm${"C".repeat(44)}`;
const marketCreatorLink = `elastos://Qm${"D".repeat(44)}`;
// An item whose recorded purchase (`marketRecordedOffer`) names a seller
// that no longer lists it: its sheet shows only `marketSellerGoneOther`.
const marketGoneRecordedLink = `elastos://Qm${"G".repeat(44)}`;
// An item Runtime could not learn the metadata or KID binding of (R46): its
// readability is `unknown` and its kid null, and it is still for sale. One
// seller's Buy is refused as unavailable (R48); the other's completes.
const marketUnknownLink = `elastos://Qm${"K".repeat(44)}`;
const marketUnresolvedLink = `elastos://Qm${"R".repeat(44)}`;
const marketSellerOwn = `0x${"a1".repeat(20)}`;
const marketSellerOwned = `0x${"a2".repeat(20)}`;
const marketSellerMismatch = `0x${"a3".repeat(20)}`;
const marketSellerDeclined = `0x${"a4".repeat(20)}`;
const marketSellerSlow = `0x${"a5".repeat(20)}`;
const marketSellerRace = `0x${"a6".repeat(20)}`;
const marketSellerRecorded = `0x${"a7".repeat(20)}`;
const marketSellerNullRace = `0x${"a8".repeat(20)}`;
const marketSellerNullOther = `0x${"a9".repeat(20)}`;
const marketSellerGoneOther = `0x${"b1".repeat(20)}`;
const marketSellerUnreachable = `0x${"b2".repeat(20)}`;
const marketSellerUnknownOk = `0x${"b3".repeat(20)}`;
// A pay token this Home's table does not list.
const marketUnknownPayToken = `0x${"ee".repeat(20)}`;
// What Runtime recorded for `marketSellerRecorded`'s purchase: $4, not the
// $3 the seller's live offer shows now.
const marketRecordedOffer = marketOfferFixture({ seller: marketSellerRecorded, price: "0x3d0900" });

function marketItemFixtureListing(link, ledgerDigit, tokenId, title, offers, overrides = {}) {
  return marketListingFixture({
    item: {
      chain_namespace: "eip155:8453",
      network: "base",
      ledger: `0x${ledgerDigit.repeat(40)}`,
      token_id: tokenId,
      operative: marketListingOperative,
      kid: marketListingKid,
    },
    asset: {
      uri: link,
      title,
      description: "",
      cover_cid: null,
      category: "video",
      mime_type: "video/mp4",
      readability: "verified",
    },
    offers,
    ...overrides,
  });
}

function marketScenarioListingFixture() {
  return marketItemFixtureListing(marketScenarioLink, "c", "0x3c", "Scenario Film", [
    marketOfferFixture({ seller: marketSellerOwn }),
    marketOfferFixture({ seller: marketSellerOwned }),
    marketOfferFixture({ seller: marketSellerMismatch }),
    marketOfferFixture({ seller: marketSellerDeclined, pay_token: marketUnknownPayToken }),
    marketOfferFixture({ seller: marketSellerSlow, price: "0x5b8d80" }), // $6
    marketOfferFixture({ seller: marketSellerRace }),
    marketOfferFixture({ seller: marketSellerRecorded }),
  ], { offers_truncated: true });
}

function marketNullRaceListingFixture() {
  const listing = marketItemFixtureListing(marketNullRaceLink, "d", "0x3d", "Held Film", [
    marketOfferFixture({ seller: marketSellerNullRace }),
    marketOfferFixture({ seller: marketSellerNullOther }),
  ]);
  listing.asset.readability = "unverified";
  return listing;
}

function marketGoneRecordedListingFixture() {
  return marketItemFixtureListing(marketGoneRecordedLink, "9", "0x3f", "Relisted Film", [
    marketOfferFixture({ seller: marketSellerGoneOther }),
  ]);
}

function marketUnknownListingFixture() {
  const listing = marketItemFixtureListing(marketUnknownLink, "8", "0x40", "Unread Film", [
    marketOfferFixture({ seller: marketSellerUnreachable }),
    marketOfferFixture({ seller: marketSellerUnknownOk }),
  ]);
  listing.item.kid = null;
  listing.asset.readability = "unknown";
  return listing;
}

function marketHeldListingFixture(link, ledgerDigit, accessState) {
  return marketItemFixtureListing(link, ledgerDigit, "0x3e", `Held ${accessState}`, [
    marketOfferFixture({ seller: marketSellerNullOther }),
  ], { access_state: accessState });
}

// `buy_offer`'s error envelope, exactly as the proxy hands it over.
function buyOfferRefusal(code, extra = {}) {
  return { status: "error", code, message: "refused", ...extra };
}

// Exactly the document `runtime_custody_listing_availability` publishes,
// receipt digest included. This fixture once matched the parser instead of the
// producer, so the surface it renders here stayed green while every real row
// was refused in front of a person.
const mediaAvailability = {
  schema: "elastos.library.runtime-custody-availability-summary/v1",
  status: "last_verified_receipt",
  checked_at: 1_756_295_696,
  required_replicas: 3,
  observed_replicas: 3,
  receipt_digest: "357bc17ce614dda83ef2542c01f574c4db5571fe648e2e60eb9977c8b5f0c8ef",
  recheck_before_buy: true,
  recheck_before_open: true,
};
const modelCid = `bafybei${"m".repeat(52)}`;
const modelTitle = "Fixture model with a long title for clear phone detail controls";
const sharedOfferId = "remote:grant-one:model:writer";
const contactOfferId = "contact-ai";
const marketplaceManifest = JSON.parse(await readFile(join(repoRoot, "capsules/marketplace/capsule.json"), "utf8"));
// Runtime reports the model download here; the test sets and clears it.
const modelRuntime = { admitted: false, kept: false, dispatch_ready: false, dispatch_unavailable_reason: null, offer_id: null, preparation: null };
const modelDownload = {
  operation_id: "fixture-model-download",
  cid: modelCid,
  state: "preparing",
  total_bytes: 1_320_000_000,
  completed_bytes: 528_000_000,
  cancel_requested: false,
  admitted: false,
  activation_pending: false,
  failure_class: null,
};

function mediaListing({ mintId, displayName, accessState, quantity, price, codecs = "avc1.640028" }) {
  return {
    schema: "elastos.library.runtime-custody-listing/v1",
    mint_id: mintId,
    display_name: displayName,
    listing_uri: importedListingUri,
    // The published metadata directory, which the shelf reads a title and a
    // cover from. A real CID from this Home's own records.
    metadata_cid: mediaMetadataCid,
    // Runtime names the kind; the shelf and the viewer session read the same
    // two words rather than each deciding from the MIME.
    content_kind: "media",
    mime_type: "video/mp4",
    codecs,
    quantity,
    price,
    pay_token: mediaPayToken,
    seller_address: mediaSellerAddress,
    chain_namespace: "eip155:8453",
    ledger: localMediaLedger,
    token_id: `0x${mintId.slice(0, 2)}`,
    published_at: 1_756_293_600,
    purchase_in_flight: false,
    availability: mediaAvailability,
    access_state: accessState,
  };
}

// The one market item the first-load scenarios expect to see, and the
// listing this Home holds beside it.
const firstLoadMarketItem = {
  ledger: `0x${"c4".repeat(20)}`,
  tokenId: "0x4",
  sellerAddress: `0x${"c5".repeat(20)}`,
  displayName: "Market Only Film",
  contentCategory: "video",
  quantity: 2,
  price: "5",
  payToken: "0x1111111111111111111111111111111111111111",
  publishedAt: 1_760_000_000,
  offers: [],
  cardAction: "buy",
};
const firstLoadMarketItemId = `${firstLoadMarketItem.ledger}:${firstLoadMarketItem.tokenId}`;

function firstLoadScenario(marketFailuresRemaining) {
  return {
    catalogFailuresRemaining: 0,
    marketFailuresRemaining,
    firstMarketBarrier: createBarrier(),
    firstMarketHeld: false,
    mediaListings: [
      mediaListing({
        mintId: mediaCreatorMint,
        displayName: "Home Own Video",
        accessState: "creator",
        quantity: "0x1",
        price: "0x2",
      }),
    ],
    catalogItems: [firstLoadMarketItem],
  };
}

function mediaListResponse(listings, truncated = false) {
  return {
    schema: "elastos.library.runtime-custody-listings/v1",
    truncated,
    listings,
  };
}

const catalogCapsules = [
  {
    name: "people",
    title: "People",
    author: "Elastos",
    description: "Find people and manage contacts.",
    category: "apps",
    role: "app",
    installed: true,
    launchable: true,
    launch_target: "people",
    type: "wasm",
    trust_state: "local-manifest-signature",
    signature_state: "manifest-signature-declared",
    icon: [
      { size: 32, route: "/apps/people/icons/icon-32.png" },
      { size: 128, route: "/apps/people/icons/icon-128.png" },
      { size: 256, route: "/apps/people/icons/icon-256.png" },
    ],
  },
  {
    name: "documents",
    title: "Documents",
    author: "Elastos",
    description: "Write and share Markdown documents.",
    category: "apps",
    role: "app",
    installed: true,
    launchable: true,
    launch_target: "documents",
    type: "wasm",
    trust_state: "cid-with-manifest-signature",
    signature_state: "manifest-signature-declared",
    accepted_content: [{ name: "markdown", title: "Markdown" }],
    requires: [{ name: "people" }],
    viewer_title: "Documents",
    publisher_did: "did:key:z6MkFixtureReleasePublisher",
  },
  {
    name: "creator",
    title: "Creator",
    author: "Elastos",
    description: "Protect a file and list it for sale.",
    category: "apps",
    role: "app",
    installed: true,
    launchable: true,
    launch_target: "creator",
    type: "wasm",
    trust_state: "local-manifest-signature",
    signature_state: "manifest-signature-declared",
  },
  {
    name: "object-provider",
    title: "Object Provider",
    author: "Elastos",
    description: "Storage service for this Home.",
    category: "providers",
    role: "provider",
    installed: true,
    launchable: false,
    type: "native-provider",
    trust_state: "local-manifest-signature",
    signature_state: "manifest-signature-declared",
  },
  {
    name: "bad-icons",
    title: "Bad Icons",
    author: "Elastos",
    description: "App with invalid icon metadata.",
    category: "apps",
    role: "app",
    installed: false,
    launchable: true,
    launch_target: "bad-icons",
    type: "wasm",
    icon: [
      { size: 128, route: "/apps/not-allowed/icons/icon-128.png" },
      { size: "oops", route: "/apps/bad-icons/icons/icon-32.png" },
    ],
  },
  {
    name: "zip-viewer",
    title: "ZIP Viewer",
    author: "Elastos",
    description: "Open compatible files and content.",
    category: "viewers",
    role: "viewer",
    installed: false,
    launchable: false,
    type: "wasm",
    accepted_content: [{ name: "zip", title: "ZIP archives" }],
  },
  {
    name: "fixture-model",
    title: modelTitle,
    description: "Small model for quick answers.",
    role: "content",
    source: "signed-model-catalog",
    installed: false,
    launchable: false,
    cid: modelCid,
    publisher_did: "did:key:z6MkFixtureModelPublisher",
    content_size_bytes: 1_320_000_000,
    signature_state: "catalog-signature-verified",
    model_memory_fit: "fits",
    model_runtime: modelRuntime,
  },
];

const interfaceEntries = [
  {
    capsule: "people",
    interface: {
      methods: [
        {
          input_schema: { accepts: [] },
        },
      ],
    },
    bindings: [
      { method: "capsule.open", executable: true },
      { method: "people.refresh", executable: true },
    ],
  },
  {
    capsule: "documents",
    interface: {
      methods: [
        {
          input_schema: {
            accepts: [
              {
                extensions: [".md"],
              },
            ],
          },
        },
      ],
    },
    bindings: [
      { method: "capsule.open", executable: true },
      { method: "documents.share", executable: true },
    ],
  },
  {
    capsule: "zip-viewer",
    interface: {
      methods: [
        {
          input_schema: {
            accepts: [
              {
                extensions: [".zip"],
              },
            ],
          },
        },
      ],
    },
    bindings: [],
  },
  // The model controls bind Marketplace's own typed content methods.
  ...marketplaceManifest.interfaces.map((entry) => ({
    capsule: "marketplace",
    interface: entry,
    bindings: entry.methods.map((method) => ({ method: method.id, executable: true })),
  })),
];

function assert(condition, message, details = undefined) {
  if (!condition) {
    throw new Error(`${message}${details ? `\n${JSON.stringify(details, null, 2)}` : ""}`);
  }
}

function createBarrier() {
  let release = () => {};
  const promise = new Promise((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

async function readJsonBody(request) {
  const chunks = [];
  for await (const chunk of request) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const body = Buffer.concat(chunks).toString("utf8");
  return body ? JSON.parse(body) : null;
}

function json(response, value, status = 200, headers = {}) {
  const body = Buffer.from(JSON.stringify(value));
  response.writeHead(status, {
    "access-control-allow-origin": "null",
    "cache-control": "no-store",
    "content-length": body.length,
    "content-type": "application/json",
    ...headers,
  });
  response.end(body);
}

async function serveFile(response, pathname) {
  const relative = pathname === "/apps/marketplace/" ? "index.html" : pathname.slice("/apps/marketplace/".length);
  const path = join(browserRoot, relative);
  assert(path.startsWith(`${browserRoot}/`) || path === join(browserRoot, "index.html"), "invalid Marketplace asset path");
  const body = await readFile(path);
  const contentType = {
    ".css": "text/css",
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript",
    ".png": "image/png",
    ".woff2": "font/woff2",
  }[extname(path)] || "application/octet-stream";
  response.writeHead(200, {
    "access-control-allow-origin": "null",
    "content-length": body.length,
    "content-type": contentType,
  });
  response.end(body);
}

async function serveCapsuleIcon(response, pathname) {
  const match = pathname.match(/^\/apps\/([A-Za-z0-9_.-]+)\/icons\/(icon-(?:32|64|128|256)\.png)$/);
  assert(match, "invalid capsule icon path", { pathname });
  const path = join(repoRoot, "capsules", match[1], "browser", "icons", match[2]);
  const body = await readFile(path);
  response.writeHead(200, {
    "access-control-allow-origin": "null",
    "content-length": body.length,
    "content-type": "image/png",
  });
  response.end(body);
}

function buildShellDocument(appSrc, { creatorLaunch = false } = {}) {
  const initialListingNav = (() => {
    try {
      const listingUri = new URL(appSrc, "http://127.0.0.1").searchParams.get("listing_uri");
      return typeof listingUri === "string" && listingUri.trim().length > 0;
    } catch {
      return false;
    }
  })();
  const serializedAppSrc = JSON.stringify(appSrc);
  const creatorFrameHtml = creatorLaunch
    ? `<iframe id="creator" title="Creator" sandbox="allow-forms allow-modals allow-pointer-lock allow-scripts" srcdoc="<button id='view-in-marketplace'>View in Marketplace</button><script>document.getElementById('view-in-marketplace').addEventListener('click', () => parent.postMessage({ type: 'fixture:creator-open-marketplace' }, '*'));<\/script>" style="display:block;border:0;width:100%;height:100vh"></iframe>`
    : "";
  return `<!doctype html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="margin:0">
  <iframe id="app" title="Marketplace" sandbox="allow-forms allow-modals allow-pointer-lock allow-scripts" ${creatorLaunch ? "" : `src="${appSrc}"`} style="display:block;border:0;width:100%;height:100vh;${creatorLaunch ? "display:none" : ""}"></iframe>
  ${creatorFrameHtml}
  <script>
    const app = document.getElementById("app");
    const creator = document.getElementById("creator");
    const focusApp = () => {
      if (!app) return;
      try { app.focus({ preventScroll: true }); } catch { app.focus(); }
    };
    let shellVisible = true;
    let pendingListingFocus = ${initialListingNav ? "true" : "false"};
    window.addEventListener("message", (event) => {
      if (event.data?.type === "fixture:creator-open-marketplace" && creator && app) {
        creator.hidden = true;
        creator.style.display = "none";
        app.style.display = "block";
        app.src = ${serializedAppSrc};
        if (pendingListingFocus) {
          focusApp();
          app.addEventListener("load", () => {
            if (!pendingListingFocus) return;
            pendingListingFocus = false;
            focusApp();
          }, { once: true });
        }
        return;
      }
      if (event.data?.type !== "fixture:post-to-app") return;
      const payload = event.data.payload;
      if (payload?.type === "elastos:shell-layout" && typeof payload?.layout?.visible === "boolean") {
        shellVisible = payload.layout.visible;
        if (shellVisible && pendingListingFocus) {
          pendingListingFocus = false;
          focusApp();
        }
      } else if (
        payload?.type === "elastos.marketplace.navigate/v1"
        && typeof payload?.query?.listing_uri === "string"
        && payload.query.listing_uri.trim().length > 0
      ) {
        if (shellVisible) {
          pendingListingFocus = false;
          focusApp();
        } else {
          pendingListingFocus = true;
        }
      }
      app.contentWindow.postMessage(payload, "*");
    });
  <\/script>
</body>
</html>`;
}

function buildFixtureHtml(shellSrc) {
  return `<!doctype html>
<html>
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="margin:0">
  <iframe id="shell" title="Home shell" sandbox="allow-forms allow-modals allow-pointer-lock allow-scripts" src="${shellSrc}" style="display:block;border:0;width:100%;height:100vh"></iframe>
  <script>
    window.homeMessages = [];
    window.addEventListener("message", (event) => {
      window.homeMessages.push({ origin: event.origin, message: event.data });
    });
    window.postToMarketplace = (payload) => {
      document.getElementById("shell").contentWindow.postMessage({ type: "fixture:post-to-app", payload }, "*");
    };
    window.postToMarketplaceDirect = (payload) => {
      const shell = document.getElementById("shell");
      const child = shell.contentWindow?.frames?.[0];
      if (!child) {
        throw new Error("Marketplace child frame is not ready");
      }
      child.postMessage(payload, "*");
    };
  <\/script>
</body>
</html>`;
}

function startServer() {
  const requestLog = [];
  const notFoundPaths = [];
  const state = {
    [errorToken]: { catalogFailuresRemaining: 1 },
    [normalToken]: {
      catalogFailuresRemaining: 0,
      initialCatalogBarrier: createBarrier(),
      initialInterfacesBarrier: createBarrier(),
      initialMediaBarrier: createBarrier(),
      initialCatalogHeld: false,
      initialInterfacesHeld: false,
      initialMediaHeld: false,
      // A later catalog response the test holds to watch a view while it loads.
      heldCatalogBarrier: null,
      channelsNeedApproval: true,
      // Each seller's offer answers `terms_changed` exactly once (then
      // `complete`), so the sheet's own re-render -- never an automatic
      // retry -- is what the test can falsify. `marketSellerA` gets fresh,
      // still-live terms; `marketSellerB`'s offer is simply gone.
      buyOfferTermsChangedAnswers: new Map([
        [marketSellerA, marketOfferFixture({ seller: marketSellerA, price: "0x4c4b40", quantity: "0x2" })],
        [marketSellerB, null],
      ]),
      // The Explore-sourced listing's own seller never answers past `wait`,
      // so a buy started against it can be left running in the background
      // while the test proves another item's sheet is untouched by its polls.
      buyOfferWaitingSellers: new Set(["0x34daf3000000000000000000000000000000beef"]),
      slowBuyBarrier: createBarrier(),
      exploreListingBarrier: null,
      // Two assets nobody on this Home holds a listing for: the market has
      // them, and this Home can buy them and cannot open them.
      catalogItems: [
        {
          ledger: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
          tokenId: "0x1f",
          operative: "0x1aa4dd2cb9c9b784eaccedf5c679fd267cab1033",
          sellerAddress: "0x34daf3000000000000000000000000000000beef",
          contentAccessId: "0x27df70c564295e2fbc1967719ffdb12e",
          contentCid: "Qma6zsq5rQXK1dwtF6xvFSGNvVY8q5yGGUugH3bVTst5m8",
          metadataCid: mediaBareMetadataCid,
          displayName: "Someone Else's Film",
          contentCategory: "video",
          price: "250000",
          payToken: mediaPayToken,
          quantity: 12,
          opType: 1,
          views: 41,
          publishedAt: 1_789_500_000,
          // The index names the item and its asset but lists no live offer
          // for it, so a Buy click reads its listing first.
          item: {
            chain_namespace: "eip155:8453",
            network: "base",
            ledger: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
            token_id: "0x1f",
            kid: "0x27df70c564295e2fbc1967719ffdb12e",
          },
          assetUri: `elastos://${mediaBareMetadataCid}`,
          offers: [],
          cardAction: "buy",
        },
        {
          ledger: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
          tokenId: "0x20",
          sellerAddress: "0x34daf3000000000000000000000000000000beef",
          contentAccessId: "0x27df70c564295e2fbc1967719ffdb12f",
          metadataCid: mediaBareMetadataCid,
          displayName: "Someone Else's Paper",
          contentCategory: "document",
          price: "500000",
          payToken: mediaPayToken,
          quantity: 3,
          opType: 1,
          views: 2,
          publishedAt: 1_789_400_000,
          // Everything a Buy needs is in the row: its sheet opens without a
          // listing read.
          item: {
            chain_namespace: "eip155:8453",
            network: "base",
            ledger: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
            token_id: "0x20",
            kid: "0x27df70c564295e2fbc1967719ffdb12f",
          },
          assetUri: `elastos://${mediaBareMetadataCid}`,
          offers: [{
            seller: "0x34daf3000000000000000000000000000000beef",
            price: "0x7a120",
            payToken: mediaPayToken,
            quantity: "0x3",
          }],
          cardAction: "buy",
        },
      ],
      channels: [
        {
          address: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
          name: "Test CH-3.0-rc7",
          description: "Protected items",
          categories: ["music"],
          itemsCount: 40,
          imageCid: "QmYtisnG1wCaUCAGp3hi2xKKeaTzMFhvxyFf1crWaTyoRH",
          // Neither run nor subscribed to by this person: Subscribe, priced
          // at the cheapest plan (raw price compare; both USDC).
          state: "none",
          plans: [
            { planId: 2, label: "Yearly", price: "0x1c9c380", payToken: mediaPayToken, duration: { value: 1, unit: "year" } },
            { planId: 1, label: "Monthly", price: "0x2dc6c0", payToken: mediaPayToken, duration: { value: 1, unit: "month" } },
          ],
        },
        {
          address: "0x56d2d76a8e3a1c9551efe1201e15b517f77cb9b0",
          itemsCount: 0,
          state: "owned",
        },
        {
          address: "0x1234567890abcdef1234567890abcdef12345678",
          name: "Subscribed Channel",
          itemsCount: 3,
          state: "subscribed",
          plans: [
            { planId: 0, label: "Monthly", price: "0x2dc6c0", payToken: mediaPayToken, duration: { value: 1, unit: "month" } },
          ],
        },
      ],
      mediaListings: [
        mediaListing({
          mintId: mediaCreatorMint,
          displayName: "Creator Video",
          accessState: "creator",
          quantity: "0x2",
          price: "0x5",
        }),
        mediaListing({
          mintId: mediaPurchasedMint,
          displayName: "Owned Video",
          accessState: "purchased",
          quantity: "0x3",
          price: "0x6",
        }),
        mediaListing({
          mintId: mediaAvailableMint,
          displayName: "Store Video",
          accessState: "available",
          quantity: "0x4",
          // 123 base units at six decimals: a mantissa with more than one
          // digit, so that dropping digits to shorten it would be visible.
          price: "0x7b",
        }),
        // A shelf worth grouping. The song is the newest of all, so it also
        // proves the order inside a section is the item's own age and not the
        // order Runtime happened to list them in.
        {
          ...mediaListing({
            mintId: mediaSongMint,
            displayName: "A Song.mp3",
            accessState: "available",
            quantity: "0x1",
            price: "0x9",
            codecs: "mp4a.40.2",
          }),
          metadata_cid: mediaBareMetadataCid,
          // Priced in the chain's own coin, so the card wears its mark.
          pay_token: "0x0000000000000000000000000000000000000000",
          mime_type: "audio/mpeg",
          published_at: 1_789_000_000,
        },
        {
          ...mediaListing({
            mintId: mediaSoldOutMint,
            displayName: "Nothing Left.mp4",
            accessState: "available",
            quantity: "0x0",
            price: "0x186a0",
          }),
          // The oldest video, so the three a shelf shows are the ones the
          // purchase flows below drive. Its own state is checked with the
          // section opened.
          published_at: 1_600_000_000,
        },
        {
          ...mediaListing({
            mintId: mediaPaperMint,
            displayName: "A Paper.pdf",
            // Listed by this Home, so it carries the secondary actions a
            // document folds behind one control.
            accessState: "creator",
            quantity: "0x2",
            // 12345000. Shortening it would mean "12345K", which is longer
            // than it is short, so the card must show it in full.
            price: "0xbc5ea8",
            codecs: "",
          }),
          metadata_cid: mediaBareMetadataCid,
          content_kind: "object",
          mime_type: "application/pdf",
          published_at: 1_700_000_000,
        },
      ],
    },
    [mediaErrorToken]: { catalogFailuresRemaining: 0 },
    [mediaMalformedToken]: { catalogFailuresRemaining: 0 },
    [mediaEmptyToken]: { catalogFailuresRemaining: 0 },
    [marketRetryToken]: firstLoadScenario(1),
    [marketDownToken]: firstLoadScenario(Number.POSITIVE_INFINITY),
    [marketNavLibraryToken]: {
      catalogFailuresRemaining: 0,
      includeLibraryCapsule: true,
      channelsNeedApproval: false,
      channels: [
        {
          address: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
          name: "Test CH-3.0-rc7",
          description: "Public publisher channel",
          categories: ["audio"],
          itemsCount: 12,
          state: "none",
          plans: [
            { planId: 0, label: "Monthly", price: "0x2dc6c0", payToken: mediaPayToken, duration: { value: 1, unit: "month" } },
          ],
        },
        {
          address: "0x56d2d76a8e3a1c9551efe1201e15b517f77cb9b0",
          name: "Owned Channel",
          itemsCount: 1,
          state: "owned",
        },
        {
          address: "0x1234567890abcdef1234567890abcdef12345678",
          name: "Subscribed Channel",
          description: "Subscribed creator feed",
          categories: ["video"],
          itemsCount: 3,
          state: "subscribed",
          plans: [
            { planId: 0, label: "Monthly", price: "0x2dc6c0", payToken: mediaPayToken, duration: { value: 1, unit: "month" } },
          ],
        },
      ],
      mediaListings: [],
      catalogItems: [],
    },
    [marketNavNoSubToken]: {
      catalogFailuresRemaining: 0,
      includeLibraryCapsule: true,
      channelsNeedApproval: false,
      channels: [
        {
          address: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
          name: "Public Channel",
          itemsCount: 4,
          state: "none",
          plans: [],
        },
        {
          address: "0x56d2d76a8e3a1c9551efe1201e15b517f77cb9b0",
          name: "Owned Channel",
          itemsCount: 2,
          state: "owned",
        },
      ],
      mediaListings: [],
      catalogItems: [],
    },
    [marketSortPaginationToken]: {
      catalogFailuresRemaining: 0,
      catalogPageSize: 2,
      mediaListings: [],
      catalogItems: [
        ["0x11", "video", "3000000", 1790000800, "The Alpine Route", "Northlight Films", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbalp"],
        ["0x12", "video", "1500000", 1790000700, "Forms in Motion", "Studio Color", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbfrm"],
        ["0x13", "video", "1200000", 1790000600, "Second Light", "Mara Chen", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbsec"],
        ["0x14", "audio", "2000000", 1790000500, "Blue Hour", "Night Radio", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbblu"],
        ["0x15", "audio", "2250000", 1790000400, "Wavelength", "Night Radio", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbwav"],
        ["0x16", "document", "4000000", 1790000300, "Between Peaks", "Northlight Press", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbpek"],
        ["0x17", "document", "4500000", 1790000200, "Valley Atlas", "Northlight Press", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbatl"],
        ["0x18", "image", "1000000", 1790000100, "Strata", "Studio Color", "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbstr"],
      ].map(([tokenId, contentCategory, price, publishedAt, displayName, channelName, metadataCid]) => ({
        ledger: marketExploreLedger,
        tokenId,
        displayName,
        channelName,
        contentCategory,
        playbackCompatibility: "elastos",
        protectionTypes: ["cenc:elastos-pq-hybrid-threshold-v1"],
        price,
        payToken: mediaPayToken,
        quantity: 5,
        publishedAt,
        sellerAddress: "0x" + "1".repeat(40),
        metadataCid,
        item: { chain_namespace: "eip155:8453", network: "base", ledger: marketExploreLedger, token_id: tokenId },
        offers: [{ seller: "0x" + "1".repeat(40), price: "0x" + BigInt(price).toString(16), payToken: mediaPayToken, quantity: "0x5" }],
        cardAction: "buy",
      })),
    },
    [marketUnpricedToken]: {
      catalogFailuresRemaining: 0,
      mediaListings: [],
      catalogItems: [{
        ...firstLoadMarketItem,
        ledger: marketExploreLedger,
        tokenId: marketExploreTokenId,
        price: "",
      }],
    },
    [marketCardOpenToken]: {
      ...firstLoadScenario(0),
      firstMarketBarrier: null,
      // One item this person can open and one they can buy, both final as
      // the catalog sends them.
      catalogItems: [
        {
          ...firstLoadMarketItem,
          item: {
            chain_namespace: "eip155:8453",
            network: "base",
            ledger: firstLoadMarketItem.ledger,
            token_id: firstLoadMarketItem.tokenId,
            kid: marketListingKid,
          },
          assetUri: marketAssetLink,
          offers: [{ seller: firstLoadMarketItem.sellerAddress, price: "0x4c4b40", payToken: mediaPayToken, quantity: "0x2" }],
          cardAction: "open",
        },
        {
          ...firstLoadMarketItem,
          tokenId: "0x5",
          operative: marketListingOperative,
          displayName: "Market Buyable Film",
          item: {
            chain_namespace: "eip155:8453",
            network: "base",
            ledger: firstLoadMarketItem.ledger,
            token_id: "0x5",
          },
          assetUri: marketAssetLink,
          playbackCompatibility: "elastos",
          offers: [{ seller: firstLoadMarketItem.sellerAddress, price: "0x4c4b40", payToken: mediaPayToken, quantity: "0x2" }],
          cardAction: "buy",
        },
      ],
    },
    [marketFinalityToken]: {
      catalogFailuresRemaining: 0,
      mediaListings: [],
      catalogItems: [finalityFreshItem, finalityPressedItem],
      // `<ledger>|<token_id>` -> what Runtime answers for that item now:
      // `{readyAt}` while it waits, `{final: true}` once it is final.
      finality: new Map([
        [finalityKey(finalityFreshItem), { readyAt: finalityNowSecs + 180 }],
        [finalityKey(finalityPressedItem), { final: true }],
      ]),
    },
    [mediaPendingBuyToken]: {
      catalogFailuresRemaining: 0,
      mediaListings: [
        mediaListing({
          mintId: mediaAvailableMint,
          displayName: "Store Video",
          accessState: "available",
          quantity: "0x4",
          price: "0x8",
        }),
        {
          ...mediaListing({
            mintId: mediaImportedMint,
            displayName: "Half-bought Video",
            accessState: "available",
            quantity: "0x5",
            price: "0x9",
          }),
          purchase_in_flight: true,
        },
      ],
    },
  };
  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url, "http://localhost");
      if (request.method === "OPTIONS") {
        response.writeHead(204, {
          "access-control-allow-headers": "content-type,x-elastos-home-token,x-elastos-action-id",
          "access-control-allow-methods": "GET,POST,OPTIONS",
          "access-control-allow-origin": "null",
        }).end();
        return;
      }
      if (url.pathname === "/favicon.ico") {
        response.writeHead(204).end();
        return;
      }
      if (url.pathname === "/fixture-normal") {
        const topOrigin = `http://${request.headers.host}`;
        const appSrc = `/apps/marketplace/?home_origin=${encodeURIComponent(topOrigin)}#home_token=${encodeURIComponent(normalToken)}`;
        const shellSrc = `/fixture-shell?app_src=${encodeURIComponent(appSrc)}`;
        const body = Buffer.from(buildFixtureHtml(shellSrc));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname === "/fixture-error") {
        const topOrigin = `http://${request.headers.host}`;
        const appSrc = `/apps/marketplace/?home_origin=${encodeURIComponent(topOrigin)}#home_token=${encodeURIComponent(errorToken)}`;
        const shellSrc = `/fixture-shell?app_src=${encodeURIComponent(appSrc)}`;
        const body = Buffer.from(buildFixtureHtml(shellSrc));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname === "/fixture-media-error") {
        const topOrigin = `http://${request.headers.host}`;
        const appSrc = `/apps/marketplace/?home_origin=${encodeURIComponent(topOrigin)}#home_token=${encodeURIComponent(mediaErrorToken)}`;
        const shellSrc = `/fixture-shell?app_src=${encodeURIComponent(appSrc)}`;
        const body = Buffer.from(buildFixtureHtml(shellSrc));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname === "/fixture-media-pending-buy") {
        const topOrigin = `http://${request.headers.host}`;
        const appSrc = `/apps/marketplace/?home_origin=${encodeURIComponent(topOrigin)}#home_token=${encodeURIComponent(mediaPendingBuyToken)}`;
        const shellSrc = `/fixture-shell?app_src=${encodeURIComponent(appSrc)}`;
        const body = Buffer.from(buildFixtureHtml(shellSrc));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname === "/fixture-media-malformed") {
        const topOrigin = `http://${request.headers.host}`;
        const appSrc = `/apps/marketplace/?home_origin=${encodeURIComponent(topOrigin)}#home_token=${encodeURIComponent(mediaMalformedToken)}`;
        const shellSrc = `/fixture-shell?app_src=${encodeURIComponent(appSrc)}`;
        const body = Buffer.from(buildFixtureHtml(shellSrc));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname === "/fixture-media-empty") {
        const topOrigin = `http://${request.headers.host}`;
        const appSrc = `/apps/marketplace/?home_origin=${encodeURIComponent(topOrigin)}#home_token=${encodeURIComponent(mediaEmptyToken)}`;
        const shellSrc = `/fixture-shell?app_src=${encodeURIComponent(appSrc)}`;
        const body = Buffer.from(buildFixtureHtml(shellSrc));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname.startsWith("/fixture-token/")) {
        const topOrigin = `http://${request.headers.host}`;
        const fixtureToken = decodeURIComponent(url.pathname.slice("/fixture-token/".length));
        const query = new URLSearchParams({ home_origin: topOrigin });
        if (url.searchParams.has("listing_uri")) query.set("listing_uri", url.searchParams.get("listing_uri"));
        const appSrc = `/apps/marketplace/?${query}#home_token=${encodeURIComponent(fixtureToken)}`;
        const shellQuery = new URLSearchParams({ app_src: appSrc });
        if (url.searchParams.get("creator_launch") === "1") shellQuery.set("creator_launch", "1");
        const shellSrc = `/fixture-shell?${shellQuery}`;
        const body = Buffer.from(buildFixtureHtml(shellSrc));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname === "/fixture-shell") {
        const appSrc = url.searchParams.get("app_src") || "";
        const creatorLaunch = url.searchParams.get("creator_launch") === "1";
        const body = Buffer.from(buildShellDocument(appSrc, { creatorLaunch }));
        response.writeHead(200, { "content-length": body.length, "content-type": "text/html; charset=utf-8" });
        response.end(body);
        return;
      }
      if (url.pathname.startsWith("/apps/marketplace/")) {
        await serveFile(response, url.pathname);
        return;
      }
      if (url.pathname === "/apps/home/home-navigation-client.js") {
        const body = await readFile(homeNavigationClientPath);
        response.writeHead(200, {
          "access-control-allow-origin": "null",
          "content-length": body.length,
          "content-type": "text/javascript",
        });
        response.end(body);
        return;
      }
      if (/^\/apps\/[A-Za-z0-9_.-]+\/icons\/icon-(?:32|64|128|256)\.png$/.test(url.pathname)) {
        await serveCapsuleIcon(response, url.pathname);
        return;
      }
      if (url.pathname === "/api/capsules/catalog") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token });
        if (token === normalToken && !state[normalToken].initialCatalogHeld) {
          state[normalToken].initialCatalogHeld = true;
          await state[normalToken].initialCatalogBarrier.promise;
        }
        const heldCatalog = state[token]?.heldCatalogBarrier;
        if (heldCatalog) {
          state[token].heldCatalogBarrier = null;
          await heldCatalog.promise;
        }
        if (state[token]?.catalogFailuresRemaining > 0) {
          state[token].catalogFailuresRemaining -= 1;
          json(response, { message: "provider launch failed" }, 500);
          return;
        }
        const capsules = state[token]?.includeLibraryCapsule
          ? [
            ...catalogCapsules,
            {
              name: "library",
              title: "Library",
              author: "Elastos",
              description: "Browse local files, folders, and published content.",
              category: "apps",
              role: "app",
              installed: true,
              launchable: true,
              launch_target: "library",
              type: "wasm",
              trust_state: "local-manifest-signature",
              signature_state: "manifest-signature-declared",
            },
          ]
          : state[token]?.homeContent
            ? [...catalogCapsules, {
              name: "puzzle", title: "Puzzle", category: "content", role: "content",
              installed: true, launchable: true, launch_target: "puzzle",
            }]
            : catalogCapsules;
        json(response, { schema: "elastos.capsules.catalog/v1", capsules, model_catalog_state: "verified", policy: { protected_content: true } });
        return;
      }
      // The market, as Runtime hands it over: the index's dialect already
      // converted, and each item joined against what this Home holds.
      if (url.pathname === "/api/apps/marketplace/items") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token });
        const scenario = state[token] || {};
        // The first read of a fresh page is held so the loading state can be
        // seen, then answered the way an installed Runtime answers a market
        // it timed out on: 200, `unavailable`, and no items.
        if (scenario.firstMarketBarrier && !scenario.firstMarketHeld) {
          scenario.firstMarketHeld = true;
          await scenario.firstMarketBarrier.promise;
        }
        if (scenario.marketFailuresRemaining > 0) {
          scenario.marketFailuresRemaining -= 1;
          json(response, {
            asOf: 1_790_000_000,
            unavailable: true,
            needsApproval: false,
            items: [],
            note: "market directory request failed: error sending request",
            finalityLagSecs: RUNTIME_FINALITY_LAG_SECS,
          });
          return;
        }
        if (scenario.catalogUnavailable) {
          json(response, {
            asOf: 1_790_000_000,
            unavailable: true,
            needsApproval: false,
            items: [],
            note: "market directory returned 502: bad gateway",
            finalityLagSecs: RUNTIME_FINALITY_LAG_SECS,
          });
          return;
        }
        if (scenario.catalogNeedsApproval) {
          json(response, {
            asOf: 1_790_000_000,
            unavailable: true,
            needsApproval: true,
            items: [],
            finalityLagSecs: RUNTIME_FINALITY_LAG_SECS,
          });
          return;
        }
        // The index filters a kind by its own buckets, as Runtime asks it to,
        // and sorts/pages across everything it holds.
        const kindBuckets = {
          videos: ["video"], musics: ["audio"], documents: ["document", "text", "comic"],
          images: ["image"], other: ["3d-model"],
        }[url.searchParams.get("kind") || "all"];
        const sort = url.searchParams.get("sort") || "newest";
        const offset = Math.max(0, Number.parseInt(url.searchParams.get("offset") || "0", 10) || 0);
        if (scenario.holdOffsetOnce && offset === scenario.holdOffsetOnce.offset) {
          const hold = scenario.holdOffsetOnce;
          scenario.holdOffsetOnce = null;
          hold.onArrived?.();
          await hold.gate;
        }
        if (Number.isInteger(scenario.catalogPageDelayMs) && scenario.catalogPageDelayMs > 0 && offset > 0) {
          await new Promise((resolveWait) => setTimeout(resolveWait, scenario.catalogPageDelayMs));
        }
        const filteredMarketItems = (scenario.catalogItems || [])
          .filter((item) => !kindBuckets || kindBuckets.includes(String(item.contentCategory || "")));
        const sortedMarketItems = [...filteredMarketItems].sort((a, b) => {
          if (sort === "price-asc" || sort === "price-desc") {
            const diff = BigInt(a.price || "0") - BigInt(b.price || "0");
            const dir = sort === "price-desc" ? -1 : 1;
            return diff === 0n ? 0 : (diff < 0n ? -1 : 1) * dir;
          }
          return (Number(b.publishedAt) || 0) - (Number(a.publishedAt) || 0);
        });
        const pageSize = Number.isInteger(scenario.catalogPageSize) && scenario.catalogPageSize > 0
          ? scenario.catalogPageSize
          : sortedMarketItems.length;
        const pagedItems = sortedMarketItems.slice(offset, offset + pageSize);
        const nextOffset = offset + pagedItems.length < sortedMarketItems.length
          ? offset + pagedItems.length
          : null;
        json(response, {
          asOf: 1_790_000_000,
          unavailable: false,
          needsApproval: false,
          items: pagedItems,
          total: sortedMarketItems.length,
          offset,
          nextOffset,
          finalityLagSecs: RUNTIME_FINALITY_LAG_SECS,
        });
        return;
      }
      // The Runtime-built `ListingObject` (task-9-brief, task-10-brief): any
      // common identifier -- a `token_uri`, or a chain `item` -- converges on
      // one listing. `legacy_listing: true` is a link Runtime still answers
      // through the old `import_runtime_custody` path, unchanged.
      if (url.pathname === "/api/apps/marketplace/listing") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        const start = (body && body.start) || {};
        const refreshed = state[token]?.refreshedListing;
        if (refreshed && (start.token_uri === refreshed.asset.uri
            || (start.item?.ledger === refreshed.item.ledger && start.item?.token_id === refreshed.item.token_id))) {
          json(response, refreshed);
          return;
        }
        if (start.token_uri === importedListingUri) {
          json(response, { legacy_listing: true });
          return;
        }
        if (start.token_uri === marketAssetLink) {
          json(response, marketListingFixture());
          return;
        }
        if (start.token_uri === marketForeignAssetLink) {
          json(response, marketForeignListingFixture());
          return;
        }
        if (start.item && start.item.ledger === marketExploreLedger && start.item.token_id === marketExploreTokenId) {
          const scenario = state[token] || {};
          // Held once, so the test can see the card say it is working while
          // the listing is read.
          if (scenario.exploreListingBarrier && !scenario.exploreListingHeld) {
            scenario.exploreListingHeld = true;
            await scenario.exploreListingBarrier.promise;
          }
          // Runtime answers from the chain: once the market row says this
          // Home bought the film, so does its listing.
          json(response, {
            ...marketExploreListingFixture(),
            access_state: scenario.catalogItems?.[0]?.cardAction === "open" ? "purchased" : "available",
          });
          return;
        }
        // An item Base has not finalized yet answers `pending_finality` and
        // its estimate, until the scenario says it is final.
        const finality = (state[token] || {}).finality;
        const finalityItem = start.item && finality?.get(`${start.item.ledger}|${start.item.token_id}`);
        if (finalityItem) {
          if (finalityItem.barrier) {
            await finalityItem.barrier.promise;
          }
          if (finalityItem.final) {
            json(response, marketListingFixture({
              item: {
                chain_namespace: "eip155:8453",
                network: "base",
                ledger: start.item.ledger,
                token_id: start.item.token_id,
                operative: marketListingOperative,
              },
              source: { start: "item", read_at_block: "0x2c" },
            }));
            return;
          }
          json(response, { code: "pending_finality", ready_at: finalityItem.readyAt }, 409);
          return;
        }
        // Explore's second item, once bought: an item minted elsewhere, whose
        // key custody this Home does not share, so no copy of it can exist
        // here.
        if (start.item && start.item.ledger === marketExploreLedger && start.item.token_id === marketExplorePaperTokenId) {
          json(response, marketExplorePaperListingFixture());
          return;
        }
        if (start.item?.ledger === firstLoadMarketItem.ledger && start.item.token_id === "0x2a") {
          // A valid listing for a different item must leave the buyer on Open link.
          json(response, marketListingFixture());
          return;
        }
        if (start.item?.ledger === firstLoadMarketItem.ledger
            && start.item?.token_id === firstLoadMarketItem.tokenId) {
          const listing = marketListingFixture();
          const item = { ...listing.item, ledger: firstLoadMarketItem.ledger, token_id: firstLoadMarketItem.tokenId };
          json(response, {
            ...listing,
            item,
            source: { ...listing.source, start: "item" },
          });
          return;
        }
        // The local shelf also asks for account access, keyed by the same
        // ledger and token as its stored listing.
        const local = state[token]?.mediaListings?.find((listing) =>
          listing.ledger === start.item?.ledger && listing.token_id === start.item?.token_id);
        if (local) {
          const listing = marketListingFixture();
          json(response, {
            ...listing,
            item: { ...listing.item, ledger: local.ledger, token_id: local.token_id },
            access_state: local.access_state,
            source: { ...listing.source, start: "item" },
          });
          return;
        }
        // The page normalizes `ipfs://<cid>/<file>` to `elastos://<cid>` before
        // it asks, so only the canonical `elastos://` folder form is answered here.
        if (start.token_uri === `elastos://${marketAssetLinkCid}`) {
          json(response, marketListingFixture());
          return;
        }
        const refusals = new Map([
          [marketMismatchLink, [409, "asset_mismatch"]],
          [marketUnavailableLink, [503, "unavailable"]],
          [marketInvalidStartLink, [400, "invalid_start"]],
        ]);
        if (refusals.has(start.token_uri)) {
          const [status, code] = refusals.get(start.token_uri);
          json(response, { code }, status);
          return;
        }
        const listings = new Map([
          [marketScenarioLink, marketScenarioListingFixture],
          [marketNullRaceLink, marketNullRaceListingFixture],
          [marketGoneRecordedLink, marketGoneRecordedListingFixture],
          [marketUnknownLink, marketUnknownListingFixture],
          [marketUnresolvedLink, () => marketItemFixtureListing(marketUnresolvedLink, "7", "0x41", "Unresolved Film", [marketOfferFixture()], { custody_route: "unresolved" })],
          [marketPurchasedLink, () => marketHeldListingFixture(marketPurchasedLink, "e", "purchased")],
          [marketCreatorLink, () => marketHeldListingFixture(marketCreatorLink, "f", "creator")],
        ]);
        if (listings.has(start.token_uri)) {
          json(response, listings.get(start.token_uri)());
          return;
        }
        json(response, { code: "unbound" }, 404);
        return;
      }
      // `subscribe_plan`: the Subscribe sheet's payment. Runtime pays the
      // plan and answers once the chain reports the subscription.
      if (url.pathname === "/api/provider/object/subscribe_plan") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        json(response, {
          status: "ok",
          data: {
            schema: "elastos.marketplace.subscribe-complete/v1",
            channel: body?.channel,
            plan_id: body?.plan_id,
          },
        });
        return;
      }
      // `buy_offer`: the market-item op behind the offer sheet's own Buy.
      // A waiting seller never resolves. A seller in
      // `buyOfferTermsChangedAnswers` answers `terms_changed` exactly once
      // (with its own mapped `current`, possibly `null`), then `complete`,
      // mirroring how `/api/provider/object/buy` resolves on its second ask.
      if (url.pathname === "/api/provider/object/buy_offer") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        const scenario = state[token] || {};
        const seller = String(body?.seller || "");
        if (scenario.expiredHandoffSeller === seller) {
          json(response, buyOfferRefusal("library_error", {
            message: expiredHandoffMessage,
            buy_progress: {
              schema: "elastos.protected-content.buy-progress/v1",
              stage: "external_wallet_result",
              resumable: true,
              awaits_person: false,
            },
          }));
          return;
        }
        if (scenario.buyOfferWaitingSellers?.has(seller)) {
          json(response, {
            status: "error",
            code: "library_error",
            message: "Runtime custody purchase is pending exact Wallet or Chain settlement",
            buy_progress: {
              schema: "elastos.protected-content.buy-progress/v1",
              stage: "chain_settlement",
              resumable: true,
              awaits_person: false,
              connector_id: "",
            },
          });
          return;
        }
        const bare = new Map([
          [marketSellerOwn, "own_offer"],
          [marketSellerOwned, "already_owned"],
          [marketSellerMismatch, "asset_mismatch"],
        ]);
        if (bare.has(seller)) {
          json(response, buyOfferRefusal(bare.get(seller)));
          return;
        }
        // Runtime could not reach the market or the chain: the envelope
        // `provider_error_from` builds from `purchase_unavailable!` (R48).
        if (seller === marketSellerUnreachable) {
          json(response, buyOfferRefusal("library_error", {
            message: "Runtime custody purchase is unavailable",
            detail: "gateway_marketplace_buy.rs:488: HTTP 429 Too Many Requests",
          }));
          return;
        }
        if (seller === marketSellerDeclined && scenario.fundsRefusal) {
          json(response, buyOfferRefusal(scenario.fundsRefusal));
          return;
        }
        if (seller === marketSellerDeclined) {
          json(response, buyOfferRefusal("library_error", {
            buy_progress: {
              schema: "elastos.protected-content.buy-progress/v1",
              stage: "declined",
              resumable: false,
              awaits_person: false,
              connector_id: "",
            },
          }));
          return;
        }
        // Held until the test releases it, then `terms_changed` to $8 once.
        if (seller === marketSellerSlow && !scenario.slowBuyAnswered) {
          scenario.slowBuyAnswered = true;
          await scenario.slowBuyBarrier.promise;
          json(response, buyOfferRefusal("terms_changed", {
            current: marketOfferFixture({ seller: marketSellerSlow, price: "0x7a1200" }),
          }));
          return;
        }
        // A purchase is already recorded for `marketSellerRecorded` at $4:
        // any other seller, or that seller at any other price, is answered
        // `attempt_in_progress` naming the recorded offer.
        if (seller === marketSellerRace
          || seller === marketSellerGoneOther
          || (seller === marketSellerRecorded && body?.agreed?.price !== marketRecordedOffer.price)) {
          if (scenario.recordedBarrier) await scenario.recordedBarrier.promise;
          json(response, buyOfferRefusal("attempt_in_progress", { current: marketRecordedOffer }));
          return;
        }
        if (seller === marketSellerNullRace || seller === marketSellerNullOther) {
          json(response, buyOfferRefusal("attempt_in_progress", { current: null }));
          return;
        }
        const already = (scenario.buyOfferAnsweredSellers ||= new Set());
        if (scenario.buyOfferTermsChangedAnswers?.has(seller) && !already.has(seller)) {
          already.add(seller);
          json(response, {
            status: "error",
            code: "terms_changed",
            current: scenario.buyOfferTermsChangedAnswers.get(seller),
          });
          return;
        }
        json(response, {
          status: "ok",
          data: {
            schema: "elastos.marketplace.buy-offer-complete/v1",
            item: {
              chain_namespace: body?.item?.chain_namespace,
              network: body?.item?.network,
              ledger: body?.item?.ledger,
              token_id: body?.item?.token_id,
              operative: marketListingOperative,
              // R46: a listing sent without a kid completes with a null one.
              kid: body?.asset_uri === marketUnknownLink ? null : body?.item?.kid || marketListingKid,
            },
            asset_uri: body?.asset_uri,
            // How far adoption got decides what the page may promise.
            adoption: body?.asset_uri === marketForeignAssetLink
              ? "foreign"
              : seller === marketSellerRecorded ? "pending" : "adopted",
          },
        });
        return;
      }
      if (url.pathname === "/api/protected-content/default-pool/status") {
        json(response, { configured: true, state: "ready", can_connect_default: false });
        return;
      }
      if (url.pathname === "/api/apps/marketplace/pay-tokens") {
        requestLog.push({ path: url.pathname });
        json(response, {
          payTokens: [
            { symbol: "USDC", address: mediaPayToken, decimals: 6 },
            { symbol: "ETH", address: "0x0000000000000000000000000000000000000000", decimals: 18 },
          ],
        });
        return;
      }
      if (url.pathname === "/api/apps/marketplace/resale/terms") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token, method: request.method });
        json(response, {
          schema: "elastos.marketplace.resale-terms/v1",
          status: "ready",
          op_type: 1,
          resellable: false,
          access_balance: "0x1",
          pay_tokens: [
            { address: mediaPayToken, symbol: "USDC", decimals: 6 },
            { address: "0x0000000000000000000000000000000000000000", symbol: "ETH", decimals: 18 },
          ],
          pending_attempt: null,
        });
        return;
      }
      if (url.pathname === "/api/apps/marketplace/earnings") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token, method: request.method });
        json(response, {
          schema: "elastos.marketplace.earnings/v1",
          status: "ready",
          network: "base-mainnet",
          chain_namespace: "eip155:8453",
          account: "0x1111111111111111111111111111111111111111",
          pay_tokens: [
            { address: mediaPayToken, symbol: "USDC", decimals: 6 },
            { address: "0x0000000000000000000000000000000000000000", symbol: "ETH", decimals: 18 },
          ],
          totals: [],
          positions: [],
          pending_attempts: [],
        });
        return;
      }
      if (url.pathname === "/api/apps/marketplace/channels") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token });
        const scenario = state[token] || {};
        // The answer this surface must tell apart: an unapproved read, an
        // index that could not be reached, and a market with channels in it.
        if (scenario.channelsNeedApproval) {
          json(response, {
            asOf: 1_790_000_000,
            stale: false,
            unavailable: true,
            needsApproval: true,
            channels: [],
            note: "external market directory HTTP source is not approved",
          });
          return;
        }
        json(response, {
          asOf: 1_790_000_000,
          stale: false,
          unavailable: false,
          needsApproval: false,
          channels: scenario.channels || [],
        });
        return;
      }
      // Shops reads each channel's state from `/channels` alone. This route
      // is a tripwire: the run asserts the page never asks it.
      if (url.pathname === "/api/apps/marketplace/channel-access") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token, method: request.method });
        json(response, { code: "not_found" }, 404);
        return;
      }
      // An ordinary Home refuses raw CID reads; its apps read the content
      // store at `/content` with their Home token.
      if (url.pathname.startsWith("/ipfs/")) {
        requestLog.push({ path: url.pathname });
        response.writeHead(404, { "access-control-allow-origin": "null", "content-length": 0 });
        response.end();
        return;
      }
      // The published metadata document, which the shelf reads a title and a
      // cover from, served from this Home's content store.
      if (url.pathname.endsWith("/metadata.json")) {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token });
        // The listing reaches this Home before its metadata is available.
        if (token === normalToken && url.pathname === importedMetadataPath && !state[token].importedMetadataReady) {
          json(response, {}, 404);
          return;
        }
        // Both paths to a purchase can show an optional public clip.
        if (token && [marketAssetLinkCid, importedPreviewCid].some((cid) =>
          url.pathname === `/content/${cid}/metadata.json`)) {
          json(response, {
            media: { previewURL: "self://preview.mp4", previewDuration: 5, mimeType: "video/mp4" },
          });
          return;
        }
        // Other direct links in this fixture carry no preview.
        if (token && [marketForeignAssetLink, marketScenarioLink, marketOtherAssetLink, marketNullRaceLink,
          marketGoneRecordedLink, marketUnknownLink, marketUnresolvedLink, marketPurchasedLink,
          marketCreatorLink].some((link) => url.pathname === `/content/${link.slice("elastos://".length)}/metadata.json`)) {
          json(response, { media: {} });
          return;
        }
        if (token === marketSortPaginationToken) {
          const item = (state[token]?.catalogItems || []).find((entry) =>
            entry.metadataCid && url.pathname === `/content/${entry.metadataCid}/metadata.json`);
          if (item) {
            if (state[token].holdMetaTokenOnce && state[token].holdMetaTokenOnce.tokenId === item.tokenId) {
              const hold = state[token].holdMetaTokenOnce;
              state[token].holdMetaTokenOnce = null;
              await hold.gate;
            }
            // Delay metadata so requestListingMetadata() redraws after Load more restores focus.
            await new Promise((resolveWait) => setTimeout(resolveWait, 50));
            const overrideName = state[token].metaNameOverride?.[item.tokenId];
            json(response, { name: overrideName || item.displayName });
            return;
          }
        }
        if (!token || !url.pathname.startsWith(`/content/${mediaMetadataCid}/`)) {
          response.writeHead(404, {
            "access-control-allow-origin": "null",
            "cache-control": "no-store",
            "content-length": 0,
          });
          response.end();
          return;
        }
        json(response, {
          schema: "elacity.asset/v1",
          name: "Big Buck Bunny",
          description: "A rabbit, at some length.",
          image: `ipfs://${mediaCoverCid}`,
        });
        return;
      }
      if (url.pathname === `/content/${marketAssetLinkCid}/preview.mp4`) {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token });
        // A malformed response must leave the offer sheet usable.
        json(response, {});
        return;
      }
      if (url.pathname.startsWith("/content/")) {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token });
        if (!token) {
          response.writeHead(404, { "access-control-allow-origin": "null", "content-length": 0 });
          response.end();
          return;
        }
        // A 1x1 PNG, served the way this Home serves any CID.
        const png = Buffer.from(
          "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
          "base64",
        );
        response.writeHead(200, {
          "access-control-allow-origin": "null",
          "cache-control": "private, max-age=300",
          "content-length": png.length,
          "content-type": "image/png",
          "x-content-type-options": "nosniff",
        });
        response.end(png);
        return;
      }
      if (url.pathname === "/api/capsules/interfaces") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        requestLog.push({ path: url.pathname, token });
        if (token === normalToken && !state[normalToken].initialInterfacesHeld) {
          state[normalToken].initialInterfacesHeld = true;
          await state[normalToken].initialInterfacesBarrier.promise;
        }
        json(response, { interfaces: interfaceEntries });
        return;
      }
      // The detail polls this while a download runs; it reports the same bytes.
      if (url.pathname === "/api/capsules/interfaces/invoke") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        // A poll in flight when the detail closes still gets its operation back.
        if (body?.method === "content.status") {
          json(response, {
            schema: "elastos.capsules.invoke-result/v1",
            status: "ok",
            capsule: body.capsule,
            interface: body.interface,
            method: body.method,
            request_id: body.request_id,
            output: { kept: modelRuntime.kept, dispatch_ready: modelRuntime.dispatch_ready,
              dispatch_unavailable_reason: modelRuntime.dispatch_unavailable_reason, offer_id: modelRuntime.offer_id, ...modelDownload },
          });
          return;
        }
      }
      // A contact's Services offer: Services is hidden, so Marketplace must not show it.
      if (url.pathname === "/api/apps/services/summary") {
        json(response, {
          remote_offers: [],
          available_remote_offers: [{ service_kind: "remote_model", offer_id: contactOfferId, display_name: "Contact AI", status: "requestable" }],
        });
        return;
      }
      if (url.pathname === "/api/provider/model/offers_list") {
        json(response, {
          status: "ok",
          data: {
            remote_services: [],
            offers: [{
              id: sharedOfferId, title: "Shared writing model", operation: "text.generate",
              input_modalities: ["text/plain"], output_modalities: ["text/plain"],
              remote_service: { grant_id: "grant-one", display_name: "Owner Home", expires_at: 4_000_000_000 },
              hosted: { backend_provider_label: "Venice", requested_selector: "writing-model", payer: "this Home" },
              policy: { concurrency_limit: 1, input_bytes_limit: 4096, runtime_ms_limit: 30000 },
            }],
          },
        });
        return;
      }
      if (url.pathname === "/api/provider/object/list_runtime_custody") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        if (token === normalToken && !state[normalToken].initialMediaHeld) {
          state[normalToken].initialMediaHeld = true;
          await state[normalToken].initialMediaBarrier.promise;
        }
        if (token === mediaErrorToken) {
          json(response, { message: "runtime service unavailable" }, 500);
          return;
        }
        if (token === mediaMalformedToken) {
          json(response, {
            status: "ok",
            data: mediaListResponse([
              {
                ...mediaListing({
                  mintId: mediaCreatorMint,
                  displayName: "Broken Video",
                  accessState: "creator",
                  quantity: "0x1",
                  price: "0x2",
                }),
                access_state: "unknown",
              },
            ]),
          });
          return;
        }
        if (token === mediaEmptyToken) {
          json(response, { status: "ok", data: mediaListResponse([]) });
          return;
        }
        json(response, { status: "ok", data: mediaListResponse(state[token]?.mediaListings || []) });
        return;
      }
      if (url.pathname === "/api/provider/object/download_owned_copy") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        // A refusal exactly as Runtime words it: a sentence for nobody, and
        // the `code` the page decides on.
        const refusal = state[token]?.downloadRefusal;
        if (refusal) {
          json(response, {
            status: "error",
            code: refusal,
            message: refusal === "no_access"
              ? "Runtime custody download is denied without an owned copy"
              : "Runtime custody download is unavailable",
          });
          return;
        }
        json(response, {
          status: "ok",
          data: {
            schema: "elastos.library.runtime-custody-download/v1",
            // A market item's copy is named by its item; Runtime answers
            // with the mint adoption gave it.
            mint_id: body?.mint_id || "9".repeat(64),
            capsule_uri: "localhost://Users/test/Pictures/Owned Video.ddrm",
            acquisition: "bought",
          },
        });
        return;
      }
      if (url.pathname === "/api/provider/object/import_runtime_custody") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        if (token === normalToken && body?.listing_uri === importedListingUri) {
          state[normalToken].mediaListings = [
            ...state[normalToken].mediaListings,
            {
              ...mediaListing({
                mintId: mediaImportedMint,
                displayName: "Imported Video",
                accessState: "available",
                quantity: "0x9",
                price: "0xa",
              }),
              metadata_cid: importedPreviewCid,
              // An item that just arrived is the newest thing on the shelf,
              // which is also where a person looks for it.
              published_at: 1_800_000_000,
            },
          ];
          json(response, {
            status: "ok",
            data: {
              schema: "elastos.library.runtime-custody-import/v1",
              listing_uri: importedListingUri,
              mint_id: mediaImportedMint,
              status: "verified",
            },
          });
          return;
        }
        json(response, { message: "runtime import unavailable" }, 500);
        return;
      }
      if (url.pathname === "/api/provider/object/buy") {
        const token = String(request.headers["x-elastos-home-token"] || "");
        const body = await readJsonBody(request);
        requestLog.push({ path: url.pathname, token, method: request.method, body });
        if (token === mediaPendingBuyToken) {
          if (state[token].missingReceipt) {
            json(response, { status: "ok", data: {} });
            return;
          }
          json(response, {
            status: "error",
            code: "library_error",
            message: "Runtime custody purchase is pending exact Wallet or Chain settlement",
            buy_progress: state[token].buyProgress || {
              schema: "elastos.protected-content.buy-progress/v1",
              stage: "purchase_approval",
              resumable: true,
              awaits_person: true,
              external_signer: true,
              connector_id: "wallet-metamask",
            },
          });
          return;
        }
        if (token === normalToken && body?.mint_id === mediaAvailableMint) {
          state[normalToken].mediaListings = state[normalToken].mediaListings.map((listing) =>
            listing.mint_id === mediaAvailableMint
              ? { ...listing, access_state: "purchased" }
              : listing,
          );
          const identity = { mint_id: mediaAvailableMint, content_id: "content:" + "d".repeat(64),
            cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi" };
          json(response, { status: "ok", data: {
            schema: "elastos.library.runtime-custody-purchase/v1", ...identity,
            availability: { schema: "elastos.library.runtime-custody-availability/v1", status: "buyer_owned", ...identity },
          } });
          return;
        }
        json(response, { message: "runtime purchase unavailable" }, 500);
        return;
      }
      notFoundPaths.push(url.pathname);
      response.writeHead(404).end("not found");
    } catch (error) {
      response.writeHead(500, { "content-type": "text/plain; charset=utf-8" });
      response.end(error.stack || String(error));
    }
  });
  return { notFoundPaths, requestLog, server, state };
}

async function waitForMarketplaceFrame(page) {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    const frame = page.frames().find((entry) => entry.url().includes("/apps/marketplace/"));
    if (frame) {
      return frame;
    }
    await page.waitForTimeout(100);
  }
  throw new Error(`Marketplace iframe did not appear\n${JSON.stringify(page.frames().map((entry) => entry.url()), null, 2)}`);
}

async function readHomeMessages(page) {
  return page.evaluate(() =>
    window.homeMessages.map((entry) => ({
      origin: entry.origin,
      type: entry.message?.type || "",
      target: entry.message?.target || "",
      query: entry.message?.query || null,
      menus: entry.message?.menus || null,
      homeToken: entry.message?.homeToken || "",
      keys: Object.keys(entry.message || {}).sort(),
    })),
  );
}

const PHONE_SCREENSHOT = "/tmp/marketplace-phone-390x844.png";
const PHONE_DRAWER_SCREENSHOT = "/tmp/marketplace-phone-drawer-390x844.png";
const PHONE_TOUCH_TARGET_PX = 44;
const MODELS_SCREENSHOT = "/tmp/marketplace-models-1280x900.png";
const MODEL_DETAIL_SCREENSHOT = "/tmp/marketplace-model-detail-1280x900.png";
const MODELS_PHONE_SCREENSHOT = "/tmp/marketplace-models-phone-390x844.png";
const MODEL_DETAIL_PHONE_SCREENSHOT = "/tmp/marketplace-model-detail-phone-390x844.png";
// Longer than the detail modal's 0.16 s fade, so screenshots show it settled.
const MODAL_FADE_MS = 250;
async function waitForFrameWidth(frame, expectedWidth) {
  await frame.waitForFunction((width) => window.innerWidth === width, expectedWidth);
}

async function waitForToastText(frame, text) {
  await frame.waitForFunction(
    (expected) => document.querySelector(".toast")?.textContent === expected,
    text,
  );
}

async function waitForRequestCount(requestLog, token, path, count) {
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline) {
    const current = requestLog.filter((entry) => entry.token === token && entry.path === path).length;
    if (current >= count) {
      return;
    }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, 10));
  }
  const current = requestLog.filter((entry) => entry.token === token && entry.path === path).length;
  throw new Error(`Timed out waiting for ${path}`, { cause: { token, path, expected: count, current } });
}

async function assertNoHorizontalOverflow(frame, label) {
  const overflow = await frame.evaluate(() => ({
    doc: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    main: (() => {
      const node = document.getElementById("store-main");
      return node ? node.scrollWidth - node.clientWidth : 0;
    })(),
    shell: (() => {
      const node = document.querySelector(".store-shell");
      return node ? node.scrollWidth - node.clientWidth : 0;
    })(),
  }));
  assert(overflow.doc <= 1, `${label}: document overflowed horizontally`, overflow);
  assert(overflow.main <= 1, `${label}: main overflowed horizontally`, overflow);
  assert(overflow.shell <= 1, `${label}: shell overflowed horizontally`, overflow);
}

// Box facts that make two items look the same; runs in the page.
function readBoxStyle(node) {
  const style = getComputedStyle(node);
  return {
    display: style.display,
    firstTrack: style.gridTemplateColumns.split(" ")[0],
    minHeight: style.minHeight,
    padding: style.padding,
    border: style.borderBottom,
    radius: style.borderRadius,
    background: style.backgroundColor,
    color: style.color,
    font: `${style.fontSize} ${style.fontWeight}`,
  };
}

async function lastOpenTarget(page) {
  return (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target").at(-1);
}

// Element structure of a store row, in the page: the same element, icon slot,
// text block and an optional action button for every kind of item.
function storeRowShape(node) {
  return {
    row: `${node.tagName}.${node.classList.contains("store-row")}`,
    children: [...node.children].map((child) => child.classList.contains("app-icon") ? `icon.${child.classList.contains("store-row-icon")}` : child.tagName === "BUTTON" ? null : child.className).filter(Boolean),
    text: [...node.querySelector(".store-row-text").children].map((child) => child.className),
    actionSlot: [...node.querySelectorAll(":scope > button")].every((child) => child.className === "store-pill"),
  };
}

// Section structure of the open detail, in the page: header, the body's
// sections in order (Works with is optional) and the footer.
function detailShape() {
  const content = document.querySelector("#detail-content");
  const classes = (nodes) => [...nodes].map((node) => node.classList.contains("app-icon") ? "icon" : `${node.tagName.toLowerCase()}.${node.className}`);
  return {
    header: classes(content.querySelector(".modal-header").children),
    title: classes(content.querySelectorAll(".modal-title-section > :not(.modal-version)")),
    sections: [...content.querySelector(".modal-body").children]
      .filter((section) => section.querySelector(".modal-section-title")?.textContent.trim() !== "Works with")
      .map((section) => `${section.tagName.toLowerCase()}.${section.className}:${section.querySelector(".modal-section-title")?.textContent.trim()}:${classes([...section.children].slice(1)).join("+")}`),
    footer: classes(content.querySelector(".modal-footer").children),
    actions: classes(content.querySelectorAll(".modal-footer-actions button")).map((name) => name.replace(/^button\.modal-btn (secondary|primary).*$/, "button.modal-btn $1")),
  };
}

// Models are ordinary Marketplace items: store rows, the app detail modal and
// its footer actions, with size and device fit in the row's facts line.
async function assertModelsLayout(page, frame, { appPrimaryStyle, appRowStyle, requestLog, state }) {
  await frame.locator('#category-list [data-destination="apps"]').click();
  const appRow = frame.locator('.store-row[data-app="documents"]').first();
  await appRow.waitFor();
  const appRowShape = await appRow.evaluate(storeRowShape);
  await appRow.click();
  await frame.locator("#detail-modal.active").waitFor();
  const appDetailShape = await frame.evaluate(detailShape);
  await page.keyboard.press("Escape");
  await frame.locator("#detail-modal:not(.active)").waitFor({ state: "attached" });
  await frame.locator('#category-list [data-destination="models"]').click();
  const modelRow = frame.locator(`.store-row[data-app="model:${modelCid}"]`);
  await modelRow.waitFor();
  const heads = await frame.locator("#store-sections .store-section-head, #store-sections [data-action=\"refresh-shared-models\"]").count();
  assert(heads === 0, "Models must list one row set like every category, with no group headings or Refresh", { heads });
  await frame.locator('.store-row[data-action="shared-detail"]').waitFor();
  const ownComponents = await frame.locator(
    ".shared-model-card, .store-models-settings, .shared-model-facts, #store-sections .store-section > p:not(.store-inline-note)",
  ).count();
  assert(ownComponents === 0, "Models must not use their own cards, settings bar or intro copy", { ownComponents });
  const rows = await frame.locator("#store-sections .store-row").evaluateAll((nodes) => nodes.map((node) => ({
    title: node.querySelector(".store-row-title")?.textContent.trim() || "",
    sub: node.querySelector(".store-row-sub")?.textContent.trim() || "",
    pill: node.querySelector(".store-pill")?.textContent.trim() || "",
    icon: Boolean(node.querySelector(".store-row-icon")),
  })));
  assert(
    JSON.stringify(rows) === JSON.stringify([
      { title: modelTitle, sub: "1.32 GB · Fits this device", pill: "", icon: true },
      { title: "Shared writing model", sub: "Shared by Owner Home", pill: "Open", icon: true },
    ]),
    "Model rows must carry a title, one facts line and at most one row action",
    rows,
  );
  // A model row is the app row: same element, icon slot, text block and action slot.
  for (const row of await frame.locator("#store-sections .store-row").all()) {
    const shape = await row.evaluate(storeRowShape);
    assert(JSON.stringify(shape) === JSON.stringify(appRowShape), "Model rows must share the app row structure", { shape, appRowShape });
  }
  const modelRowStyle = await modelRow.evaluate(readBoxStyle);
  assert(JSON.stringify(modelRowStyle) === JSON.stringify(appRowStyle), "Model rows must use the app row layout", { modelRowStyle, appRowStyle });
  await assertNoHorizontalOverflow(frame, "Marketplace Models");
  await page.screenshot({ path: MODELS_SCREENSHOT });

  // A screen reader can skip a region that enters the page with text in it. Only
  // the first model detail shows this, because the modal keeps the region after a
  // detail closes, so hold this detail's catalog read and watch it without data.
  const detailCatalog = createBarrier();
  state[normalToken].heldCatalogBarrier = detailCatalog;
  const catalogReadsBeforeDetail = requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/capsules/catalog").length;
  await modelRow.focus();
  await modelRow.press("Enter");
  await frame.locator("#detail-modal.active").waitFor();
  await waitForRequestCount(requestLog, normalToken, "/api/capsules/catalog", catalogReadsBeforeDetail + 1);
  const openingAnnouncement = await frame.evaluate(() => {
    const regions = [...document.querySelectorAll(".transfer-announcement")];
    return {
      count: regions.length,
      inDialog: regions.filter((node) => document.querySelector("#detail-modal").contains(node)).length,
      text: regions[0]?.textContent ?? null,
    };
  });
  assert(
    JSON.stringify(openingAnnouncement) === JSON.stringify({ count: 1, inDialog: 1, text: "" }),
    "A model detail must open one empty live region in the dialog before its first download text",
    openingAnnouncement,
  );
  detailCatalog.release();
  const get = frame.locator('.modal-footer-actions [data-model-control="use"]');
  await get.waitFor();
  await frame.getByRole("group", { name: "Model status" }).waitFor();
  const loadedAnnouncement = await frame.evaluate(() => document.querySelector(".transfer-announcement")?.textContent);
  assert(loadedAnnouncement === "", "A loaded model detail with no download must keep its live region empty", { loadedAnnouncement });
  const detail = await frame.evaluate(() => ({
    developer: document.querySelector(".modal-developer")?.textContent.trim(),
    status: [...document.querySelectorAll("[data-model-management] li:not([hidden])")].map((node) => node.textContent.trim()),
    actions: [...document.querySelectorAll(".modal-body .modal-section:nth-child(3) li")].map((node) => node.textContent.trim()),
    footer: [...document.querySelectorAll("#detail-content .modal-footer-actions button")].map((node) => node.textContent.trim()),
    chip: document.querySelector(".modal-footer .trust-chip")?.textContent.trim(),
  }));
  assert(
    JSON.stringify(detail) === JSON.stringify({
      developer: "Verified publisher",
      status: ["Not on this device yet", "Download size: 1.32 GB", "Fits this device's memory. It needs some free memory to reply."],
      actions: ["Get and keep on this device", "Open in Assistant", "Remove in System → Models"],
      footer: ["Close", "Get"],
      chip: "Catalog signature verified",
    }),
    "The model detail must use the app detail layout with Get next to Close",
    detail,
  );
  const modelDetailShape = await frame.evaluate(detailShape);
  assert(JSON.stringify(modelDetailShape) === JSON.stringify(appDetailShape), "A model detail must share the app detail structure", { modelDetailShape, appDetailShape });
  const getStyle = await get.evaluate(readBoxStyle);
  assert(JSON.stringify(getStyle) === JSON.stringify(appPrimaryStyle), "Get must look like an app's Open button", { getStyle, appPrimaryStyle });
  await page.waitForTimeout(MODAL_FADE_MS);
  await page.screenshot({ path: MODEL_DETAIL_SCREENSHOT });
  let summaryFocused = false;
  for (let step = 0; step < 8 && !summaryFocused; step += 1) {
    await page.keyboard.press("Tab");
    summaryFocused = await frame.evaluate(() => document.activeElement?.matches(".technical-details > summary") === true);
  }
  assert(summaryFocused, "Tab must reach Technical details in the model detail");
  await page.keyboard.press("Tab");
  const closedDetailsNext = await frame.evaluate(() => document.activeElement?.textContent.trim());
  assert(closedDetailsNext === "Close", "Tab must skip the contents of closed Technical details", { closedDetailsNext });
  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Enter");
  const technical = await frame.locator(".technical-details li").allInnerTexts();
  assert(technical.some((line) => line.trim() === "Publisher: did:key:z6MkFixtureModelPublisher"), "Technical details must name the publisher", technical);
  await page.keyboard.press("Escape");
  const restoredFocus = await frame.evaluate(() => document.activeElement?.getAttribute("data-app") || "");
  assert(restoredFocus === `model:${modelCid}`, "Closing the model detail must return focus to its row", { restoredFocus });

  modelRuntime.preparation = modelDownload;
  await modelRow.press("Enter");
  await frame.locator("#detail-modal.active").waitFor();
  await frame.locator("[data-model-management] progress").waitFor();
  const announcement = await frame.evaluate(() => {
    const regions = [...document.querySelectorAll(".transfer-announcement")];
    return {
      count: regions.length,
      inDialog: regions.filter((node) => document.querySelector("#detail-modal").contains(node)).length,
      inSections: regions.filter((node) => document.querySelector("#detail-content").contains(node)).length,
      role: regions[0]?.getAttribute("role"),
      live: regions[0]?.getAttribute("aria-live"),
      text: regions[0]?.textContent.trim(),
    };
  });
  assert(
    JSON.stringify(announcement) === JSON.stringify({
      count: 1, inDialog: 1, inSections: 0, role: "status", live: "polite", text: "Model download: 0.53 GB of 1.32 GB, 40%.",
    }),
    "A running model download must announce politely from one live region outside the detail sections",
    announcement,
  );
  const downloadDetailShape = await frame.evaluate(detailShape);
  assert(JSON.stringify(downloadDetailShape) === JSON.stringify(appDetailShape),
    "A downloading model detail must share the app detail structure", { downloadDetailShape, appDetailShape });
  await page.keyboard.press("Escape");
  await frame.locator("#detail-modal:not(.active)").waitFor({ state: "attached" });
  modelRuntime.preparation = null;
  const closedAnnouncement = await frame.evaluate(() => document.querySelector(".transfer-announcement")?.textContent.trim());
  assert(closedAnnouncement === "", "Closing the detail must leave the live region empty", { closedAnnouncement });

  await frame.locator('.store-row[data-action="shared-detail"]').click();
  await frame.locator("#detail-modal.active").waitFor();
  const shared = await frame.evaluate(() => ({
    developer: document.querySelector(".modal-developer")?.textContent.trim(),
    footer: [...document.querySelectorAll("#detail-content .modal-footer-actions button")].map((node) => node.textContent.trim()),
  }));
  assert(
    JSON.stringify(shared) === JSON.stringify({ developer: "Shared by Owner Home", footer: ["Close", "Open in Assistant"] }),
    "A shared model must open the same detail with Open in Assistant next to Close",
    shared,
  );
  const sharedDetailShape = await frame.evaluate(detailShape);
  assert(JSON.stringify(sharedDetailShape) === JSON.stringify(appDetailShape), "A shared model detail must share the app detail structure", { sharedDetailShape, appDetailShape });
  await frame.locator('#detail-content [data-action="use-shared-model"]').click();
  const sharedOpen = await lastOpenTarget(page);
  assert(
    sharedOpen?.target === "assistant" && JSON.stringify(sharedOpen.query) === JSON.stringify({ offer_id: sharedOfferId }),
    "Open in Assistant must hand the exact shared offer to Home",
    sharedOpen,
  );
  const sharedDetailOpen = await frame.locator("#detail-modal").evaluate((node) => node.classList.contains("active"));
  assert(!sharedDetailOpen, "Opening a shared model must close its detail");
}

async function assertModelsPhone(page, frame) {
  await frame.locator("[data-el-drawer-toggle]").first().click();
  await page.waitForTimeout(DRAWER_SETTLE_MS);
  await frame.locator('#category-list [data-destination="models"]').click();
  await page.waitForTimeout(DRAWER_SETTLE_MS);
  const modelRow = frame.locator(`.store-row[data-app="model:${modelCid}"]`);
  await modelRow.waitFor();
  await frame.locator('.store-row[data-action="shared-detail"]').waitFor();
  await assertNoHorizontalOverflow(frame, "phone Marketplace Models");
  const pills = await frame.locator("#store-sections .store-pill").evaluateAll((nodes) =>
    nodes.map((node) => ({ label: node.textContent.trim(), height: Math.round(node.getBoundingClientRect().height) })));
  assert(
    pills.length === 1 && pills.every((pill) => pill.height >= PHONE_TOUCH_TARGET_PX),
    "phone model row actions must be 44 px targets",
    pills,
  );
  await page.screenshot({ path: MODELS_PHONE_SCREENSHOT });
  await modelRow.click();
  await frame.locator('.modal-footer-actions [data-model-control="use"]').waitFor();
  const detailTargets = await frame.locator("#detail-content button, #detail-content .technical-details > summary").evaluateAll((nodes) => nodes.filter((node) => node.checkVisibility()).map((node) => {
    const box = node.getBoundingClientRect();
    return { label: node.textContent.trim() || node.getAttribute("aria-label"), width: box.width, height: box.height };
  }));
  assert(detailTargets.every((target) => target.width >= PHONE_TOUCH_TARGET_PX && target.height >= PHONE_TOUCH_TARGET_PX),
    "phone model detail controls must be 44 px targets", detailTargets);
  const detailFits = await frame.locator("#detail-content").evaluate((node) => node.scrollWidth <= node.clientWidth + 1);
  assert(detailFits, "phone model detail must not overflow sideways");
  const titleClearance = await frame.evaluate(() => ({
    title: document.querySelector(".modal-title").getBoundingClientRect().toJSON(),
    close: document.querySelector(".modal-close").getBoundingClientRect().toJSON(),
  }));
  assert(titleClearance.title.right <= titleClearance.close.left
    || titleClearance.title.bottom <= titleClearance.close.top
    || titleClearance.title.top >= titleClearance.close.bottom,
  "phone detail Close must leave the long model title clear", titleClearance);
  await page.waitForTimeout(MODAL_FADE_MS);
  await page.screenshot({ path: MODEL_DETAIL_PHONE_SCREENSHOT });
  await page.keyboard.press("Escape");
}

// Buy and Open wait for Base to finalize a new item: disabled, with an
// honest estimate, re-read at `ready_at` and then each minute while the card
// is on screen, and enabled by the first read that succeeds. Its own page,
// on a held clock, so nothing here moves the main page's counts.
async function runFinalityScenario(browser, port, state, requestLog, notFoundPaths) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const notFoundBefore = notFoundPaths.length;
  const pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(error?.stack || String(error)));
  const scenario = state[marketFinalityToken];
  const listingReads = (item) => requestLog.filter((entry) =>
    entry.token === marketFinalityToken
      && entry.path === "/api/apps/marketplace/listing"
      && entry.body?.start?.item?.token_id === item.tokenId).length;
  const card = (frame, item) => frame.locator(`[data-id="${item.ledger}:${item.tokenId}"]`);
  const cardState = (frame, item) => card(frame, item).evaluate((node) => {
    const control = node.querySelector(".card-actions > button");
    return {
      label: control?.textContent?.trim() || "",
      disabled: control?.disabled === true || control?.getAttribute("aria-disabled") === "true",
      action: control?.dataset.action || "",
      note: node.querySelector(".card-progress")?.textContent?.trim() || "",
      title: node.querySelector("h3, .card-title")?.textContent || "",
      injected: node.querySelectorAll('img[src="x"]').length + (window.__finalityInjected ? 1 : 0),
    };
  });
  try {
    await page.clock.install({ time: finalityNowSecs * 1000 });
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketFinalityToken)}`);
    const frame = await waitForMarketplaceFrame(page);
    await frame.locator('[data-destination="media"]').waitFor({ state: "visible" });
    await frame.locator('[data-destination="media"]').click();
    await card(frame, finalityFreshItem).waitFor();

    // Catalog-first: a card is final as the catalog sends it. A recent item
    // shows Buy at once, with no estimate, and nothing is read for it.
    await page.clock.fastForward(60_000);
    const before = await cardState(frame, finalityFreshItem);
    assert(
      before.label === "Buy" && !before.disabled && before.action === "buy-listing" && before.note === ""
        && listingReads(finalityFreshItem) === 0 && listingReads(finalityPressedItem) === 0,
      "A recently published card offers Buy at once and reads nothing before a click",
      { before, reads: [listingReads(finalityFreshItem), listingReads(finalityPressedItem)] },
    );
    assert(
      before.injected === 0 && before.title.includes('<img src="x"'),
      "A card shows the minter's title as text",
      before,
    );

    // A press Runtime answers `pending_finality`: the person reads why and
    // how long it usually takes; no sheet opens and the card keeps Buy, so
    // the next click asks again.
    await card(frame, finalityFreshItem).locator('.card-actions > [data-action="buy-listing"]').click();
    await waitForToastText(frame, "Confirming on Base · ready in about 2 min");
    await frame.waitForFunction(
      (id) => document.querySelector(`[data-id="${id}"] .card-actions > [data-action="buy-listing"]`)?.getAttribute("aria-busy") === null,
      `${finalityFreshItem.ledger}:${finalityFreshItem.tokenId}`,
    );
    const pressed = await cardState(frame, finalityFreshItem);
    assert(
      pressed.label === "Buy" && !pressed.disabled && pressed.note === "" && listingReads(finalityFreshItem) === 1
        && (await frame.locator("#detail-modal.active").count()) === 0,
      "A pending answer opens no sheet and leaves Buy ready for the next click",
      pressed,
    );

    // Time passing reads nothing: there is no finality watch any more.
    await page.clock.fastForward(15 * 60_000);
    assert(listingReads(finalityFreshItem) === 1, "No card is re-read without a click");

    // Final now: the next click reads once and opens the offer sheet.
    scenario.finality.set(finalityKey(finalityFreshItem), { final: true });
    await card(frame, finalityFreshItem).locator('.card-actions > [data-action="buy-listing"]').click();
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(listingReads(finalityFreshItem) === 2, "The next click asks again, once");
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();

    // The other item was final all along: its Buy reads once and opens.
    await card(frame, finalityPressedItem).locator('.card-actions > [data-action="buy-listing"]').click();
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(listingReads(finalityPressedItem) === 1, "A final item's Buy reads its listing once");
    assert(pageErrors.length === 0, "The finality scenario saw page errors", pageErrors);
    assert(
      notFoundPaths.length === notFoundBefore,
      "The finality scenario hit unexpected fixture paths",
      notFoundPaths.slice(notFoundBefore),
    );
  } finally {
    await page.close();
  }
}

// A catalog row with no live offer and no claim: Buy is the card's control,
// and the click reads the listing (the old "View offers" / "Buy unavailable"
// pair is gone).
async function runUnpricedOffersScenario(browser, port) {
  const page = await browser.newPage();
  const pending = createBarrier();
  let reads = 0;
  try {
    await page.route("**/api/apps/marketplace/listing", async (route) => {
      reads += 1;
      if (reads === 1) {
        await pending.promise;
        return route.fulfill({ status: 503, json: { code: "unavailable" } });
      }
      return route.continue();
    });
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${marketUnpricedToken}`);
    const frame = await waitForMarketplaceFrame(page);
    await frame.locator('[data-destination="media"]').click();
    const card = frame.locator(`[data-id="${marketExploreLedger}:${marketExploreTokenId}"]`);
    const buy = card.locator('.card-actions > [data-action="buy-listing"]');
    await buy.waitFor();
    assert(await buy.isEnabled() && reads === 0
      && (await card.getByRole("button", { name: "View offers", exact: true }).count()) === 0
      && (await card.getByRole("button", { name: "Buy unavailable", exact: true }).count()) === 0,
    "A row with no offer still shows one enabled Buy, and nothing is read before a click", reads);
    await buy.click();
    await frame.waitForFunction(
      (id) => document.querySelector(`[data-id="${id}"] .card-actions > [data-action="buy-listing"]`)?.getAttribute("aria-busy") === "true",
      `${marketExploreLedger}:${marketExploreTokenId}`,
    );
    await buy.press("Enter");
    await frame.locator("#search-input").fill(firstLoadMarketItem.displayName);
    assert(await buy.getAttribute("aria-busy") === "true" && await buy.getAttribute("aria-disabled") === "true",
      "A repainted Buy must keep its pending listing read");
    pending.release();
    await waitForToastText(frame, "The market couldn’t be reached. Try again.");
    await frame.waitForFunction(
      (id) => document.querySelector(`[data-id="${id}"] .card-actions > [data-action="buy-listing"]`)?.getAttribute("aria-busy") === null,
      `${marketExploreLedger}:${marketExploreTokenId}`,
    );
    assert(reads === 1 && await buy.isEnabled(),
      "A failed read must restore Buy after exactly one request", reads);
    await buy.click();
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(reads === 2, "The next Buy must read once and open the sheet", reads);
  } finally {
    pending.release();
    await page.close();
  }
}

// Catalog-first cards: Open or Buy comes straight from the catalog's
// `cardAction`, with no access read, no "Checking…" and no retry. The menu
// follows what the person holds; Open builds a copy by the item's claim.
async function runCatalogCardScenario(browser, port, state, requestLog) {
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  try {
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${marketCardOpenToken}`);
    const frame = await waitForMarketplaceFrame(page);
    await frame.locator('[data-destination="media"]').waitFor({ state: "visible" });
    await frame.locator('[data-destination="media"]').click();
    const openCard = frame.locator(`[data-id="${firstLoadMarketItemId}"]`);
    const buyCard = frame.locator(`[data-id="${firstLoadMarketItem.ledger}:0x5"]`);
    await openCard.locator('.card-actions > [data-action="open-catalog-item"]').waitFor();
    await buyCard.locator('.card-actions > [data-action="buy-listing"]').waitFor();
    const listingReads = () => requestLog.filter((entry) =>
      entry.token === marketCardOpenToken && entry.path === "/api/apps/marketplace/listing").length;
    const cardFacts = (card) => card.evaluate((node) => ({
      text: node.textContent || "",
      controls: [...node.querySelectorAll(".card-actions > button")].map((button) => button.textContent.trim()),
      accessKeys: node.querySelectorAll("[data-access-key]").length,
      menu: [...node.querySelectorAll('[role="menuitem"]')].map((item) => ({
        text: item.textContent.trim(),
        action: item.dataset.action || "",
        disabled: item.getAttribute("aria-disabled") === "true",
        title: item.getAttribute("title") || "",
      })),
    }));
    const owned = await cardFacts(openCard);
    const buyable = await cardFacts(buyCard);
    for (const facts of [owned, buyable]) {
      assert(
        !/Checking…|Try again|Purchased|\bView\b|\bGet\b|Details/.test(facts.text) && facts.accessKeys === 0,
        "A catalog card shows no waiting, retry, view, Get, Details or Purchased state",
        facts,
      );
    }
    assert(listingReads() === 0, "No listing is read to draw a card", listingReads());
    assert(/You have access|In your library/.test(owned.text),
      "An item this person can open says they have access", owned);
    assert(
      JSON.stringify(owned.menu.map((item) => item.text)) === JSON.stringify(["Open", "Download", "List"])
        && owned.menu[2].action === "list-catalog-item" && !owned.menu[2].disabled
        && owned.menu[1].action === "download-catalog-copy" && !owned.menu[1].disabled,
      "An owned card's menu offers Open, Download and List",
      owned,
    );
    assert(
      JSON.stringify(buyable.menu.map((item) => item.text)) === JSON.stringify(["Buy"]),
      "A card this person does not own offers only Buy in its menu",
      buyable,
    );

    // Buy with everything in the row opens the sheet with no listing read.
    await buyCard.locator('.card-actions > [data-action="buy-listing"]').click();
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(listingReads() === 0, "A row with its claim and offers opens its sheet without a read", listingReads());
    const catalogFirstBuySheet = await frame.locator("#detail-modal").evaluate((node) => ({
      statusText: node.querySelector(".offer-sheet-status")?.textContent || "",
      buyButtons: [...node.querySelectorAll('[data-action="buy-offer"]')].map((button) => ({
        disabled: Boolean(button.disabled),
        ariaDisabled: button.getAttribute("aria-disabled"),
      })),
      connectPoolCount: node.querySelectorAll('[data-action="connect-default-pool"]').length,
    }));
    assert(
      catalogFirstBuySheet.statusText.includes(
        "This item's hosting pool availability has not been checked yet. ElastOS will verify it before payment.",
      )
        && catalogFirstBuySheet.buyButtons.length > 0
        && catalogFirstBuySheet.buyButtons.every((button) => !button.disabled && button.ariaDisabled !== "true")
        && catalogFirstBuySheet.connectPoolCount === 0
        && listingReads() === 0,
      "Catalog-first Buy sheet must warn about unchecked hosting pool availability without blocking Buy, showing Connect pool, or reading /listing",
      catalogFirstBuySheet,
    );
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();

    // Open builds a copy by the item's own claim and opens it in its viewer.
    const downloads = () => requestLog.filter((entry) =>
      entry.token === marketCardOpenToken && entry.path === "/api/provider/object/download_owned_copy");
    const opensBefore = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target").length;
    await openCard.locator('.card-actions > [data-action="open-catalog-item"]').click();
    await waitForRequestCount(requestLog, marketCardOpenToken, "/api/provider/object/download_owned_copy", 1);
    assert(
      JSON.stringify(downloads()[0].body) === JSON.stringify({
        item: {
          chain_namespace: "eip155:8453",
          network: "base",
          ledger: firstLoadMarketItem.ledger,
          token_id: firstLoadMarketItem.tokenId,
          kid: marketListingKid,
        },
      }) && listingReads() === 0,
      "Open names the catalog's own claim and reads no listing",
      downloads()[0],
    );
    await page.waitForFunction(
      (count) => window.homeMessages.filter((entry) => entry.message?.type === "home:open-target").length > count,
      opensBefore,
    );
    const opened = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target");
    assert(opened.length === opensBefore + 1, "Open opens the built copy through Home once", opened.at(-1));

    // This Home holds a copy now: Download is disabled in the menu.
    await frame.waitForFunction(
      (id) => document.querySelector(`[data-id="${id}"] [role="menuitem"][title="Already in this Home"]`) !== null,
      firstLoadMarketItemId,
    );
    const held = await cardFacts(openCard);
    assert(
      held.menu[1].text === "Download" && held.menu[1].disabled && held.menu[1].action === "",
      "Download is disabled once a copy is in this Home",
      held,
    );
  } finally {
    await page.close();
  }
}

async function runCreatorNavigationScenario(browser, port, state, requestLog) {
  const token = "marketplace-creator-navigation-token";
  const creator = (index) => ({
    ...mediaListing({
      mintId: String(index).repeat(64),
      displayName: `Film ${index}.mp4`,
      accessState: "creator",
      quantity: "0x1",
      price: "0x2",
    }),
    listing_uri: `elastos://Qm${String(index).repeat(44)}`,
    published_at: 1_756_293_600 + index,
  });
  // The target is older than the first row of cards. A bought copy also
  // has a local row, but only the creator should land in My listings.
  const cold = creator(1);
  const warm = creator(2);
  const bought = { ...creator(3), access_state: "purchased", listing_uri: marketAssetLink };
  const mediaListings = [creator(7), creator(6), creator(5), creator(4), bought, cold];
  state[token] = { mediaListings };
  const count = (path) => requestLog.filter((request) => request.token === token && request.path === path).length;
  const reads = () => count("/api/provider/object/list_runtime_custody");
  const page = await browser.newPage({ viewport: { width: 900, height: 640 } });
  try {
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${token}?listing_uri=${encodeURIComponent(cold.listing_uri)}&creator_launch=1`);
    await page.frameLocator("#shell").frameLocator("#creator").locator("#view-in-marketplace").click();
    const frame = await waitForMarketplaceFrame(page);
    const post = (...messages) => page.evaluate((batch) => batch.forEach(window.postToMarketplace), messages);
    const layout = (visible) => ({ type: "elastos:shell-layout", layout: { visible } });
    const navigate = (item, homeToken = token) => ({
      type: "elastos.marketplace.navigate/v1", homeToken, query: { listing_uri: item.listing_uri },
    });
    const card = (item) => frame.locator(`.card[data-mint="${item.mint_id}"]`);
    const checkSelection = async (item) => {
      await frame.locator('[data-media-tab="mine"][aria-selected="true"]').waitFor({ timeout: 5000 });
      // The metadata response repaints the cards. The target stays selected.
      await card(item).getByText("Big Buck Bunny").waitFor({ timeout: 5000 });
      await card(item).locator('.card-actions [data-action="open-media"]:focus').waitFor({ timeout: 5000 });
      assert(await card(item).evaluate((element) => {
        const rect = element.getBoundingClientRect();
        return rect.top < innerHeight && rect.bottom > 0;
      }), "View in Marketplace must scroll to the listing it opens");
    };
    await checkSelection(cold);
    assert(reads() === 1, "A cold open must use the initial local list");
    await frame.locator("#search-input").fill("unrelated search");
    mediaListings.push(warm);
    await page.evaluate((message) => window.postToMarketplaceDirect(message), navigate(bought));
    const ipfsLink = warm.listing_uri.replace("elastos://", "ipfs://");
    await post(navigate(bought, "wrong-token"), layout(false), navigate({ listing_uri: ipfsLink }), layout(true));
    await checkSelection(warm);
    assert(await frame.locator("#search-input").inputValue() === "", "A Home link clears the old search");
    assert(reads() === 2, "Restoring and navigating to a new listing must share one local read", reads());

    // An ordinary restore, with no navigation, picks up new publications.
    const next = creator(8);
    mediaListings.push(next);
    await post(layout(false), layout(true));
    await card(next).waitFor({ timeout: 5000 });
    await post(layout(true));
    await card(next).getByText("Big Buck Bunny").waitFor({ timeout: 5000 });
    assert(
      reads() === 3 && !count("/api/apps/marketplace/items")
        && !count("/api/apps/marketplace/listing") && !count("/api/provider/object/import_runtime_custody"),
      "My listings reads this Home once per return and skips lookup and import for a creator’s own link",
      requestLog.filter((request) => request.token === token).map((request) => request.path),
    );

    await post(navigate(bought));
    await frame.locator("#detail-modal.active .offer-list").waitFor({ timeout: 5000 });
    assert(count("/api/apps/marketplace/listing") === 1 && reads() === 4,
      "A buyer link still opens the offer sheet after one local check");
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();
    await post(navigate({ listing_uri: marketForeignAssetLink }));
    await frame.locator("#detail-modal.active .offer-list").waitFor({ timeout: 5000 });
    assert(count("/api/apps/marketplace/listing") === 2 && reads() === 5,
      "A link outside the local list still opens the offer sheet");
  } finally {
    await page.close();
  }
}

async function runUnknownCompatibilityScenario(browser, port, state, requestLog) {
  const token = "marketplace-unknown-compatibility-token";
  const baseListing = marketListingFixture();
  state[token] = {
    catalogFailuresRemaining: 0,
    mediaListings: [],
    refreshedListing: {
      ...baseListing,
      item: {
        ...baseListing.item,
        ledger: firstLoadMarketItem.ledger,
        token_id: "0x6",
      },
      source: { start: "item", read_at_block: "0x2c" },
    },
    catalogItems: [
      {
        ...firstLoadMarketItem,
        tokenId: "0x6",
        displayName: "Market Unknown Film",
        playbackCompatibility: "unknown",
        item: {
          chain_namespace: "eip155:8453",
          network: "base",
          ledger: firstLoadMarketItem.ledger,
          token_id: "0x6",
        },
        assetUri: marketAssetLink,
        offers: [{ seller: firstLoadMarketItem.sellerAddress, price: "0x4c4b40", payToken: mediaPayToken, quantity: "0x2" }],
        cardAction: "buy",
      },
    ],
  };
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  try {
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${token}`);
    const frame = await waitForMarketplaceFrame(page);
    await frame.locator('[data-destination="media"]').waitFor({ state: "visible" });
    await frame.locator('[data-destination="media"]').click();
    const buyCard = frame.locator(`[data-id="${firstLoadMarketItem.ledger}:0x6"]`);
    await buyCard.locator('.card-actions > [data-action="buy-listing"]').waitFor();
    const listingReads = () => requestLog.filter((entry) =>
      entry.token === token && entry.path === "/api/apps/marketplace/listing").length;
    assert(listingReads() === 0, "Unknown-compatibility card must not read /listing before click");
    await buyCard.locator('.card-actions > [data-action="buy-listing"]').click();
    await frame.locator("#detail-modal.active").waitFor();
    assert(
      listingReads() === 1,
      "Clicking Buy on an unknown-compatibility catalog row must verify /api/apps/marketplace/listing first",
      listingReads(),
    );
  } finally {
    await page.close();
  }
}

async function runCatalogApprovalInboxScenario(browser, port) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();
  try {
    let reads = 0;
    await context.route("**/api/apps/marketplace/items?*", (route) => {
      reads += 1;
      return route.fulfill({
        contentType: "application/json",
        body: JSON.stringify({
          asOf: 1_790_000_000, unavailable: true, needsApproval: true, hasWalletAccount: true,
          items: [], total: null, nextOffset: null, truncated: false,
          note: "approval required", finalityLagSecs: 0,
        }),
      });
    });
    await page.goto(`http://127.0.0.1:${port}/fixture-media-empty`);
    const frame = await waitForMarketplaceFrame(page);
    await frame.locator('[data-destination="media"]').click();
    await frame.locator(".store-catalog-approval").waitFor({ timeout: 15000 });
    const text = (await frame.locator("#store-sections").innerText()).replace(/\s+/g, " ");
    assert(reads > 0, "Catalog approval scenario must read the catalog");
    assert(text.includes("listings from other Homes") && text.includes("“Marketplace requests the channel list”"),
      "The Feed should name the exact Inbox request that enables discovery", text);
    assert(!/No items in the catalog yet/i.test(text),
      "Feed must not claim the catalog is empty while approval is pending", text);
    const before = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target").length;
    await frame.locator('.store-catalog-approval [data-action="open-inbox"]').click();
    await page.waitForFunction(
      (count) => window.homeMessages.filter((entry) => entry.message?.type === "home:open-target").length > count,
      before,
      { timeout: 5000 },
    );
    const open = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target").at(-1);
    assert(
      open && open.target === "inbox" && open.query?.notification_id === "external-http-request:marketplace-directory",
      "Catalog approval Open Inbox must target external-http-request:marketplace-directory",
      open,
    );
  } finally {
    await context.close();
  }
}

async function runUnsellableCatalogCardScenario(browser, port) {
  for (const [label, answer, toast, expectNotForSale] of [
    ["unbound", { status: 404, json: { code: "unbound" } }, "This isn’t an item this market can sell.", true],
    ["unavailable", { status: 503, json: { code: "unavailable" } }, "The market couldn’t be reached. Try again.", false],
  ]) {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const page = await context.newPage();
    try {
      let reads = 0;
      await context.route("**/api/apps/marketplace/listing", (route) => {
        reads += 1;
        return route.fulfill(answer);
      });
      await page.goto(`http://127.0.0.1:${port}/fixture-token/${marketUnpricedToken}`);
      const frame = await waitForMarketplaceFrame(page);
      await frame.locator('[data-destination="media"]').click();
      const card = frame.locator(`[data-id="${marketExploreLedger}:${marketExploreTokenId}"]`);
      const buy = card.locator('.card-actions > [data-action="buy-listing"]');
      await buy.waitFor({ timeout: 15000 });
      await buy.click();
      await waitForToastText(frame, toast);
      assert(reads === 1, `${label}: expected one listing read`, reads);
      const activeBuys = await card.locator('[data-action="buy-listing"]:not([disabled])').count();
      const mainBuys = await card.locator('.card-actions > [data-action="buy-listing"]:not([disabled])').count();
      if (expectNotForSale) {
        const disabledNotForSale = await card.locator('.card-actions > button[disabled]').innerText();
        const menuButtons = await card.locator('[role="menuitem"]').count();
        assert(
          activeBuys === 0 && disabledNotForSale.trim() === "Not for sale" && menuButtons === 0,
          "A final unbound refusal must replace Buy with disabled Not for sale and drop the menu",
          { activeBuys, disabledNotForSale, menuButtons },
        );
      } else {
        assert(mainBuys === 1, "A transient 503 must keep Buy active for retry", { mainBuys, activeBuys });
      }
    } finally {
      await context.close();
    }
  }
}

async function runChannelStockScenario(browser, port, state, requestLog) {
  const token = "marketplace-channel-stock-token";
  const start = requestLog.length;
  const [owned, available] = state[marketCardOpenToken].catalogItems;
  const sold = { ...available, tokenId: "0x6", item: { ...available.item, token_id: "0x6" }, quantity: 0, offers: [] };
  state[token] = {
    mediaListings: [],
    refreshedListing: marketListingFixture({ item: { ...sold.item, operative: marketListingOperative } }),
    catalogPageSize: 2,
    catalogItems: [{ ...owned, quantity: 0, offers: [] }, sold, available],
    channels: [{ address: owned.ledger, name: "Studio", itemsCount: 3, state: "none", categories: ["video"], plans: [] }],
  };
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  try {
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${token}`);
    const frame = await waitForMarketplaceFrame(page);
    await frame.locator('[data-destination="media"]').click();
    const cards = frame.locator("article.pc2-card");
    const soldCard = frame.locator(`[data-id="${sold.ledger}:${sold.tokenId}"]`);
    await soldCard.getByText("Sold out", { exact: true }).first().waitFor();
    assert(await soldCard.locator('[data-action="buy-listing"]').count() === 0
      && await soldCard.locator('[data-action="view-offers"]').count() === 2,
      "A sold-out card and its menu should offer Details without promising a purchase");
    await frame.locator(`[data-id="${firstLoadMarketItemId}"] .card-actions > [data-action="open-catalog-item"]`).waitFor();
    await frame.locator('.chip[data-filter="images"]').click();
    await cards.first().waitFor({ state: "detached" });
    await frame.locator('[data-media-tab="shops"]').click();
    await frame.locator('[data-action="open-channel"]').first().click();
    await frame.locator(".channel-detail").waitFor();
    await cards.nth(1).waitFor({ timeout: 5000 });
    await frame.locator('.channel-detail [data-action="explore-load-more"]').click();
    await cards.nth(2).waitFor({ timeout: 5000 });
    assert(await cards.count() === 3 && await cards.locator('.card-actions > [data-action="buy-listing"]').count() === 1,
      "A channel should show its own items across pages regardless of the last Feed filter");
    await soldCard.locator('.card-actions > [data-action="view-offers"]').click();
    await frame.locator('#detail-modal [data-action="buy-offer"]').first().waitFor({ timeout: 5000 });
    const requests = requestLog.slice(start).filter((entry) => entry.token === token);
    assert(requests.filter((entry) => entry.path === "/api/apps/marketplace/listing").length === 1
      && !requests.some((entry) => entry.path === "/api/provider/object/buy_offer"),
      "Details should show newly available offers without starting a purchase");
  } finally {
    await page.close();
    delete state[token];
  }
}

async function run() {
  const { notFoundPaths, requestLog, server, state } = startServer();
  const browser = await chromium.launch({ ...productSmokeLaunchOptions(), headless: true });
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  const pageErrors = [];
  const consoleErrors = [];
  const recordConsoleError = (message) => {
    if (message.type() === "error") {
      consoleErrors.push({
        text: message.text(),
        url: message.location()?.url || "",
      });
    }
  };
  const nonOkResponses = [];
  const requestFailures = [];
  try {
    await new Promise((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(0, "127.0.0.1", () => resolveListen());
    });
    const address = server.address();
    assert(address && typeof address === "object", "fixture server did not bind");
    const port = address.port;
    await runCreatorNavigationScenario(browser, port, state, requestLog);
    await runUnpricedOffersScenario(browser, port);
    await runFinalityScenario(browser, port, state, requestLog, notFoundPaths);
    await runCatalogCardScenario(browser, port, state, requestLog);
    await runChannelStockScenario(browser, port, state, requestLog);
    await runUnknownCompatibilityScenario(browser, port, state, requestLog);
    await runCatalogApprovalInboxScenario(browser, port);
    await runUnsellableCatalogCardScenario(browser, port);

    page.on("pageerror", (error) => {
      pageErrors.push(error?.stack || String(error));
    });
    page.on("console", recordConsoleError);
    page.on("response", async (response) => {
      if (response.status() < 400) {
        return;
      }
      const request = response.request();
      const headers = request.headers();
      nonOkResponses.push({
        url: response.url(),
        status: response.status(),
        token: headers["x-elastos-home-token"] || "",
        method: request.method(),
      });
    });
    page.on("requestfailed", (request) => {
      requestFailures.push({
        url: request.url(),
        method: request.method(),
        error: request.failure()?.errorText || "unknown",
      });
    });

    await page.goto(`http://127.0.0.1:${port}/fixture-normal`);
    const frame = await waitForMarketplaceFrame(page);
    await frame.locator(".store-row-skeleton").first().waitFor();
    await waitForRequestCount(requestLog, normalToken, "/api/capsules/catalog", 1);
    await waitForRequestCount(requestLog, normalToken, "/api/capsules/interfaces", 1);
    state[normalToken].initialCatalogBarrier.release();
    state[normalToken].initialInterfacesBarrier.release();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/list_runtime_custody", 1);
    await frame.locator(".store-row-skeleton").first().waitFor();
    const initialTitleWithProtectedContent = await frame.locator("#store-title").textContent();
    assert(
      initialTitleWithProtectedContent?.trim() === "Feed",
      "Marketplace must land on Feed when protected content is enabled",
      { initialTitleWithProtectedContent },
    );
    await frame.locator('[data-destination="discover"]').click();
    await frame.locator(".store-row").filter({ hasText: "People" }).first().waitFor();
    const discoverTextWhileMediaPending = await frame.locator("#store-main").textContent();
    assert(
      /People/.test(discoverTextWhileMediaPending || ""),
      "Marketplace must render Discover when catalog requests finish even while Media is still pending",
      { discoverTextWhileMediaPending },
    );
    await frame.locator('[data-destination="media"]').click();
    await frame.locator(".store-row-skeleton").first().waitFor();
    const mediaRowsWhilePending = await frame.locator(".store-row-media").count();
    assert(mediaRowsWhilePending === 0, "Marketplace Media must keep its own loading state while listings are pending", { mediaRowsWhilePending });
    state[normalToken].initialMediaBarrier.release();
    await frame.locator('.store-row-media').first().waitFor();
    await frame.locator('[data-destination="discover"]').click();
    await frame.locator('.store-row[data-app="people"]').first().waitFor();

    const initialMessages = await readHomeMessages(page);
    assert(initialMessages[0]?.type === "home:app-ready", "Marketplace must announce Home readiness first", initialMessages);
    assert(initialMessages[1]?.type === "home:menu-manifest", "Marketplace must publish its menu after readiness", initialMessages);
    assert(initialMessages[1]?.menus?.[0]?.title === "File", "Marketplace menu must use the canonical title/items shape", initialMessages[1]);
    assert(initialMessages[1]?.menus?.[1]?.title === "View", "Marketplace must expose the View menu", initialMessages[1]);

    const normalCatalogRequests = requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/capsules/catalog").length;
    const normalInterfaceRequests = requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/capsules/interfaces").length;
    const initialMediaRequest = requestLog.find((entry) => entry.token === normalToken && entry.path === "/api/provider/object/list_runtime_custody");
    assert(
      normalCatalogRequests === 1 && normalInterfaceRequests === 1,
      "Marketplace must read the canonical catalog routes once on first load",
      requestLog,
    );
    assert(
      initialMediaRequest?.method === "POST" && JSON.stringify(initialMediaRequest.body) === "{}",
      "Marketplace must load protected media through the typed list_runtime_custody request",
      initialMediaRequest,
    );

    const peopleIconVisible = await frame.locator('.store-row[data-app="people"] .app-icon-img').first().getAttribute("src");
    assert(peopleIconVisible === "/apps/people/icons/icon-128.png", "Marketplace must prefer the declared 128px icon route", { peopleIconVisible });

    const badIconHasImage = await frame.locator('.store-row[data-app="bad-icons"] .app-icon-img').first().count();
    assert(badIconHasImage === 0, "Marketplace must reject malformed or cross-capsule icon routes");
    assert(
      !requestLog.some((entry) => entry.path === "/apps/not-allowed/icons/icon-128.png"),
      "Marketplace must not request rejected icon routes",
      requestLog,
    );

    const installedBadge = await frame.locator("#installed-badge").textContent();
    assert(installedBadge?.trim() === "3", "Marketplace installed count must come from listed catalog installed fields", { installedBadge });

    const discoverTitles = await frame.locator(".store-section-title").evaluateAll((nodes) => nodes.map((node) => node.textContent?.trim() || ""));
    assert(discoverTitles.includes("Installed"), "Marketplace Discover must include the Installed section", discoverTitles);
    assert(discoverTitles.includes("Apps"), "Marketplace Discover must include app category sections", discoverTitles);
    assert(!discoverTitles.includes("Services") && !discoverTitles.includes("Home views"), "Marketplace must not list services or Home views", discoverTitles);
    for (const hidden of ["object-provider", "zip-viewer"]) {
      const count = await frame.locator(`.store-row[data-app="${hidden}"]`).count();
      assert(count === 0, "Marketplace must list only what Home can open or get", { hidden, count });
    }

    await frame.locator('.store-see-all[data-destination="apps"]').click();
    await frame.locator("#store-title").waitFor({ state: "visible" });
    const categoryTitle = await frame.locator("#store-title").textContent();
    assert(categoryTitle?.trim() === "Apps", "Marketplace See All must route through the category destination", { categoryTitle });

    await frame.locator('[data-destination="discover"]').click();
    await frame.locator("#search-input").fill("documents");
    const visibleRows = await frame.locator(".store-row").evaluateAll((nodes) =>
      nodes
        .filter((node) => node.offsetParent !== null)
        .map((node) => node.textContent?.trim() || "")
        .filter(Boolean),
    );
    assert(
      visibleRows.length >= 1 && visibleRows.every((row) => /Documents/.test(row)),
      "Marketplace search must filter the current catalog rows",
      visibleRows,
    );
    await frame.locator("#search-input").fill("");

    await frame.locator('[data-destination="media"]').click();
    await frame.locator('.store-row-media').first().waitFor();
    const mediaTitle = await frame.locator("#store-title").textContent();
    assert(mediaTitle?.trim() === "Feed", "Marketplace must expose the Feed destination", { mediaTitle });
    const homeContent = frame.locator('#category-list [data-destination="content"]');
    assert(!await homeContent.isVisible(), "Media and signed models must not create an empty Home content category");
    assert(!await frame.locator(".store-product-context").count(), "Keep the Marketplace title free of a second description");
    await frame.locator(`.card[data-mint="${mediaCreatorMint}"]`).waitFor();
    const mediaRows = await frame.locator(".store-row-media").evaluateAll((nodes) =>
      nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      mediaRows.some((row) => /Creator Video/.test(row) && /2 originally listed/.test(row) && /0\.0₅5/.test(row))
        // A uint256 is a hex string all the way to the moment it is shown.
        // Whatever the card's wording, none of it may be a raw one.
        && mediaRows.every((row) => !/0x[0-9a-f]+\s*(units|available)/.test(row)),
      "Marketplace media cards must present canonical uint256 listing values in decimal",
      mediaRows,
    );
    // A person searches for what the card shows them, so the price is matched
    // in the form they read as well as in full.
    await frame.locator("#search-input").fill("0.0₅5");
    const decimalSearchRows = await frame.locator(".store-row-media").evaluateAll((nodes) =>
      nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      decimalSearchRows.length === 1 && /Creator Video/.test(decimalSearchRows[0]),
      "Marketplace media search must match the price a person can see",
      decimalSearchRows,
    );
    await frame.locator("#search-input").fill("");

    // Unified PC2 Feed shows all 8 items across Videos, Audio, and Documents
    // without category-row shelf headings on All.
    const sectionTitles = await frame.locator("#store-sections .section-head h2").evaluateAll(
      (nodes) => nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      sectionTitles.length === 0,
      "Explore All must render one unified PC2 Feed without category shelf headers",
      sectionTitles,
    );
    // PC2 unified Feed grid: one responsive grid containing every media kind
    // with 3 columns at 1040 px desktop, full uncropped artwork, and no
    // category-row slicing.
    const gridStats = (width) => frame
      .locator("#store-sections .pc2-feed-grid")
      .evaluate((grid) => {
        const cards = [...grid.querySelectorAll(":scope > .card.pc2-card")];
        const firstThumb = cards[0]?.querySelector(".thumb");
        const firstImg = firstThumb?.querySelector("img");
        const cols = getComputedStyle(grid).gridTemplateColumns.trim().split(/\s+/).filter(Boolean).length;
        return {
          width: document.documentElement.clientWidth,
          cols,
          count: cards.length,
          skeletons: grid.querySelectorAll(".skeleton").length,
          firstThumbTop: firstThumb ? Math.round(firstThumb.getBoundingClientRect().top) : 9999,
          objectFit: firstImg ? getComputedStyle(firstImg).objectFit : "contain",
        };
      });
    await page.setViewportSize({ width: 1040, height: 900 });
    await waitForFrameWidth(frame, 1040);
    const desktop1040 = await gridStats(1040);
    assert(
      desktop1040.cols === 3
        && desktop1040.count === 8
        && desktop1040.skeletons === 0
        && desktop1040.firstThumbTop <= 145
        && desktop1040.objectFit === "contain",
      "Desktop 1040px Feed must show a 3-column unified PC2 grid with uncropped artwork and first cover <= 145px",
      desktop1040,
    );
    await page.setViewportSize({ width: 1920, height: 900 });
    await waitForFrameWidth(frame, 1920);
    const wide1920 = await gridStats(1920);
    assert(
      wide1920.cols > desktop1040.cols,
      "A wider window fits more cards across the unified PC2 Feed grid",
      { desktop1040, wide1920 },
    );
    await page.setViewportSize({ width: 1280, height: 900 });
    await waitForFrameWidth(frame, 1280);
    const musicTitles = await frame
      .locator('#store-sections .pc2-card[data-media-kind="musics"] .card-title')
      .evaluateAll((nodes) => nodes.map((node) => node.textContent?.trim() || ""));
    assert(
      musicTitles.length === 1 && musicTitles[0] === "A Song.mp3",
      "A song belongs to Audio and to nothing else",
      musicTitles,
    );
    // Explore is the market, not this Home's shelf: an item nobody here holds
    // a listing for still has a card, and it offers to buy.
    // This Home's own items join the market's rather than standing in for it.
    await frame.locator('.card-title:text-is("Someone Else\'s Film")').waitFor();
    const foreignTitles = await frame.locator(".card-title").evaluateAll(
      (nodes) => nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      foreignTitles.includes("Someone Else's Film"),
      "Explore must show what other people minted",
      foreignTitles,
    );
    // An item known only to the index has no file name, so the line under its
    // title names the channel/seller without repeating the title or the
    // footer's stock count.
    const foreignFilmCard = frame.locator('.card:has(.card-title:text-is("Someone Else\'s Film"))');
    const foreignMeta = await foreignFilmCard.locator(".card-meta").textContent();
    const foreignStock = await foreignFilmCard.locator(".card-foot .stock").textContent();
    assert(
      !/Someone Else's Film/.test(foreignMeta || "")
        && !/available/.test(foreignMeta || "")
        && !/0x[0-9a-f]{4}/i.test(foreignMeta || "")
        && /12 available/.test(foreignStock || ""),
      "A card must not repeat its own title or stock count in the line beneath it",
      { foreignMeta, foreignStock },
    );
    // ...and My listings is this Home's own, which never includes them.
    // Creator can publish while Marketplace stays open in Home.
    const newMint = "2".repeat(64);
    state[normalToken].mediaListings.push(mediaListing({
      mintId: newMint,
      displayName: "Second publish",
      accessState: "creator",
      quantity: "0x1",
      price: "0x3",
    }));
    const newCard = frame.locator(`.card[data-mint="${newMint}"]`);
    await frame.locator('[data-media-tab="mine"]').click();
    await frame.locator(`.card[data-mint="${mediaCreatorMint}"]`).waitFor();
    await frame.locator(".card:not(.skeleton)").first().waitFor();
    assert(
      !(await frame.locator("#import-listing").isVisible())
        && !(await frame.locator("#media-toolbar").isVisible()),
      "My listings must hide Explore's Open link bar and filter toolbar",
    );
    const mineTitles = await frame.locator(".card-title").evaluateAll(
      (nodes) => nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      !mineTitles.includes("Someone Else's Film") && mineTitles.length > 0,
      "My listings must hold only what this Home listed",
      mineTitles,
    );
    await frame.locator('[data-media-tab="explore"]').click();
    await frame.locator(".card:not(.skeleton)").first().waitFor();

    // A cover that has landed leaves no shimmer behind it, and one that never
    // arrives leaves the placeholder rather than a frame that shimmers for
    // ever. Covers are read from the content store, so the shelf settles a
    // moment after it paints.
    await frame.waitForFunction(() => !document.querySelector(".card .thumb.thumb-pending"), null, { timeout: 10_000 })
      .catch(() => {});
    const covers = await frame.locator(".card .thumb").evaluateAll((nodes) => nodes.map((node) => ({
      pending: node.classList.contains("thumb-pending"),
      img: node.querySelector("img")?.getAttribute("data-cover") || "",
    })));
    assert(
      covers.length > 0 && covers.every((cover) => !cover.pending && cover.img !== "pending"),
      "A settled shelf must leave no cover still loading",
      covers,
    );

    // A market that cannot be read is not an empty market, and the shelf says
    // which it is rather than leaving a person to guess from what is missing.
    state[normalToken].catalogUnavailable = true;
    await frame.locator('[data-action="refresh-media"]').click();
    await frame.locator('#store-sections [data-action="retry-market"]').waitFor();
    const downNotice = await frame.locator('#store-sections [role="status"]').first().textContent();
    assert(
      /Couldn’t reach the market\./.test(downNotice || "")
        && (await frame.locator(`.explore-local-section .store-row-media[data-mint="${mediaAvailableMint}"]`).count()) === 1
        && (await frame.locator(`.store-row-media[data-mint="${mediaCreatorMint}"]`).count()) === 0
        && (await frame.locator("#store-sections .section:not(.explore-local-section) .store-row-media").count()) === 0,
      "An unreachable market offers Try again and keeps the buyer’s saved listings in their local section",
      { downNotice },
    );
    const offlineCard = frame.locator(`.explore-local-section article[data-mint="${mediaAvailableMint}"]`);
    // Let click locate and scroll the current card in one action. A metadata
    // response can replace the original card while it scrolls.
    await offlineCard.locator('[data-action="buy-media"]').click({ timeout: 10000 });
    await frame.locator(`#detail-modal.active [data-action="confirm-buy"][data-mint="${mediaAvailableMint}"]`).waitFor();
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();
    state[normalToken].catalogUnavailable = false;

    // Asking again is a control, and it says what it found rather than just
    // spinning: a market that cannot be read must not look like an empty one.
    await frame.locator('[data-action="refresh-media"]').click();
    await frame.locator("#toast", { hasText: "yours." }).waitFor();
    const refreshToast = await frame.locator("#toast").textContent();
    assert(
      /\d+ items? · \d+ yours\./.test(refreshToast || ""),
      "Refresh must say what it found",
      { refreshToast },
    );

    // A published document gives an item the title its creator typed and the
    // cover they chose; an item without one keeps the file name Runtime sent.
    const titled = await frame.locator(`.card[data-mint="${mediaCreatorMint}"]`).evaluate((node) => ({
      title: node.querySelector(".card-title")?.textContent?.trim() || "",
      meta: node.querySelector(".card-meta")?.textContent?.trim() || "",
      cover: node.querySelector(".app-icon-img")?.dataset.contentCid || "",
      preview: !!node.querySelector('[data-action="play-preview"]'),
    }));
    // The line under the title names the file, because that differs from the
    // title and says which copy this is.
    assert(
      titled.title === "Big Buck Bunny"
        && /Creator Video/.test(titled.meta)
        && titled.cover === mediaCoverCid && !titled.preview,
      "A published document gives a card its title and cover, with the file still named beneath",
      titled,
    );
    const untitled = await frame.locator(`.card[data-mint="${mediaSongMint}"]`).evaluate((node) => ({
      title: node.querySelector(".card-title")?.textContent?.trim() || "",
      cover: node.querySelector(".app-icon-img")?.getAttribute("src") || "",
      preview: !!node.querySelector('[data-action="play-preview"]'),
    }));
    assert(
      untitled.title === "A Song.mp3" && untitled.cover === "" && !untitled.preview,
      "An item with no published document keeps its file name and its placeholder",
      untitled,
    );

    await frame.locator(`.card[data-mint="${mediaAvailableMint}"]`).waitFor();

    const openVideosInFull = async () => {
      await frame.locator('[data-media-tab="explore"]').click();
      await frame.locator(".card:not(.skeleton)").first().waitFor();
      await frame.locator(`.card[data-mint="${mediaAvailableMint}"]`).waitFor();
    };
    await openVideosInFull();

    // Ensure the requested card is present on Explore.
    const ensureCard = async (mint) => {
      const card = frame.locator(`.card[data-mint="${mint}"]`);
      if (await card.count()) {
        return;
      }
      await frame.locator('[data-media-tab="explore"]').click();
      await frame.locator(".card:not(.skeleton)").first().waitFor();
    };
    const cardState = async (mint) => {
      await ensureCard(mint);
      return frame.locator(`.card[data-mint="${mint}"]`).evaluate((node) => ({
      format: node.querySelector(".tag.left")?.textContent?.trim() || "",
      badge: node.querySelector(".tag.right")?.textContent?.trim() || "",
      units: node.querySelector(".price:not(.owned)")?.textContent?.replace(/\s+/g, " ").trim() || "",
      unitsTitle: node.querySelector(".price")?.getAttribute("title") || "",
      play: node.querySelectorAll(".play").length,
      stock: node.querySelector(".stock")?.textContent?.trim() || "",
      owned: node.querySelector(".price.owned")?.textContent?.trim() || "",
      note: node.querySelector(".btn-ghost[disabled]")?.textContent?.trim() || "",
      actions: [...node.querySelectorAll(".card-actions [data-action]")].map((c) => c.dataset.action),
      text: node.textContent.replace(/\s+/g, " ").trim(),
      }));
    };

    // The same facts for a card named by its selector or locator, for items
    // this Home holds no mint for.
    const ensureCardBy = async (selector) => {
      const card = frame.locator(selector);
      if (await card.count()) {
        return;
      }
      await frame.locator('[data-media-tab="explore"]').click();
      await frame.locator(".card:not(.skeleton)").first().waitFor();
    };
    const catalogCardState = (locator) => locator.evaluate((node) => ({
      badge: node.querySelector(".tag.right")?.textContent?.trim() || "",
      owned: node.querySelector(".price.owned")?.textContent?.trim() || "",
      stock: node.querySelector(".stock")?.textContent?.trim() || "",
      play: node.querySelectorAll(".play").length,
      actions: [...node.querySelectorAll(".card-actions [data-action]")].map((c) => c.dataset.action),
      text: node.textContent.replace(/\s+/g, " ").trim(),
    }));
    // The properties an item sheet shows, by label: what a person reads, the
    // full value in its title, and the markup, to prove text stays text.
    const itemProperties = () => frame.locator("#detail-modal .item-properties").evaluate((section) =>
      Object.fromEntries([...section.querySelectorAll(".item-property")].map((row) => {
        const value = row.querySelector("dd");
        return [row.querySelector("dt")?.textContent?.trim() || "", {
          text: value?.textContent?.trim() || "",
          title: value?.getAttribute("title") || "",
          html: value?.innerHTML || "",
        }];
      })));
    // What else the sheet shows. A full 40-hex address in visible text is an
    // account the page must never print; shortened values keep theirs in a
    // title attribute.
    const sheetFacts = () => frame.locator("#detail-modal").evaluate((modal) => ({
      focus: document.activeElement?.dataset?.action || "",
      offerLists: modal.querySelectorAll(".offer-list").length,
      buyControls: modal.querySelectorAll('[data-action="buy-offer"]').length,
      downloads: modal.querySelectorAll('[data-action="download-market-copy"]').length,
      status: modal.querySelector('[role="status"]')?.textContent || "",
      fullAddresses: modal.innerText.match(/0x[0-9a-fA-F]{40}/g) || [],
    }));

    const creatorState = await cardState(mediaCreatorMint);
    assert(
      creatorState.badge === "Listed by you"
        && creatorState.actions.join("|") === "card-menu|share-listing|download-copy|open-media",
      "A listing this Home made says so, and offers its link, a rebuild and the item",
      creatorState,
    );
    const ownedState = await cardState(mediaPurchasedMint);
    assert(
      ownedState.badge === "In your library"
        && ownedState.owned === "✓ In your library"
        && ownedState.units === ""
        // An owned card has no stock line: how many are left is a seller's
        // fact, and "Purchased" beside "In your library" says one thing twice.
        && ownedState.stock === ""
        && !/available/.test(ownedState.text)
        && !/Purchased/.test(ownedState.text)
        && ownedState.actions.join("|") === "card-menu|download-copy|list-catalog-item|open-media",
      "A copy this Home holds says it is in the Library instead of naming a price or a stock again",
      ownedState,
    );
    const soldOutState = await cardState(mediaSoldOutMint);
    assert(
      soldOutState.badge === "Sold out"
        && soldOutState.stock === "0 available"
        && soldOutState.actions.join("|") === "view-offers"
        && /Details/.test(soldOutState.text),
      "Sold-out cards let the buyer check for new offers without starting a purchase",
      soldOutState,
    );
    // A play control is offered on what this person can open, and on nothing
    // else: on an item still for sale it would promise what the next click
    // cannot do.
    assert(
      creatorState.play === 1 && ownedState.play === 1,
      "An item this Home can open offers to play it from the card",
      { creator: creatorState.play, owned: ownedState.play },
    );
    assert(
      (await cardState(mediaAvailableMint)).play === 0 && soldOutState.play === 0,
      "An item this Home cannot open offers no play control",
    );
    const exploreAllBtn = frame.locator('[data-action="explore-all"]');
    if (await exploreAllBtn.count()) {
      await exploreAllBtn.click();
    }
    await frame.locator(".card:not(.skeleton)").first().waitFor();

    // A document folds its two secondary actions behind one control, because
    // a page leaves less room beside it. The actions are the same either way.
    const paperCard = frame.locator(`.card[data-mint="${mediaPaperMint}"]`);
    assert(
      (await paperCard.locator('[data-action="card-menu"]').count()) === 1
        && (await paperCard.locator('.card-actions > [data-action="download-copy"]').count()) === 0,
      "A document card offers its secondary actions behind one control",
    );
    assert(
      !(await paperCard.locator('[data-action="download-copy"]').isVisible()),
      "A folded menu stays shut until it is asked for",
    );
    const menuToggle = paperCard.locator('[data-action="card-menu"]');
    // Exercise native keyboard activation and the accessible state. In this
    // headless fixture Chrome can deliver a pointer click to the outer frame
    // element even when the inner frame reports the button at that point.
    await menuToggle.press("Enter");
    await paperCard.locator('[data-action="download-copy"]').waitFor({ state: "visible" });
    assert(
      (await menuToggle.getAttribute("aria-expanded")) === "true",
      "Opening the menu reveals the same actions a video shows plainly",
    );
    // Repaint the shelf without clicking away, as a background update does.
    const repaintShelf = () => frame.locator("#media-sort").dispatchEvent("change");
    const download = paperCard.locator('[data-action="download-copy"]');
    await download.focus();
    await repaintShelf();
    assert(
      await paperCard.locator('[aria-expanded="true"] + .menu-list [data-action="download-copy"]:focus').isVisible(),
      "A shelf refresh keeps the same document menu and focused action",
    );
    await page.keyboard.press("Escape");
    assert(
      !(await download.isVisible()) && await paperCard.locator('[data-action="card-menu"]:focus').isVisible(),
      "Escape returns focus to the document that opened the menu",
    );
    await repaintShelf();
    assert(!(await download.isVisible()), "A refresh leaves a dismissed menu closed");
    await menuToggle.press("Enter");
    await frame.locator("#search-input").fill("no matching title on this shelf");
    assert((await paperCard.count()) === 0, "Filtering can remove the active document");
    await frame.locator("#search-input").fill("");
    assert(await menuToggle.isVisible() && !(await download.isVisible()), "A returning card starts with its menu closed");
    await menuToggle.press("Enter");
    await frame.locator("#store-title").click();
    assert(
      !(await paperCard.locator('[data-action="download-copy"]').isVisible())
        && (await paperCard.locator('[data-action="card-menu"]').getAttribute("aria-expanded")) === "false",
      "A click elsewhere closes the menu",
    );
    await menuToggle.press("Enter");
    await paperCard.locator('[data-action="share-listing"]').press("Enter");
    await frame.locator("#share-listing-uri:focus").waitFor();
    await repaintShelf();
    assert(
      !(await download.isVisible()) && await frame.locator("#share-listing-uri:focus").isVisible(),
      "Sharing closes the document menu and keeps the link focused through a refresh",
    );
    await page.keyboard.press("Escape");
    assert(
      !(await frame.locator("#detail-modal.active").isVisible())
        && await paperCard.locator('[data-action="card-menu"]:focus').isVisible(),
      "One Escape closes Share and returns to the same document after a refresh",
    );
    // Every PC2 card folds Share and Download cleanly into its overflow menu.
    const videoCard = frame.locator(`.card[data-mint="${mediaCreatorMint}"]`);
    assert(
      (await videoCard.locator('.menu [data-action="download-copy"]').count()) === 1
        && (await videoCard.locator('[data-action="card-menu"]').count()) === 1,
      "A video card folds its secondary actions into the overflow menu",
    );

    const paperState = await cardState(mediaPaperMint);
    assert(
      paperState.format === "PDF" && (await cardState(mediaSongMint)).format === "MP3",
      "A card names what kind of file it is",
      paperState,
    );
    // A document stands a page at the foot of the card; a video fills the
    // frame. A document with no cover still shows a page, with its title on
    // it, rather than a glyph that says only "file".
    // A cover that fails to load leaves the same placeholder as a cover that
    // was never there. Proved by pointing a card at a CID this fake Home does
    // not serve and watching the image stand down.
    const brokenCover = await frame.locator(`.card[data-mint="${mediaCreatorMint}"]`).evaluate(async (node) => {
      const image = node.querySelector(".app-icon-img");
      if (!image) {
        return { had: false };
      }
      const glyph = node.querySelector(".app-icon-glyph");
      image.dispatchEvent(new Event("error"));
      // The computed style, not the attribute. An author `display: block`
      // beats the browser's own `[hidden]` rule, which is how a dead image
      // once stayed on screen beside the glyph that replaced it.
      return {
        had: true,
        imageShown: getComputedStyle(image).display !== "none",
        glyphShown: glyph ? getComputedStyle(glyph).display !== "none" : false,
      };
    });
    assert(
      brokenCover.had && !brokenCover.imageShown && brokenCover.glyphShown,
      "A cover that fails to load must stand down and leave the placeholder",
      brokenCover,
    );

    const paperShape = await frame.locator(`.card[data-mint="${mediaPaperMint}"]`).evaluate((node) => ({
      doc: node.classList.contains("doc"),
      page: node.querySelector(".page-fallback")?.textContent?.trim() || "",
    }));
    assert(
      paperShape.doc && /A Paper\.pdf/.test(paperShape.page),
      "A document card is page-shaped and carries its own title",
      paperShape,
    );
    assert(
      await frame.locator(`.card[data-mint="${mediaCreatorMint}"]`).evaluate(
        (node) => node.classList.contains("video"),
      ),
      "A video card fills its frame",
    );
    // A price is shortened only when the short form is exactly the price, and
    // keeps its explicit payment currency token beside the amount.
    assert(
      soldOutState.units === "0.1 USDC" && soldOutState.unitsTitle === "0.1 USDC",
      "A price is shown as money with explicit token symbol, exact",
      soldOutState,
    );
    // A price too small to read in full is written with its significant
    // digits and an exponent -- the same number, short enough for a card --
    // and the exact amount stays on the element.
    const tiny = await cardState(mediaCreatorMint);
    assert(
      tiny.units === "0.0₅5 USDC" && tiny.unitsTitle === "0.000005 USDC",
      "A very small price counts its zeros instead of printing them",
      tiny,
    );

    // Every significant digit survives being shortened.
    const smallMulti = await cardState(mediaAvailableMint);
    assert(
      smallMulti.units === "0.0₃123 USDC" && smallMulti.unitsTitle === "0.000123 USDC",
      "Counting a price's zeros must keep every digit that follows them",
      smallMulti,
    );

    // Ether keeps its explicit ETH symbol instead of a shorthand mark.
    const ether = await cardState(mediaSongMint);
    assert(
      ether.units === "0.0₁₇9 ETH" && ether.unitsTitle === "0.000000000000000009 ETH",
      "A price in ether shows its explicit ETH symbol",
      ether,
    );

    // ...and a price no shorter for being shortened stays as it is.
    const longPrice = await cardState(mediaPaperMint);
    assert(
      longPrice.units === "12.345 USDC" && longPrice.unitsTitle === "12.345 USDC",
      "A price keeps every digit it has: no rounding on the way to the card",
      longPrice,
    );

    // Every card offers the one control that fits whoever is looking.
    await ensureCard(mediaAvailableMint);
    const available = frame.locator(`.card[data-mint="${mediaAvailableMint}"]`);
    const owned = frame.locator(`.card[data-mint="${mediaPurchasedMint}"]`);
    assert(
      (await available.locator('[data-action="buy-media"]').count()) === 1
        && (await available.locator('[data-action="download-copy"]').count()) === 0,
      "An item this Home does not hold offers Buy, and nothing to download",
    );
    assert(
      (await ensureCard(mediaPurchasedMint), await owned.locator('[data-action="download-copy"]').count()) === 1
        && (await owned.locator('[data-action="buy-media"]').count()) === 0,
      "An item this Home holds offers Download, and nothing to buy",
    );

    // Media is two surfaces behind one title. Switching away from Explore
    // must take the shelf and its Add-a-listing control with it, and coming
    // back must restore both -- the tab is the only thing that changed.
    const tabsVisible = await frame.locator("#media-tabs").isVisible();
    const tabLabels = await frame.locator("#media-tabs [data-media-tab]").evaluateAll((nodes) =>
      nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      tabsVisible && tabLabels.join("|") === "Feed|Channels|My listings|Earnings",
      "Media must offer Feed, Channels, My listings and Earnings",
      { tabsVisible, tabLabels },
    );
    assert(
      await frame.locator("#import-listing").isVisible(),
      "Open link must be offered on Feed",
    );
    const controlBounds = await frame.evaluate(() =>
      ["#store-title", "#import-listing .add-input", "#import-listing-submit"].map((selector) => {
        const { top, bottom } = document.querySelector(selector).getBoundingClientRect();
        return { top, bottom };
      }),
    );
    assert(
      Math.abs(controlBounds[1].top - controlBounds[2].top) < 1
        && Math.abs(controlBounds[1].bottom - controlBounds[2].bottom) < 1
        && Math.abs(((controlBounds[0].top + controlBounds[0].bottom) / 2) - ((controlBounds[1].top + controlBounds[1].bottom) / 2)) < 4,
      "Desktop Feed title, listing field and Open link must align on one row",
      { controlBounds },
    );
    await frame.locator('[data-media-tab="shops"]').click();
    assert(
      !(await frame.locator("#import-listing").isVisible())
        && !(await frame.locator("#media-toolbar").isVisible())
        && (await frame.locator(".store-row-media").count()) === 0
        && (await frame.locator('[data-media-tab="shops"]').getAttribute("aria-selected")) === "true",
      "Shops must replace the shelf and withdraw the Add-a-listing control",
    );

    // An unapproved directory is not an empty market. The surface must say
    // which it is, and offer the only thing that changes it.
    await frame.locator('[data-action="approve-shops"]').waitFor();
    const unapprovedText = await frame.locator("#store-sections").textContent();
    assert(
      /need your approval/i.test(unapprovedText || "")
        && !/No channels listed/i.test(unapprovedText || ""),
      "An unapproved channel directory must not read as an empty market",
      { unapprovedText },
    );
    // Approving happens in the Inbox, so the control says where to go and
    // then becomes the way back.
    await frame.locator('[data-action="approve-shops"]').click();
    const awaitingText = await frame.locator("#store-sections").textContent();
    assert(
      /Inbox/.test(awaitingText || "")
        && (await frame.locator('[data-action="approve-shops"]').textContent())?.trim() === "Check again",
      "The approval control must name the Inbox and then offer a re-check",
      { awaitingText },
    );
    // Once approved, the same control fetches, and the channels render.
    state[normalToken].channelsNeedApproval = false;
    await frame.locator('[data-action="approve-shops"]').click();
    await frame.locator(".store-row-shop").first().waitFor();
    const shopRows = await frame.locator(".store-row-shop").evaluateAll((nodes) =>
      nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      shopRows.length === 3
        && /Test CH-3\.0-rc7/.test(shopRows[0])
        && /40 items/.test(shopRows[0])
        && /Audio/.test(shopRows[0]),
      "Shops must name each channel and how much is in it",
      shopRows,
    );
    assert(
      /0x56d2…b9b0|0x56d2/.test(shopRows[1]) && /0 items/.test(shopRows[1]),
      "A channel with no name must still be recognisable by its address",
      shopRows,
    );
    // A channel with a picture shows it, named by the channel rather than by
    // a CID the page was handed; a channel without one keeps its glyph.
    const shopImages = await frame.locator(".store-row-shop .app-icon-img").evaluateAll(
      (nodes) => nodes.map((node) => node.dataset.contentCid || ""),
    );
    assert(
      shopImages.length === 1
        && shopImages[0] === "QmYtisnG1wCaUCAGp3hi2xKKeaTzMFhvxyFf1crWaTyoRH",
      "A channel picture must come from this Home's own content store",
      shopImages,
    );
    // The CID is fine -- it is what the route takes. A directory URL is not.
    const shopMarkup = await frame.locator("#store-sections").innerHTML();
    assert(
      !/10\.132\.0\.5/.test(shopMarkup)
        && !/thumbnail:/.test(shopMarkup)
        && !/initials:/.test(shopMarkup),
      "No directory URL or sentinel may reach the page",
    );

    // Each channel card shows the state `/channels` sent: Subscribe priced at
    // the cheapest plan for a channel this person neither runs nor
    // subscribes to, Yours for their own, Subscribed for one they pay for.
    // No per-channel access read is made on load.
    await frame.locator('.store-row-shop [data-action="subscribe-channel"]').first().waitFor();
    const subscribeButtons = await frame.locator('[data-action="subscribe-channel"]').evaluateAll(
      (nodes) => nodes.map((node) => ({
        shop: node.dataset.shop,
        disabled: node.disabled,
        label: node.textContent?.trim() || "",
      })),
    );
    assert(
      subscribeButtons.length === 1
        && subscribeButtons[0].shop === "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41"
        && subscribeButtons[0].label === "Subscribe · 3 USDC / mo"
        && !subscribeButtons[0].disabled,
      "Subscribe, priced at the cheapest plan with explicit currency, is offered only on a channel this person neither runs nor subscribes to",
      subscribeButtons,
    );
    const subscribedRowText = await frame
      .locator('.store-row-shop[data-shop="0x1234567890abcdef1234567890abcdef12345678"]')
      .textContent();
    assert(
      /Subscribed/.test(subscribedRowText || "") && !/Subscribe ·/.test(subscribedRowText || ""),
      "A channel this person subscribes to says Subscribed instead of offering a subscription",
      { subscribedRowText },
    );
    const adminRowText = await frame
      .locator('.store-row-shop[data-shop="0x56d2d76a8e3a1c9551efe1201e15b517f77cb9b0"]')
      .textContent();
    assert(
      /Yours/.test(adminRowText || "") && !/Subscribe/.test(adminRowText || ""),
      "A channel this person runs must say Yours instead of offering a subscription",
      { adminRowText },
    );
    assert(
      requestLog.filter((entry) => entry.path === "/api/apps/marketplace/channel-access").length === 0,
      "Shops must not ask /channel-access: each card's state comes from /channels",
    );
    // Subscribe opens the channel's plans in a sheet, on its own Close; the
    // sheet still links to the channel's page on ela.city through Home.
    await frame.locator('[data-action="subscribe-channel"]').click();
    await frame.locator('#detail-modal.active [data-action="subscribe-plan"]').first().waitFor();
    const planRows = await frame.locator('#detail-modal [data-action="subscribe-plan"]').evaluateAll(
      (buttons) => buttons.map((button) => button.dataset.plan),
    );
    const sheetFocus = await frame.evaluate(() => document.activeElement?.dataset?.action || "");
    assert(
      planRows.length === 2 && planRows.includes("1") && planRows.includes("2") && sheetFocus === "close-detail",
      "The Subscribe sheet lists every plan and opens on Close, never on a payment",
      { planRows, sheetFocus },
    );
    const externalBefore = await page.evaluate(() =>
      window.homeMessages.filter((entry) => entry.message?.type === "home:open-external").length);
    await frame.locator('#detail-modal [data-action="open-channel-web"]').click();
    await page.waitForFunction(
      (count) => window.homeMessages.filter((entry) => entry.message?.type === "home:open-external").length > count,
      externalBefore,
    );
    const subscribeOpen = await page.evaluate(() =>
      window.homeMessages.filter((entry) => entry.message?.type === "home:open-external").at(-1)?.message);
    assert(
      subscribeOpen?.url === "https://base.ela.city/channels/0x0ebac909d31ef0074495e752c0cf4ea49ba13c41"
        && subscribeOpen.homeToken === normalToken,
      "View on ela.city must open the channel through Home",
      subscribeOpen,
    );
    await frame.locator('#detail-modal [data-action="subscribe-plan"][data-plan="1"]').click();
    await waitForToastText(frame, "Subscribed to Test CH-3.0-rc7.");
    const subscribeRequest = requestLog.filter((entry) => entry.path === "/api/provider/object/subscribe_plan").at(-1);
    assert(
      subscribeRequest?.token === normalToken
        && JSON.stringify(subscribeRequest.body) === JSON.stringify({
          channel: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
          plan_id: 1,
          agreed: { price: "0x2dc6c0", pay_token: mediaPayToken },
        }),
      "Subscribe sends the channel, the plan and the terms the person saw",
      subscribeRequest,
    );
    const paidRowText = await frame
      .locator('.store-row-shop[data-shop="0x0ebac909d31ef0074495e752c0cf4ea49ba13c41"]')
      .textContent();
    assert(
      /Subscribed/.test(paidRowText || "") && !/Subscribe ·/.test(paidRowText || ""),
      "A channel subscribed to from the sheet says Subscribed at once",
      { paidRowText },
    );
    await frame.locator('[data-action="close-detail"]').first().click();
    await frame.locator('.store-row-shop [data-action="open-channel"]').first().click();
    await frame.locator(".channel-detail").waitFor();
    assert(
      /Test CH-3\.0-rc7/.test((await frame.locator(".channel-detail-title").textContent()) || ""),
      "Opening a channel must show its publisher page",
    );
    await frame.locator('[data-action="all-channels"]').click();
    await frame.locator(".store-row-shop").first().waitFor();

    // Without Library in catalog, the My Library shortcut stays hidden.
    assert(
      !(await frame.locator("#media-library-shortcut").isVisible()),
      "My Library shortcut must stay hidden when Library is not available in catalog",
    );


    // Making a listing is Creator's job. The tile that launches it belongs to
    // My listings: Explore is other people's shelf, and adding to that means
    // buying rather than minting.
    await frame.locator('[data-media-tab="explore"]').click();
    await frame.locator(".card:not(.skeleton)").first().waitFor();
    assert(
      (await frame.locator('[data-action="open-creator"]').count()) === 0,
      "Explore must not offer to mint",
    );
    await frame.locator('[data-media-tab="mine"]').click();
    await frame.locator(".card:not(.skeleton)").first().waitFor();
    assert(
      !(await frame.locator("#import-listing").isVisible())
        && !(await frame.locator("#media-toolbar").isVisible()),
      "My listings must hide Explore's Open link bar and filter toolbar",
    );
    const launchesBefore = (await readHomeMessages(page))
      .filter((entry) => entry.type === "home:open-target").length;
    await frame.locator('[data-action="open-creator"]').first().click();
    const afterLaunch = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target");
    assert(
      afterLaunch.length === launchesBefore + 1 && afterLaunch.at(-1)?.target === "creator",
      "Add a video must open Creator through Home, exactly once",
      afterLaunch.at(-1),
    );
    await frame.locator('[data-media-tab="explore"]').click();
    await frame.locator('[data-media-tab="shops"]').click();

    // Search reaches Shops too, and reaches it by name.
    await frame.locator("#search-input").fill("rc7");
    assert(
      (await frame.locator(".store-row-shop").count()) === 1,
      "Search must filter the channel list",
    );
    await frame.locator("#search-input").fill("");
    await frame.locator('[data-media-tab="explore"]').click();
    await frame.locator(".store-row-media").first().waitFor();
    assert(
      await frame.locator("#import-listing").isVisible(),
      "Returning to Explore must restore the shelf and its Add-a-listing control",
    );
    // Sidebar media links stay in the sidebar with none selected on Home apps,
    // while Media link import and filter toolbar stay hidden on Home apps.
    await frame.locator('[data-destination="discover"]').click();
    assert(
      !(await frame.locator("#media-head").isVisible())
        && !(await frame.locator("#media-toolbar").isVisible())
        && (await frame.locator('#media-tabs [aria-selected="true"]').count()) === 0,
      "Leaving for Home apps must clear Media tab selection and hide Media controls",
    );
    await frame.locator('[data-destination="media"]').click();
    await frame.locator(".store-row-media").first().waitFor();

    const mediaPageText = await frame.locator("#store-main").textContent();
    assert(
      !mediaPageText?.includes(mediaCreatorMint)
        && !mediaPageText?.includes(mediaPurchasedMint)
        && !mediaPageText?.includes(mediaAvailableMint),
      "Marketplace must keep mint IDs internal to media actions",
      { mediaPageText },
    );

    const mediaOpenCountBefore = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target").length;
    await ensureCard(mediaCreatorMint);
    await frame.locator(`.store-row-media[data-mint="${mediaCreatorMint}"] .card-actions [data-action="open-media"]`).click();
    const mediaOpenMessagesAfterCreator = await readHomeMessages(page);
    const creatorOpen = mediaOpenMessagesAfterCreator.filter((entry) => entry.type === "home:open-target").at(-1);
    assert(
      mediaOpenMessagesAfterCreator.filter((entry) => entry.type === "home:open-target").length === mediaOpenCountBefore + 1,
      "Marketplace creator media rows must open through Home exactly once",
      mediaOpenMessagesAfterCreator,
    );
    assert(
      creatorOpen?.target === "elacity-player"
        && creatorOpen.homeToken === normalToken
        && JSON.stringify(creatorOpen.query) === JSON.stringify({ mint_id: mediaCreatorMint })
        && JSON.stringify(creatorOpen.keys) === JSON.stringify(["homeToken", "query", "target", "type"]),
      "Marketplace creator media rows must send the exact authorized elacity-player launch command",
      creatorOpen,
    );

    const listCountBeforeBuy = requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/provider/object/list_runtime_custody").length;
    // Buy asks first. Cancelling leaves nothing behind: no request, and the
    // row exactly as it was.
    const buyRequestsBeforeCancel = requestLog.filter((entry) => entry.path === "/api/provider/object/buy").length;
    await ensureCard(mediaAvailableMint);
    await frame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"] [data-action="buy-media"]`).click();
    await frame.locator('[data-action="confirm-buy"]').waitFor();
    // The confirmation opens on Cancel, never on Buy: an Enter or a held
    // key's repeat from the card's Buy must not confirm a spend.
    const confirmFocus = await frame.evaluate(() => ({
      action: document.activeElement?.dataset?.action || "",
      text: document.activeElement?.textContent?.trim() || "",
    }));
    assert(
      confirmFocus.action === "close-detail" && confirmFocus.text === "Cancel",
      "The purchase confirmation must open with focus on Cancel, not on Buy",
      confirmFocus,
    );
    const terms = frame.locator("#detail-content");
    assert(!/0x[0-9a-f]{6}/i.test(await terms.innerText()), "Keep token and seller addresses under Technical details");
    await terms.getByText("Technical details", { exact: true }).click();
    const buyTermsText = await terms.innerText();
    assert(
      /0\.000123 USDC/.test(buyTermsText || "")
        && /0x111111\.\.\.111111/.test(buyTermsText || "")
        && /still listed/.test(buyTermsText || "")
        && /Seller 0x222222\.\.\.222222/.test(buyTermsText || "")
        && /Your wallet asks you to approve the payment/.test(buyTermsText || ""),
      "Marketplace must show what a purchase costs and what happens next before it spends anything",
      { buyTermsText },
    );
    await frame.locator('#detail-content .modal-btn[data-action="close-detail"]').click();
    assert(
      requestLog.filter((entry) => entry.path === "/api/provider/object/buy").length === buyRequestsBeforeCancel,
      "Cancelling the terms must leave the purchase unstarted",
    );

    await ensureCard(mediaAvailableMint);

    await frame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"] [data-action="buy-media"]`).click();
    await frame.locator('[data-action="confirm-buy"]').waitFor();
    const pendingBuyState = await frame.locator('[data-action="confirm-buy"]').evaluate((button) => {
      button.click();
      button.click();
      const activeButton = document.querySelector(`.store-row-media[data-mint="${button.dataset.mint}"] [data-action="buy-media"]`);
      return {
        disabled: activeButton?.disabled === true,
        label: activeButton?.textContent?.trim() || "",
      };
    });
    assert(
      pendingBuyState.disabled && pendingBuyState.label === "Buying...",
      "Marketplace must mark an in-memory media buy as pending before the request settles",
      pendingBuyState,
    );
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/buy", 1);
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/list_runtime_custody", listCountBeforeBuy + 1);
    const buyRequests = requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/provider/object/buy");
    const buyRequest = buyRequests[0];
    assert(
      buyRequests.length === 1
        && buyRequest?.method === "POST"
        && JSON.stringify(buyRequest.body) === JSON.stringify({ mint_id: mediaAvailableMint }),
      "Marketplace rapid media Buy activation must submit one exact typed request",
      buyRequests,
    );
    await ensureCard(mediaAvailableMint);
    await frame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"] .card-actions [data-action="open-media"]`).waitFor();
    const boughtRowText = await frame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"]`).textContent();
    assert(
      /In your library/.test(boughtRowText || "")
        && !/Purchased/.test(boughtRowText || "")
        && !/available/.test(boughtRowText || ""),
      "Marketplace must reload the media list after buy, and the bought copy reads as in the Library with no stock line",
      { boughtRowText },
    );

    // A listing published on another Home arrives by its link. The control
    // belongs to this shelf and appears with it, the link's shape is checked
    // before Runtime is asked, and a verified import puts the item on the
    // shelf without the person reloading anything.
    assert(
      await frame.locator("#import-listing").isVisible(),
      "Marketplace must offer the add-a-listing control on the protected shelf",
    );
    // Both ways the page could ask Runtime about a link: the market listing
    // read it asks first, and the legacy import it falls back to.
    const linkRequestPaths = ["/api/provider/object/import_runtime_custody", "/api/apps/marketplace/listing"];
    const importCountBeforeInvalid = requestLog.filter((entry) => linkRequestPaths.includes(entry.path)).length;
    await frame.locator("#import-listing-uri").fill("https://example.com/not-a-listing");
    await frame.locator("#import-listing-submit").click();
    await frame.locator(".toast").waitFor();
    const invalidImportToast = await frame.locator(".toast").textContent();
    assert(
      /does not look like a listing link/.test(invalidImportToast || ""),
      "Marketplace must refuse a link that is not a listing link",
      { invalidImportToast },
    );
    // A beat for any request the page might still send after the toast.
    await page.waitForTimeout(200);
    assert(
      requestLog.filter((entry) => linkRequestPaths.includes(entry.path)).length === importCountBeforeInvalid,
      "Marketplace must not ask Runtime about a link it already knows is wrong -- neither the listing read nor the import",
    );

    const importedMiss = page.waitForResponse((response) =>
      response.url().endsWith(importedMetadataPath) && response.status() === 404);
    await frame.locator("#import-listing-uri").fill(importedListingUri);
    assert(
      (await frame.locator(".toast.visible.error").count()) === 0
        && !(await frame.locator("#import-listing-uri").getAttribute("aria-invalid")),
      "Editing the listing link must clear its previous validation error",
    );
    await frame.locator("#import-listing-submit").click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/import_runtime_custody", 1);
    const importRequest = requestLog.find(
      (entry) => entry.token === normalToken && entry.path === "/api/provider/object/import_runtime_custody",
    );
    assert(
      importRequest?.method === "POST"
        && JSON.stringify(importRequest.body) === JSON.stringify({ listing_uri: importedListingUri }),
      "Marketplace must send the listing link as the one typed request Runtime verifies",
      importRequest,
    );
    // A verified import opens the live offers for that item before the
    // person can return to the shelf and refresh its missing preview.
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const followUp = requestLog.slice(requestLog.indexOf(importRequest) + 1).find(
      (entry) => entry.token === normalToken && entry.path === "/api/apps/marketplace/listing",
    );
    assert(
      followUp?.body?.start?.item?.ledger === localMediaLedger
        && followUp.body.start.item.token_id === `0x${mediaImportedMint.slice(0, 2)}`,
      "The imported package must open offers for its own ledger and token",
      followUp?.body?.start,
    );
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();
    await frame.locator("#detail-modal:not(.active)").waitFor({ state: "attached" });
    await ensureCard(mediaImportedMint);
    const importedCard = frame.locator(`.store-row-media[data-mint="${mediaImportedMint}"]`);
    await importedCard.locator('[data-action="buy-media"]').waitFor();
    await importedMiss;
    assert(await importedCard.locator('[data-action="play-preview"]').count() === 0,
      "A missing document must leave Buy available without a preview");
    state[normalToken].importedMetadataReady = true;
    await frame.locator('[data-action="refresh-media"]').click();
    await importedCard.locator(`[data-action="play-preview"][data-preview-cid="${importedPreviewCid}"]`).waitFor();
    assert(requestLog.filter((entry) => entry.path === importedMetadataPath && entry.token === normalToken).length === 2,
      "Refresh must retry a failed metadata read exactly once");
    const importedRowText = await importedCard.textContent();
    assert(
      // The control says what it does: an item this Home does not hold is
      // bought, and one it holds is opened.
      /Imported Video/.test(importedRowText || "") && /Buy/.test(importedRowText || ""),
      "An imported listing must reach the shelf with a control that buys it",
      { importedRowText },
    );
    assert(
      (await frame.locator("#import-listing-uri").inputValue()) === "",
      "Marketplace must clear the link field once the listing is added",
    );

    // A shared asset link is not necessarily a listing Runtime already
    // recognises by the old path: it may be a live `ListingObject`, which
    // opens the offer sheet directly (task-9-brief) rather than importing
    // anything onto this Home's own shelf.
    await frame.locator("#import-listing-uri").fill(marketAssetLink);
    await frame.locator("#import-listing-submit").click();
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const offerRowCount = await frame.locator("#detail-modal .offer-row").count();
    assert(offerRowCount === 2, "Pasting an asset link must open the offer sheet with one row per live offer", { offerRowCount });
    // Back takes initial focus, so Enter cannot spend.
    const inPage = await frame.evaluate(() => {
      const back = document.activeElement;
      return back?.dataset.action === "close-detail" && back.textContent.includes("Back")
        && back.closest("main, [role=main]") && !back.closest("[role=dialog]")
        && !document.querySelector("#store-main").checkVisibility();
    });
    assert(inPage, "Item details must open as a page with focus on Back");
    const previewButton = frame.locator('#detail-modal.active [data-action="play-preview"]');
    const previewPath = `/content/${marketAssetLinkCid}/preview.mp4`;
    const previewRequests = () => requestLog.filter((entry) => entry.path === previewPath);
    const paymentRequests = () => requestLog.filter((entry) =>
      ["/api/provider/object/buy", "/api/provider/object/buy_offer"].includes(entry.path)).length;
    const paymentsBeforePreview = paymentRequests();
    await previewButton.waitFor();
    assert(previewRequests().length === 0, "Opening the listing must not fetch the preview");
    await previewButton.press("Enter");
    const inlineRetry = frame.locator("#detail-modal.active .offer-preview-stage [data-retry-preview]");
    await inlineRetry.waitFor();
    assert(previewRequests().length === 1 && previewRequests()[0].token === normalToken,
      "Preview must read only the advertised clip with the current Home token");
    await inlineRetry.press("Escape");
    await frame.locator("#detail-modal.active .offer-preview-stage.is-playing").waitFor({ state: "detached" });
    assert(paymentRequests() === paymentsBeforePreview
      && await previewButton.evaluate((button) => button === document.activeElement),
      "Closing a failed preview returns to the same listing without starting a purchase");
    // Each offer names a distinct seller and price. Reveal the complete address on demand.
    const sellerRow = frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerA}"]`);
    const sellerInfo = sellerRow.locator("summary");
    assert(await sellerRow.getByRole("button", { name: "Buy from Seller 1 for 3 USDC" }).count() === 1
      && !/0x[0-9a-f]{4}/i.test(await sellerRow.innerText()), "Buy must identify the seller and price without reading a wallet address");
    await sellerInfo.press("Enter");
    assert((await sellerRow.innerText()).includes(marketSellerA), "Seller details must show the exact address");
    await sellerInfo.press("Enter");
    assert(paymentRequests() === paymentsBeforePreview && !(await sellerRow.innerText()).includes(marketSellerA),
      "Inspecting a seller cannot start a purchase");
    for (const [width, height] of [[1440, 900], [1040, 714], [844, 390], [390, 844], [320, 568]]) {
      await page.setViewportSize({ width, height });
      await setPhoneFormFactor(frame, width < 500);
      await waitForFrameWidth(frame, width);
      await frame.waitForFunction(height => innerHeight === height, height);
      const geometry = await frame.locator("#detail-modal").evaluate(view => {
        const reachable = selector => {
          const node = view.querySelector(selector);
          const rect = node.getBoundingClientRect();
          return node.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
        };
        const box = selector => view.querySelector(selector).getBoundingClientRect();
        const buy = box('[data-action="buy-offer"]');
        const title = box("h1");
        return {
          reachable: reachable(".listing-back") && reachable('[data-action="buy-offer"]'),
          ordered: box(".offer-preview-stage").bottom <= title.top && title.bottom <= buy.top,
          fits: view.scrollWidth <= view.clientWidth + 1 && buy.right <= view.getBoundingClientRect().right + 1,
          visible: buy.bottom <= innerHeight + 1 && box(".offer-row-price").bottom <= innerHeight + 1,
          nestedScroll: [...view.querySelectorAll("*")].some(node =>
            /auto|scroll/.test(getComputedStyle(node).overflowY) && node.scrollHeight > node.clientHeight + 1),
        };
      });
      assert(geometry.reachable && geometry.ordered && geometry.fits && geometry.visible && !geometry.nestedScroll,
        "Preview, title and first purchase must fit on one page without nested scrolling", { width, height, geometry });
      if (process.env.PROOF_DIR) {
        await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
        await page.screenshot({ animations: "disabled", path: process.env.PROOF_DIR + "/item-" + width + ".png" });
      }
    }
    await page.setViewportSize({ width: 1280, height: 900 });
    await setPhoneFormFactor(frame, false);
    const offerPrices = await frame.locator("#detail-modal .offer-row-price").evaluateAll(
      (nodes) => nodes.map((node) => node.textContent?.trim() || ""),
    );
    assert(
      offerPrices.some((text) => /\b3 USDC\b/.test(text)) && offerPrices.some((text) => /\b2 USDC\b/.test(text)),
      "The offer sheet must show each live offer's own price",
      offerPrices,
    );

    // A seller whose offer is simply gone (`current: null`) loses its Buy
    // control, without its row vanishing -- and, unlike the case below, there
    // is nothing left to press a second time.
    const buyOfferRequestsBefore = requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").length;
    await frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerB}"] [data-action="buy-offer"]`).click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/buy_offer", buyOfferRequestsBefore + 1);
    await frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerB}"]:has-text("This offer is no longer available")`).waitFor();
    assert(
      (await frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerB}"] [data-action="buy-offer"]`).count()) === 0,
      "A terms_changed answer of current: null must leave that row's Buy gone, not clickable",
    );
    // A gone offer says only that (UI-I3): no quantity it no longer has, no
    // "new terms" it never got, and no invitation to review and confirm.
    const goneRowText = await frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerB}"]`).textContent();
    const goneSheetText = await frame.locator("#detail-modal").textContent();
    assert(
      !/\d+ available|new terms|\b2 USDC\b/.test(goneRowText || "")
        && !/Review and confirm/.test(goneSheetText || "")
        && (await frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerB}"].offer-row-changed`).count()) === 0,
      "A gone offer's row must say it is no longer available and nothing that contradicts it",
      { goneRowText, goneSheetText },
    );
    const toastAfterGone = await frame.locator(".toast").textContent().catch(() => "");
    assert(!/Bought/.test(toastAfterGone || ""), "An offer going away must never be shown as a successful purchase", { toastAfterGone });

    // A seller who moved their terms between the sheet opening and Buy being
    // pressed is answered `terms_changed`: the sheet re-renders with the
    // fresh terms, and nothing here retries on its own or claims success.
    const buyOfferRequestsBeforeA = requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").length;
    await frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerA}"] [data-action="buy-offer"]`).click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/buy_offer", buyOfferRequestsBeforeA + 1);
    const buyOfferRequest = requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").at(-1);
    assert(
      buyOfferRequest?.method === "POST"
        && buyOfferRequest.body?.seller === marketSellerA
        && buyOfferRequest.body?.asset_uri === marketAssetLink
        // `agreed.quantity` is always "0x1" in this slice (shared-context.md
        // §5.2) -- never the seller's own available quantity ("0x3").
        && JSON.stringify(buyOfferRequest.body?.agreed) === JSON.stringify({ price: "0x2dc6c0", pay_token: mediaPayToken, quantity: "0x1" }),
      "Buying an offer must send the item, the seller and exactly the agreed terms, with agreed.quantity fixed at 0x1",
      buyOfferRequest,
    );
    await frame.locator("#detail-modal .offer-row-changed").waitFor();
    const termsChangedText = await frame.locator("#detail-modal").textContent();
    assert(
      /The seller changed the terms\. Review and confirm\./.test(termsChangedText || "")
        && /\b5 USDC\b/.test(termsChangedText || ""),
      "A terms_changed answer must re-render the sheet with the seller's fresh terms",
      { termsChangedText },
    );
    // The change is announced (UI-I4): the note is a status region, and the
    // repaint hands focus back to the control the person just pressed
    // rather than dropping it to the page behind the sheet.
    const termsNoteInStatus = await frame
      .locator('#detail-modal [role="status"]', { hasText: "The seller changed the terms. Review and confirm." })
      .count();
    const focusAfterTermsChanged = await frame.evaluate(() => ({
      seller: document.activeElement?.closest(".offer-row")?.dataset.seller || "",
      tag: document.activeElement?.tagName || "",
    }));
    assert(
      termsNoteInStatus === 1 && focusAfterTermsChanged.seller === marketSellerA && focusAfterTermsChanged.tag === "BUTTON",
      "A terms_changed note must be a status region, and focus must return to the same seller's control after the repaint",
      { termsNoteInStatus, focusAfterTermsChanged },
    );
    // The in-sheet note is repainted; the persistent toast is what a screen
    // reader is told.
    await waitForToastText(frame, "The seller changed the terms. Review and confirm.");
    const toastAfterTermsChanged = await frame.locator(".toast").textContent().catch(() => "");
    assert(
      !/Bought/.test(toastAfterTermsChanged || ""),
      "A terms_changed answer must never be shown as a successful purchase",
      { toastAfterTermsChanged },
    );
    // The row still offers Buy, for a person to confirm the new terms by
    // hand -- what must never happen is this page pressing it for them.
    await page.waitForTimeout(300);
    assert(
      requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").length === buyOfferRequestsBeforeA + 1,
      "A terms_changed answer must never be retried automatically",
    );

    // Pressing Buy again on the re-rendered row must send exactly the fresh
    // terms Runtime just re-read -- never the superseded ones the first
    // press was refused for.
    await frame.locator(`#detail-modal .offer-row[data-seller="${marketSellerA}"] [data-action="buy-offer"]`).click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/buy_offer", buyOfferRequestsBeforeA + 2);
    const secondBuyOfferRequest = requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").at(-1);
    assert(
      JSON.stringify(secondBuyOfferRequest?.body?.agreed) === JSON.stringify({ price: "0x4c4b40", pay_token: mediaPayToken, quantity: "0x1" }),
      "A second Buy on the re-rendered row must send the new price, never the terms Runtime already refused",
      secondBuyOfferRequest,
    );
    await frame.waitForFunction(() => /Bought/.test(document.querySelector(".toast")?.textContent || ""));
    // Adopted: only now is it in this Home's Library (UI-I2).
    const adoptedToast = await frame.locator(".toast").textContent();
    assert(
      adoptedToast === "Bought. The item is in your Library.",
      "An adopted market purchase must say it is in the Library",
      { adoptedToast },
    );
    assert(
      await frame.locator('#detail-modal.active [data-action="open-catalog-item"]').count() === 1
        && await frame.locator('#detail-modal.active [data-action="buy-offer"]').count() === 0,
      "A completed purchase must keep the sheet open with a primary Open button and no remaining Buy buttons",
    );
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();

    // Readability is advisory (shared-context.md D8): a foreign asset still
    // opens the same sheet, and says only where it opens.
    await frame.locator("#import-listing-uri").fill(marketForeignAssetLink);
    await frame.locator("#import-listing-submit").click();
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const foreignSheetText = await frame.locator("#detail-modal").textContent();
    assert(await previewButton.count() === 0, "An older listing must not inherit another listing’s preview");
    assert(
      /Opens on ela\.city/.test(foreignSheetText || ""),
      "A foreign listing's sheet must say it opens on ela.city",
      { foreignSheetText },
    );
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();

    // Task 10: Explore's own Buy reaches the same sheet through the chain's
    // own key -- never an account, never a mint this Home does not hold.
    await frame.locator('[data-media-tab="explore"]').click();
    await frame.locator('.card-title:text-is("Someone Else\'s Film")').waitFor();
    const exploreFilmCard = frame.locator('.card:has(.card-title:text-is("Someone Else\'s Film"))');
    const filmBuy = exploreFilmCard.locator('.card-actions > [data-action="buy-listing"]');
    await filmBuy.waitFor();
    const filmListingRequests = () => requestLog.filter((entry) =>
      entry.path === "/api/apps/marketplace/listing"
      && entry.token === normalToken
      && entry.body?.start?.item?.ledger === marketExploreLedger
      && entry.body?.start?.item?.token_id === marketExploreTokenId);
    const listingRequestsBeforeExplore = filmListingRequests().length;
    // The row names no live offer, so the person's click reads the listing;
    // the read is held to watch the card while it works.
    state[normalToken].exploreListingBarrier = createBarrier();
    await filmBuy.click();
    await filmBuy.and(exploreFilmCard.locator('[aria-busy="true"]')).waitFor();
    // While the listing is read the card says it is working, and a second
    // press asks nothing more (UI-M11).
    const exploreBuyBusy = await exploreFilmCard.locator('.card-actions > [data-action="buy-listing"]').getAttribute("aria-busy");
    // A press on a control marked busy still reaches the page's handler.
    await exploreFilmCard.locator('.card-actions > [data-action="buy-listing"]').dispatchEvent("click");
    await page.waitForTimeout(200);
    assert(
      exploreBuyBusy === "true" && await filmBuy.isDisabled()
        && filmListingRequests().length === listingRequestsBeforeExplore + 1,
      "Explore's Buy must show it is busy while the listing is read, and a second press must not read it again",
      { exploreBuyBusy },
    );
    state[normalToken].exploreListingBarrier.release();
    const exploreListingRequest = filmListingRequests().at(-1);
    assert(
      exploreListingRequest?.method === "POST"
        && JSON.stringify(exploreListingRequest.body) === JSON.stringify({
          start: { item: { ledger: marketExploreLedger, token_id: marketExploreTokenId } },
        }),
      "Explore's Buy must request the listing by the row's own ledger and token id, and nothing else",
      exploreListingRequest,
    );
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(
      (await frame.locator("#detail-modal .offer-row").count()) === 1,
      "Explore's Buy must open the same offer sheet a pasted link opens",
    );

    assert(await filmBuy.isEnabled() && await filmBuy.getAttribute("aria-busy") === null,
      "Buy must become available again after its listing read");

    // Cross-item race: this seller's offer never answers past `wait`, so
    // starting a buy on it and closing the sheet leaves a poll loop running
    // in the background. What it must never do is repaint whatever sheet is
    // open by the time its next tick lands -- proven here by opening a
    // different item's sheet and letting a tick pass over it undisturbed.
    const offerRequests = () => requestLog.filter((entry) =>
      entry.path === "/api/provider/object/buy_offer" && entry.token === normalToken);
    const exploreBuyOfferRequestsBefore = offerRequests().length;
    await frame.locator('#detail-modal .offer-row [data-action="buy-offer"]').click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/buy_offer", exploreBuyOfferRequestsBefore + 1);
    const explorePoll = JSON.stringify(offerRequests().at(-1).body);
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();

    await frame.locator("#import-listing-uri").fill(marketForeignAssetLink);
    await frame.locator("#import-listing-submit").click();
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const foreignSheetTextBeforeTick = await frame.locator("#detail-modal").textContent();
    // Longer than marketplace.js's own `BUY_POLL_MS` (4000ms), so at least
    // one background tick for the Explore item has landed by the time this
    // reads the foreign item's sheet again.
    await page.waitForTimeout(4500);
    const foreignSheetTextAfterTick = await frame.locator("#detail-modal").textContent();
    assert(
      offerRequests().filter((entry) => JSON.stringify(entry.body) === explorePoll).length >= 2
        && foreignSheetTextAfterTick === foreignSheetTextBeforeTick
        && /Opens on ela\.city/.test(foreignSheetTextAfterTick || "")
        && (await frame.locator("#detail-modal .offer-row").count()) === 1,
      "A background buy still polling for one item must never repaint another item's open sheet",
      { foreignSheetTextBeforeTick, foreignSheetTextAfterTick },
    );
    await frame.locator('#detail-modal [data-action="close-detail"]').first().click();

    // --- The market sheet, answer by answer ------------------------------
    const pasteLink = async (link) => {
      await frame.locator("#import-listing-uri").fill(link);
      await frame.locator("#import-listing-submit").click();
    };
    const waitForToast = async (text) => {
      await frame.waitForFunction(
        (expected) => document.querySelector(".toast")?.textContent === expected,
        text,
      );
    };
    const pendingAdoptionToast = "Bought. Use Download copy to add it to your Library here.";
    const offerRow = (seller) => frame.locator(`#detail-modal .offer-row[data-seller="${seller}"]`);
    // One item's purchases. The Explore film's buy keeps polling in the
    // background, so a page-wide count can tick during a step about another
    // item.
    const itemBuyOfferCount = (tokenId) => requestLog.filter(
      (entry) => entry.path === "/api/provider/object/buy_offer" && entry.body?.item?.token_id === tokenId,
    ).length;
    const buyOfferCount = () => offerRequests().filter((entry) => JSON.stringify(entry.body) !== explorePoll).length;
    const pressBuy = async (seller) => {
      const before = offerRequests().length;
      await offerRow(seller).locator('[data-action="buy-offer"]').click();
      await waitForRequestCount(requestLog, normalToken, "/api/provider/object/buy_offer", before + 1);
    };
    const closeSheet = async () => {
      await frame.locator('#detail-modal [data-action="close-detail"]').first().click();
    };

    // A foreign item bought is not in this Home's Library (UI-I2).
    await pasteLink(marketForeignAssetLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    await pressBuy(marketSellerA);
    await waitForToast("Bought. It opens on ela.city.");
    await closeSheet();

    // `ipfs://<cid>/<file>` is the folder's link with a file named inside
    // it: the page asks for the folder (UI-M16).
    const listingCountBeforeIpfs = requestLog.filter((entry) => entry.path === "/api/apps/marketplace/listing").length;
    await pasteLink(`ipfs://${marketAssetLinkCid}/metadata.json`);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const ipfsListingRequest = requestLog.filter((entry) => entry.path === "/api/apps/marketplace/listing").at(-1);
    assert(
      requestLog.filter((entry) => entry.path === "/api/apps/marketplace/listing").length === listingCountBeforeIpfs + 1
        && JSON.stringify(ipfsListingRequest?.body) === JSON.stringify({ start: { token_uri: `elastos://${marketAssetLinkCid}` } }),
      "An ipfs:// link naming a file in the folder must be normalized to the folder elastos:// link",
      ipfsListingRequest,
    );
    await closeSheet();

    // A site link names an item. Home resolves it and the buyer chooses an offer.
    const siteLink = `https://base.ela.city/cinema/view/${firstLoadMarketItem.ledger}`;
    const beforeLink = requestLog.length;
    await pasteLink(`${siteLink}/4`);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const lookup = requestLog.slice(beforeLink).filter(entry =>
      entry.path === "/api/apps/marketplace/listing");
    assert(
      lookup.length === 1 && lookup[0].body.start.item?.ledger === firstLoadMarketItem.ledger
        && lookup[0].body.start.item.token_id === firstLoadMarketItem.tokenId,
      "Open link asks Home for the ledger and token from the site link", lookup,
    );
    await closeSheet();
    await pasteLink(`${siteLink}/42`);
    await frame.locator("#import-listing-submit:enabled").waitFor();
    assert(
      !(await frame.locator("#detail-modal.active").isVisible())
        && await frame.locator("#import-listing-uri").inputValue() === `${siteLink}/42`
        && await frame.locator("#toast").textContent() === "That link doesn’t match this item.",
      "A different item cannot replace the one the buyer asked for. Keep the link for correction.",
    );

    // Each `/listing` refusal is worded for a person (UI-M8, UI-M15).
    for (const [link, toast] of [
      [marketMismatchLink, "That link doesn’t match this item."],
      [marketUnboundLink, "This isn’t an item this market can sell."],
      [marketUnavailableLink, "The market couldn’t be reached. Try again."],
      [marketInvalidStartLink, "This listing could not be opened right now."],
    ]) {
      await pasteLink(link);
      await waitForToast(toast);
    }
    assert(
      !(await frame.locator("#detail-modal").evaluate((node) => node.classList.contains("active"))),
      "A refused listing read must not open a sheet",
    );

    // Readability unknown and kid null (R46): the sheet says nothing about
    // where the item opens, every Buy stays enabled, and the request names
    // no kid. A Buy refused as unavailable says the market could not be
    // reached, not that the purchase failed (R48).
    await pasteLink(marketUnknownLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const unknownSheet = await frame.locator("#detail-modal").evaluate((node) => ({
      text: node.textContent || "",
      buys: [...node.querySelectorAll('[data-action="buy-offer"]')]
        .map((button) => button.getAttribute("aria-disabled") || ""),
    }));
    assert(
      !/Opens on ela\.city|Not yet verified to open here/.test(unknownSheet.text)
        && unknownSheet.buys.length === 2
        && unknownSheet.buys.every((disabled) => disabled === ""),
      "An item of unknown readability must say nothing about where it opens and keep every Buy enabled",
      unknownSheet,
    );
    await pressBuy(marketSellerUnreachable);
    await waitForToast("The market couldn’t be reached. Try again.");
    const unreachableRequest = requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").at(-1);
    assert(
      unreachableRequest?.body?.item && !("kid" in unreachableRequest.body.item)
        && (await offerRow(marketSellerUnreachable).locator('[data-action="buy-offer"]').count()) === 1,
      "A Buy of an item whose kid is null must name no kid, and a Buy refused as unavailable must stay pressable",
      unreachableRequest,
    );
    await closeSheet();
    await pasteLink(marketScenarioLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    state[normalToken].expiredHandoffSeller = marketSellerDeclined;
    await pressBuy(marketSellerDeclined);
    await frame.locator(".offer-sheet-status").getByText(expiredHandoffMessage).waitFor();
    const afterExpiredHandoff = itemBuyOfferCount("0x3c");
    await page.waitForTimeout(200);
    assert(
      itemBuyOfferCount("0x3c") === afterExpiredHandoff
        && await offerRow(marketSellerDeclined).locator('[data-action="buy-offer"]').textContent() === "Check status",
      "An expired handoff keeps the purchase open for a status check",
    );
    delete state[normalToken].expiredHandoffSeller;
    await pressBuy(marketSellerDeclined);
    await waitForToast("You declined this in your wallet.");
    await closeSheet();
    await pasteLink(marketUnknownLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    await pressBuy(marketSellerUnknownOk);
    await waitForToast("Bought. The item is in your Library.");
    await closeSheet();

    // The scenario item: one seller per typed refusal.
    await pasteLink(marketScenarioLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const scenarioText = await frame.locator("#detail-modal").textContent();
    const unknownTokenTitle = await offerRow(marketSellerDeclined).locator(".offer-row-price").getAttribute("title");
    assert(
      /Showing the first 32 sellers\./.test(scenarioText || "")
        && (unknownTokenTitle || "").includes(marketUnknownPayToken),
      "A truncated offer list must say so, and an unknown pay token must be named in the price's title",
      { scenarioText, unknownTokenTitle },
    );
    for (const [seller, toast] of [
      [marketSellerOwn, "You can’t buy your own offer."],
      [marketSellerMismatch, "This listing no longer matches the item."],
      [marketSellerDeclined, "You declined this in your wallet."],
    ]) {
      await pressBuy(seller);
      await waitForToast(toast);
    }
    await pressBuy(marketSellerOwned);
    await waitForToast("You already own this.");
    const ownedSheetText = await frame.locator("#detail-modal").textContent();
    const ownedBuyButtons = await frame.locator('#detail-modal [data-action="buy-offer"]').count();
    assert(
      /You own this/.test(ownedSheetText || "") && ownedBuyButtons === 0,
      "already_owned must transition the offer sheet to owned state and remove stale Buy controls",
      { ownedSheetText, ownedBuyButtons },
    );
    await closeSheet();
    await pasteLink(marketScenarioLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();

    // A buy whose answer is still on its way holds every other seller's Buy
    // (UI-DEF1), and its answer lands on the sheet that is showing -- even
    // one closed and reopened onto a fresh listing meanwhile (UI-DEF2).
    await pressBuy(marketSellerSlow);
    await closeSheet();
    await pasteLink(marketScenarioLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const lockedWhileSlow = await frame.locator("#detail-modal .offer-row").evaluateAll((rows) => rows.map((row) => ({
      seller: row.dataset.seller,
      buy: row.querySelectorAll('[data-action="buy-offer"]').length,
      text: row.textContent || "",
    })));
    assert(
      lockedWhileSlow.every((row) => row.buy === 0)
        && lockedWhileSlow.filter((row) => row.seller !== marketSellerSlow)
          .every((row) => /Another purchase of this item is in progress/.test(row.text)),
      "While one seller's purchase runs, every other seller's Buy must be held and say why",
      lockedWhileSlow,
    );
    await offerRow(marketSellerSlow).locator("button").focus();
    state[normalToken].slowBuyBarrier.release();
    await frame.locator('#detail-modal [role="status"]', { hasText: "The seller changed the terms. Review and confirm." }).waitFor();
    const slowRowText = await offerRow(marketSellerSlow).textContent();
    const focusAfterSlow = await frame.evaluate(() => document.activeElement?.closest(".offer-row")?.dataset.seller || "");
    assert(
      /\b8 USDC\b/.test(slowRowText || "") && !/\b6 USDC\b/.test(slowRowText || "") && /new terms/.test(slowRowText || ""),
      "New terms answered after the sheet was reopened must reach the reopened sheet, not only the closed one",
      { slowRowText },
    );
    assert(
      focusAfterSlow === marketSellerSlow,
      "The repaint must hand focus back to the same seller's control",
      { focusAfterSlow },
    );

    // Another purchase of this item is already recorded, for a different
    // seller at different terms (R28): the recorded seller's row is marked as
    // the one in progress, every other Buy is held and says why, and
    // Continue resumes it on exactly the recorded terms.
    await pressBuy(marketSellerRace);
    await frame.locator(`#detail-modal .offer-row-in-progress[data-seller="${marketSellerRecorded}"]`).waitFor();
    await waitForToast("Another purchase of this item is in progress.");
    const afterRace = await frame.locator("#detail-modal .offer-row").evaluateAll((rows) => rows.map((row) => ({
      seller: row.dataset.seller,
      inProgress: row.classList.contains("offer-row-in-progress"),
      buy: [...row.querySelectorAll('[data-action="buy-offer"]')].map((node) => node.textContent?.trim()),
      text: row.textContent || "",
    })));
    const recordedRow = afterRace.find((row) => row.seller === marketSellerRecorded);
    assert(
      recordedRow?.inProgress
        && /Purchase in progress/.test(recordedRow.text)
        && /\b4 USDC\b/.test(recordedRow.text)
        && JSON.stringify(recordedRow.buy) === JSON.stringify(["Continue"])
        && afterRace.filter((row) => row.seller !== marketSellerRecorded).every((row) =>
          row.buy.length === 0 && !row.inProgress && /Another purchase of this item is in progress/.test(row.text)),
      "attempt_in_progress must mark the recorded seller's row and hold every other row's Buy",
      afterRace,
    );
    await pressBuy(marketSellerRecorded);
    const continueRequest = requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").at(-1);
    assert(
      continueRequest?.body?.seller === marketSellerRecorded
        && JSON.stringify(continueRequest.body?.agreed) === JSON.stringify({ price: marketRecordedOffer.price, pay_token: mediaPayToken, quantity: "0x1" }),
      "Continue must resume the recorded purchase on exactly the recorded terms",
      continueRequest,
    );
    // Bought, and adoption still pending (UI-I2, R45): the toast names the
    // control that finishes it rather than promising it arrives by itself.
    await waitForToast(pendingAdoptionToast);
    await closeSheet();

    // R44: after a reload the page learns of a recorded purchase only from
    // `attempt_in_progress`, and that purchase's seller may no longer list
    // the item. Its row still appears, on the recorded terms, with Continue,
    // because only a press on exactly those terms moves it on.
    await pasteLink(marketGoneRecordedLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(
      (await offerRow(marketSellerRecorded).count()) === 0,
      "The recorded seller must start with no row on this sheet",
    );
    // Another account opens the same item before Runtime answers the first.
    // It sees only its own actions, even after the old response arrives.
    // Both reads name their account (`access_subject`): a sheet that names
    // none shares the purchase with one that does, by design.
    await closeSheet();
    const firstAccount = marketGoneRecordedListingFixture();
    firstAccount.access_subject = "ab".repeat(16);
    state[normalToken].refreshedListing = firstAccount;
    await pasteLink(marketGoneRecordedLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const delayed = createBarrier();
    state[normalToken].recordedBarrier = delayed;
    const late = page.waitForResponse(r => r.url().endsWith("/api/provider/object/buy_offer"));
    await pressBuy(marketSellerGoneOther);
    await closeSheet();
    const switched = marketGoneRecordedListingFixture();
    switched.access_subject = "bc".repeat(16);
    state[normalToken].refreshedListing = switched;
    await pasteLink(marketGoneRecordedLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const newBuyer = offerRow(marketSellerGoneOther).locator('[data-action="buy-offer"]');
    const freshControls = await newBuyer.count() === 1 && await newBuyer.textContent() === "Buy";
    delayed.release();
    await (await late).finished();
    delete state[normalToken].recordedBarrier;
    await closeSheet();
    await pasteLink(marketGoneRecordedLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(freshControls && await newBuyer.count() === 1 && await newBuyer.textContent() === "Buy"
      && await offerRow(marketSellerRecorded).count() === 0,
      "An account change must isolate pending actions and the delayed answer");
    await closeSheet();
    // View can show the seller while ownership is uncertain. Only an
    // explicit retry fetches the current offer and balance for this buyer.
    switched.access_unknown = true;
    await pasteLink(marketGoneRecordedLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const retryAccess = frame.getByRole("button", { name: "Check access", exact: true });
    assert(await newBuyer.count() === 0 && await retryAccess.count() === 1,
      "An unresolved access check offers a retry before Buy");
    delete switched.access_unknown;
    switched.buyer_balances = [{ pay_token: switched.offers[0].pay_token, balance: "0x1e8480" }];
    const accessBefore = itemBuyOfferCount("0x3f");
    await retryAccess.click();
    await newBuyer.waitFor();
    assert((await offerRow(marketSellerGoneOther).innerText()).includes("You have 2 USDC")
      && itemBuyOfferCount("0x3f") === accessBefore, "Checking access reads the balance without buying");
    await closeSheet();
    delete state[normalToken].refreshedListing;
    await pasteLink(marketGoneRecordedLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    await pressBuy(marketSellerGoneOther);
    await frame.locator(`#detail-modal .offer-row-in-progress[data-seller="${marketSellerRecorded}"]`).waitFor();
    await waitForToast("Another purchase of this item is in progress.");
    const goneRecordedRows = await frame.locator("#detail-modal .offer-row").evaluateAll((rows) => rows.map((row) => ({
      seller: row.dataset.seller,
      buy: [...row.querySelectorAll('[data-action="buy-offer"]')].map((node) => node.textContent?.trim()),
      text: row.textContent || "",
    })));
    const goneRecordedRow = goneRecordedRows.find((row) => row.seller === marketSellerRecorded);
    const goneOtherRow = goneRecordedRows.find((row) => row.seller === marketSellerGoneOther);
    assert(
      goneRecordedRows.length === 2
        && /Purchase in progress/.test(goneRecordedRow?.text || "")
        && /\b4 USDC\b/.test(goneRecordedRow?.text || "")
        && JSON.stringify(goneRecordedRow?.buy) === JSON.stringify(["Continue"])
        && goneOtherRow?.buy.length === 0
        && /Another purchase of this item is in progress/.test(goneOtherRow?.text || ""),
      "A recorded purchase whose seller no longer lists the item must still offer Continue on its recorded terms",
      goneRecordedRows,
    );
    assert(
      await frame.evaluate(() => document.activeElement?.dataset?.action !== "buy-offer"),
      "The repaint must not move focus onto a control that spends money",
    );
    // The final live offer disappears while this sheet is closed. The
    // buyer still has one recorded purchase to finish on the same item.
    await closeSheet();
    const empty = marketGoneRecordedListingFixture();
    empty.offers = [];
    state[normalToken].refreshedListing = empty;
    const beforeReopen = itemBuyOfferCount("0x3f");
    await pasteLink(marketGoneRecordedLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    const resumeGone = offerRow(marketSellerRecorded).locator('[data-action="buy-offer"]');
    await resumeGone.waitFor();
    assert(await resumeGone.count() === 1 && await resumeGone.textContent() === "Continue"
      && await frame.locator('#detail-modal [data-action="buy-offer"]').count() === 1
      && itemBuyOfferCount("0x3f") === beforeReopen,
      "Reopening a sold-out listing must keep Continue without starting a purchase");
    delete state[normalToken].refreshedListing;
    await pressBuy(marketSellerRecorded);
    const goneContinueRequest = requestLog.filter((entry) => entry.path === "/api/provider/object/buy_offer").at(-1);
    assert(
      goneContinueRequest?.body?.seller === marketSellerRecorded
        && goneContinueRequest.body?.item?.ledger === `0x${"9".repeat(40)}`
        && JSON.stringify(goneContinueRequest.body?.agreed) === JSON.stringify({ price: marketRecordedOffer.price, pay_token: mediaPayToken, quantity: "0x1" }),
      "Continue on a recorded purchase with no live row must send exactly the recorded seller and terms",
      goneContinueRequest,
    );
    await waitForToast(pendingAdoptionToast);
    await closeSheet();

    // A purchase in progress through the other path names no seller: the
    // sheet says so as a whole, and holds every Buy.
    await pasteLink(marketNullRaceLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    // Unverified is advisory: said, and still buyable.
    assert(
      /Not yet verified to open here/.test((await frame.locator("#detail-modal").textContent()) || "")
        && (await frame.locator('#detail-modal [data-action="buy-offer"]').count()) === 2,
      "An unverified listing's sheet must say so and still offer its Buys",
    );
    await pressBuy(marketSellerNullRace);
    await frame.locator('#detail-modal [role="status"]', { hasText: "Another purchase of this item is in progress." }).waitFor();
    assert(
      (await frame.locator('#detail-modal [data-action="buy-offer"]').count()) === 0,
      "attempt_in_progress naming no seller must hold every Buy on the sheet",
    );
    await closeSheet();
    // A fresh listing read re-asks Runtime instead of keeping the hold: the
    // sheet offers Buy again, and Runtime answers again if it is still live.
    await pasteLink(marketNullRaceLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    assert(
      (await frame.locator('#detail-modal [data-action="buy-offer"]').count()) === 2
        && !/Another purchase of this item is in progress/.test((await frame.locator("#detail-modal").textContent()) || ""),
      "A sheet reopened from a fresh listing read must offer Buy again rather than keep an earlier hold",
    );
    await closeSheet();

    // An item this Home already holds, or listed, is not offered for sale
    // to it again (UI-I1). A copy this Home bought can always be fetched
    // again with Download copy (R45); an item this Home listed cannot.
    // A bought item's sheet shows what the item is instead of who else
    // sells it: offers are for a person who does not own it yet.
    for (const [link, copy, downloads, offerLists] of [
      [marketPurchasedLink, "You own this.", 1, 0],
      [marketCreatorLink, "You listed this.", 0, 1],
    ]) {
      await pasteLink(link);
      await frame.locator("#detail-modal.active .modal-body").waitFor();
      await frame.locator(`#detail-modal.active ${offerLists ? ".offer-list" : ".item-properties"}`).waitFor();
      const heldStatus = await frame.locator('#detail-modal [role="status"]').textContent();
      const heldControls = await frame.locator("#detail-modal .offer-row button").count();
      const heldDownloads = await frame.locator('#detail-modal [data-action="download-market-copy"]').count();
      const heldOfferLists = await frame.locator("#detail-modal .offer-list").count();
      const heldFocus = await frame.evaluate(() => document.activeElement?.dataset?.action || "");
      assert(
        (heldStatus || "").includes(copy) && heldControls === 0 && heldDownloads === downloads
          && heldOfferLists === offerLists,
        "A sheet for an item this Home holds or listed must say so and offer no Buy; a held copy offers Download copy and no offers",
        { link, heldStatus, heldControls, heldDownloads, heldOfferLists },
      );
      assert(heldFocus === "close-detail", "A held item's sheet must open on Close", { link, heldFocus });
      if (!offerLists) {
        const technical = frame.locator("#detail-modal .item-properties details");
        assert(!await technical.locator("dl").isVisible(), "Keep item identifiers behind Technical details");
        await technical.locator("summary").click();
        await technical.locator("dl").waitFor();
        const heldProperties = await itemProperties();
        assert(
          heldProperties.Title?.text === "Held purchased"
            && heldProperties.KID?.title === marketListingKid
            && heldProperties.KID?.text !== marketListingKid
            && heldProperties["Token ID"]?.text === "0x3e"
            && heldProperties.Opens?.text === "Opens here",
          "A bought item's sheet names its chain item and KID, shortened with the full value in its title",
          heldProperties,
        );
      }
      await closeSheet();
    }

    // R45: a purchase whose adoption is still pending has a way forward
    // that spends nothing. Download copy names the item (never a mint this
    // Home may not hold), Runtime reruns adoption and fetches the copy, and
    // the page reloads what it shows.
    const marketDownloads = () => requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/provider/object/download_owned_copy");
    const mediaReads = () => requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/provider/object/list_runtime_custody").length;
    const catalogReads = () => requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/apps/marketplace/items").length;
    // Purchases of one item. The Explore item's buy above is still polling in
    // the background, so a page-wide count could tick during this step.
    const buyOffersFor = (tokenId) => requestLog.filter(
      (entry) => entry.path === "/api/provider/object/buy_offer" && entry.body?.item?.token_id === tokenId,
    ).length;
    // The Explore film this page already read a listing for is now held,
    // and not adopted here: the index's own access answer now says Open.
    state[normalToken].catalogItems[0].cardAction = "open";
    await pasteLink(marketPurchasedLink);
    await frame.locator("#detail-modal.active .item-properties").waitFor();
    // An item the chain grants without a purchase is held exactly as a bought
    // one, so its sheet offers the same Download copy. A refusal says what is
    // missing, keeps the sheet, and never reads as the items failing to load.
    for (const [refusal, copy] of [
      ["no_access", "This account has no access to this item."],
      ["access_confirming", "Your access is still being confirmed on Base. Try again in a few minutes."],
      ["library_error", "That copy could not be downloaded."],
    ]) {
      state[normalToken].downloadRefusal = refusal;
      const refusedBefore = marketDownloads().length;
      await frame.locator('#detail-modal [data-action="download-market-copy"]').click();
      await waitForRequestCount(requestLog, normalToken, "/api/provider/object/download_owned_copy", refusedBefore + 1);
      await waitForToast(copy);
      assert(
        await frame.locator("#detail-modal").evaluate((node) => node.classList.contains("active"))
          && JSON.stringify(marketDownloads().at(-1)?.body?.item?.token_id) === JSON.stringify("0x3e"),
        "A refused Download copy must say what is missing and keep the sheet open",
        { refusal, copy },
      );
    }
    state[normalToken].downloadRefusal = null;
    const sheetDownloadsBefore = marketDownloads().length;
    const sheetMediaBefore = mediaReads();
    const sheetCatalogBefore = catalogReads();
    const buyOffersBeforeDownload = buyOffersFor("0x3e");
    await frame.locator('#detail-modal [data-action="download-market-copy"]').click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/download_owned_copy", sheetDownloadsBefore + 1);
    await waitForToast("Saved to this Home.");
    await waitForRequestCount(requestLog, normalToken, "/api/apps/marketplace/items", sheetCatalogBefore + 1);
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/list_runtime_custody", sheetMediaBefore + 1);
    const sheetDownload = marketDownloads().at(-1);
    assert(
      sheetDownload?.method === "POST"
        && JSON.stringify(sheetDownload.body) === JSON.stringify({
          item: {
            chain_namespace: "eip155:8453",
            network: "base",
            ledger: `0x${"e".repeat(40)}`,
            token_id: "0x3e",
            kid: marketListingKid,
          },
        })
        && mediaReads() > sheetMediaBefore
        && buyOffersFor("0x3e") === buyOffersBeforeDownload,
      "Download copy on a held sheet must name the item, pay nothing, and reload media and catalog",
      { sheetDownload, mediaReads: mediaReads(), sheetMediaBefore },
    );
    assert(
      !(await frame.locator("#detail-modal").evaluate((node) => node.classList.contains("active"))),
      "A finished Download copy must close the sheet it was pressed on",
    );

    // The index now says this person can open the film, and no copy is here
    // yet: the card offers Open, says "You have access" (never Purchased,
    // never In your library), and its menu offers Open, Download and a
    // disabled List. Details left the menu.
    const preparingCard = frame.locator('.card:has(.card-title:text-is("Someone Else\'s Film"))');
    await preparingCard.locator('.card-actions > [data-action="open-catalog-item"]').waitFor();
    const catalogMenu = (card) => card.locator('[role="menuitem"]').evaluateAll((items) => items.map((item) => ({
      text: item.textContent.trim(),
      action: item.dataset.action || "",
      disabled: item.getAttribute("aria-disabled") === "true" || item.disabled,
      title: item.getAttribute("title") || "",
    })));
    const preparingState = await catalogCardState(preparingCard);
    const preparingMenu = await catalogMenu(preparingCard);
    assert(
      preparingState.badge === "You have access"
        && preparingState.owned === "✓ You have access"
        && preparingState.stock === ""
        && !/In your library|Purchased|Details|Checking…|Try again/.test(preparingState.text)
        && !/available/.test(preparingState.text)
        && /Test CH-3\.0-rc7/.test(preparingState.text)
        && !/by 0x34daf3/.test(preparingState.text)
        && preparingState.play === 0
        && !preparingState.actions.includes("buy-listing")
        && !preparingState.actions.includes("item-details"),
      "An item the index lets this person open, with no copy here, says You have access and offers Open -- never Buy, Purchased or Details",
      preparingState,
    );
    assert(
      JSON.stringify(preparingMenu.map((item) => item.text)) === JSON.stringify(["Open", "Download", "List"])
        && preparingMenu[1].action === "download-catalog-copy" && !preparingMenu[1].disabled
        && preparingMenu[2].action === "list-catalog-item" && !preparingMenu[2].disabled,
      "An owned card's menu offers Open, Download and List",
      preparingMenu,
    );
    const rowDownloadsBefore = marketDownloads().length;
    // The second item is bought too, from elsewhere; the reload that follows
    // this Download brings it back as one this person can open.
    state[normalToken].catalogItems[1].cardAction = "open";
    await preparingCard.locator('[data-action="card-menu"]').click();
    await preparingCard.locator('[role="menuitem"][data-action="download-catalog-copy"]').click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/download_owned_copy", rowDownloadsBefore + 1);
    await waitForToast("Saved to this Home.");
    const rowDownload = marketDownloads().at(-1);
    assert(
      JSON.stringify(rowDownload?.body) === JSON.stringify({
        item: {
          chain_namespace: "eip155:8453",
          network: "base",
          ledger: marketExploreLedger,
          token_id: marketExploreTokenId,
          kid: "0x27df70c564295e2fbc1967719ffdb12e",
        },
      }),
      "Download in a card's menu must name exactly the catalog row's own claim",
      rowDownload,
    );
    // A copy is here now: the card says In your library, and Download is
    // disabled with the reason.
    await frame.waitForFunction(
      (id) => document.querySelector(`.card[data-id="${id}"] [role="menuitem"][title="Already in this Home"]`) !== null,
      `${marketExploreLedger}:${marketExploreTokenId}`,
    );
    const heldState = await catalogCardState(preparingCard);
    const heldMenu = await catalogMenu(preparingCard);
    assert(
      heldState.badge === "In your library"
        && heldMenu[1].text === "Download" && heldMenu[1].disabled && heldMenu[1].action === "",
      "Once a copy is here the card says In your library and Download is disabled",
      { heldState, heldMenu },
    );

    // An item the index lets this person open, minted elsewhere: Open asks
    // Runtime for a copy, learns the item opens on ela.city, and the card
    // says so from then on -- with no menu and no Buy.
    const foreignCard = frame.locator(`.card[data-id="${marketExploreLedger}:${marketExplorePaperTokenId}"]`);
    await ensureCardBy(`.card[data-id="${marketExploreLedger}:${marketExplorePaperTokenId}"]`);
    await foreignCard.locator('.card-actions > [data-action="open-catalog-item"]').waitFor();
    const unlearnedState = await catalogCardState(foreignCard);
    assert(
      unlearnedState.badge === "You have access"
        && unlearnedState.stock === ""
        && !/In your library|Purchased|Details/.test(unlearnedState.text)
        && !unlearnedState.actions.includes("buy-listing"),
      "An item this person can open says You have access before any click",
      unlearnedState,
    );
    state[normalToken].downloadRefusal = "foreign";
    const foreignDownloadsBefore = marketDownloads().length;
    await foreignCard.locator('.card-actions > [data-action="open-catalog-item"]').press("Enter");
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/download_owned_copy", foreignDownloadsBefore + 1);
    await waitForToast("This item opens on ela.city.");
    state[normalToken].downloadRefusal = null;
    await foreignCard.locator(".store-row-state").waitFor();
    const foreignState = await catalogCardState(foreignCard);
    assert(
      JSON.stringify(marketDownloads().at(-1)?.body?.item?.token_id) === JSON.stringify(marketExplorePaperTokenId)
        && /Opens on ela\.city/.test(foreignState.text)
        && !/In your library|Purchased/.test(foreignState.text)
        && /Test CH-3\.0-rc7/.test(foreignState.text)
        && !/by 0x34daf3/.test(foreignState.text)
        && foreignState.actions.length === 0
        && (await foreignCard.locator('[data-action="card-menu"]').count()) === 0,
      "An Open refused as foreign leaves the card saying Opens on ela.city, with no control and no menu",
      foreignState,
    );

    // At phone width the row wraps rather than pushing its control out of
    // the sheet (UI-M10).
    await pasteLink(marketAssetLink);
    await frame.locator("#detail-modal.active .offer-list").waitFor();
    await page.setViewportSize({ width: 360, height: 800 });
    await waitForFrameWidth(frame, 360);
    const narrowOverflow = await frame.locator("#detail-modal .offer-row").evaluateAll((rows) =>
      rows.filter((row) => row.scrollWidth > row.clientWidth + 1).length);
    await page.setViewportSize({ width: 1280, height: 900 });
    await waitForFrameWidth(frame, 1280);
    assert(narrowOverflow === 0, "Offer rows must fit a narrow sheet", { narrowOverflow });
    await closeSheet();

    const purchasedOpenCountBefore = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target").length;
    await ensureCard(mediaPurchasedMint);
    await frame.locator(`.store-row-media[data-mint="${mediaPurchasedMint}"] .card-actions [data-action="open-media"]`).click();
    const mediaOpenMessagesAfterPurchased = await readHomeMessages(page);
    const purchasedOpen = mediaOpenMessagesAfterPurchased.filter((entry) => entry.type === "home:open-target").at(-1);
    assert(
      mediaOpenMessagesAfterPurchased.filter((entry) => entry.type === "home:open-target").length === purchasedOpenCountBefore + 1,
      "Marketplace purchased media rows must open through Home exactly once",
      mediaOpenMessagesAfterPurchased,
    );
    assert(
      purchasedOpen?.target === "elacity-player"
        && purchasedOpen.homeToken === normalToken
        && JSON.stringify(purchasedOpen.query) === JSON.stringify({ mint_id: mediaPurchasedMint })
        && JSON.stringify(purchasedOpen.keys) === JSON.stringify(["homeToken", "query", "target", "type"]),
      "Marketplace purchased media rows must send the exact authorized elacity-player launch command",
      purchasedOpen,
    );

    await frame.locator('[data-destination="discover"]').click();
    await frame.locator('.store-row[data-app="documents"]').first().waitFor();

    await frame.locator('.store-row[data-app="documents"]').first().focus();
    await frame.locator('.store-row[data-app="documents"]').first().click();
    await frame.locator("#detail-modal.active").waitFor();
    const appPrimaryStyle = await frame.locator('#detail-content .modal-footer-actions .modal-btn.primary').evaluate(readBoxStyle);
    const appRowStyle = await frame.locator('.store-row[data-app="documents"]').first().evaluate(readBoxStyle);
    assert(
      await frame.evaluate(() => document.activeElement?.dataset?.action === "close-detail"),
      "An app's detail must open with focus on Close, not on Open",
    );
    const modalText = await frame.locator("#detail-content").textContent();
    assert(/Status/.test(modalText || ""), "Marketplace detail modal must expose trust and status", { modalText });
    assert(/Works with/.test(modalText || ""), "Marketplace detail modal must expose accepted content and dependencies", { modalText });
    assert(/Available actions/.test(modalText || ""), "Marketplace detail modal must expose executable actions", { modalText });

    await page.keyboard.press("Tab");
    await page.keyboard.press("Tab");
    const trappedInsideModal = await frame.evaluate(() => {
      const modal = document.getElementById("detail-content");
      return Boolean(modal && modal.contains(document.activeElement));
    });
    assert(trappedInsideModal, "Marketplace detail focus must stay trapped in the modal");
    await page.keyboard.press("Escape");
    const modalActiveAfterEscape = await frame.locator("#detail-modal").evaluate((node) => node.classList.contains("active"));
    assert(!modalActiveAfterEscape, "Marketplace detail modal must close on Escape");
    const restoredFocus = await frame.evaluate(() => document.activeElement?.getAttribute("data-app") || "");
    assert(restoredFocus === "documents", "Marketplace must restore focus to the invoking row after closing the detail modal", { restoredFocus });

    const openMessagesBefore = (await readHomeMessages(page)).filter((entry) => entry.type === "home:open-target").length;
    await frame.locator('.store-row[data-app="people"] .store-pill').first().click();
    const openMessagesAfter = await readHomeMessages(page);
    const latestOpen = openMessagesAfter.filter((entry) => entry.type === "home:open-target").at(-1);
    assert((openMessagesAfter.filter((entry) => entry.type === "home:open-target").length) === openMessagesBefore + 1, "Marketplace must launch only through Home open-target", openMessagesAfter);
    assert(latestOpen?.target === "people", "Marketplace must use the catalog launch_target", latestOpen);

    await frame.locator('[data-destination="discover"]').focus();
    await page.keyboard.press("ArrowDown");
    let currentDestination = await frame.locator('[aria-current="page"]').textContent();
    assert(/Installed/.test(currentDestination || ""), "Marketplace sidebar ArrowDown must move among destinations", { currentDestination });
    await frame.locator('[data-destination="discover"]').click();
    await frame.locator("#search-input").focus();
    await page.keyboard.press("ArrowDown");
    currentDestination = await frame.locator('[aria-current="page"]').textContent();
    assert(/Home apps/.test(currentDestination || ""), "Marketplace sidebar keys must not steal ArrowDown from inputs", { currentDestination });

    const countsBeforeInvalidRefresh = {
      catalog: requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/capsules/catalog").length,
      interfaces: requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/capsules/interfaces").length,
    };
    const refreshCatalogResponse = page.waitForResponse((response) => {
      const headers = response.request().headers();
      return response.url() === `http://127.0.0.1:${port}/api/capsules/catalog`
        && headers["x-elastos-home-token"] === normalToken;
    });
    const refreshInterfacesResponse = page.waitForResponse((response) => {
      const headers = response.request().headers();
      return response.url() === `http://127.0.0.1:${port}/api/capsules/interfaces`
        && headers["x-elastos-home-token"] === normalToken;
    });
    await page.evaluate(() => {
      window.postToMarketplaceDirect({ type: "elastos:menu-command", cmd: "refresh" });
      window.postToMarketplace({ type: "elastos:menu-command", cmd: "refresh" });
    });
    await Promise.all([refreshCatalogResponse, refreshInterfacesResponse]);
    const countsAfterRefresh = {
      catalog: requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/capsules/catalog").length,
      interfaces: requestLog.filter((entry) => entry.token === normalToken && entry.path === "/api/capsules/interfaces").length,
    };
    assert(
      countsAfterRefresh.catalog === countsBeforeInvalidRefresh.catalog + 1
        && countsAfterRefresh.interfaces === countsBeforeInvalidRefresh.interfaces + 1,
      "Marketplace must reject non-parent menu commands and reuse the same refresh path for trusted parent commands",
      { countsBeforeInvalidRefresh, countsAfterRefresh },
    );

    await assertModelsLayout(page, frame, { appPrimaryStyle, appRowStyle, requestLog, state });

    // Adding and removing launchable Home content changes the sidebar, not the media Feed.
    const refreshFromHome = () => page.evaluate(() => {
      window.postToMarketplace({ type: "elastos:menu-command", cmd: "refresh" });
    });
    state[normalToken].homeContent = true;
    await refreshFromHome();
    await homeContent.waitFor({ state: "visible" });
    assert((await homeContent.innerText()).trim() === "Home content", "Distinguish Home content from the Feed");
    await homeContent.click();
    await frame.locator('.store-row[data-app="puzzle"] .store-pill').click();
    assert((await lastOpenTarget(page))?.target === "puzzle", "Launch Home content through its catalog target");
    await frame.locator("#search-input").fill("unmatched");
    assert(await homeContent.isVisible(), "Searching must keep the selected category available");
    await frame.locator("#search-input").fill("");
    state[normalToken].homeContent = false;
    await refreshFromHome();
    await homeContent.waitFor({ state: "hidden" });
    await frame.locator('[data-destination="discover"][aria-current="page"]').waitFor();
    assert((await frame.locator("#store-title").innerText()).trim() === "Home apps", "Return to Home apps when the last content item leaves");

    // A shelf at rest stays put: nothing redraws it unless something
    // changed. A redraw that feeds itself -- a resize answered with a redraw
    // that resizes again -- leaves no control in place long enough to press.
    const shelfRedrawsAtRest = async (label) => {
      await frame.locator(".card:not(.skeleton)").first().waitFor();
      await frame.waitForTimeout(800);
      const redraws = await frame.evaluate(() => new Promise((resolveCount) => {
        let count = 0;
        const observer = new MutationObserver(() => { count += 1; });
        observer.observe(document.querySelector("#store-sections"), { childList: true });
        setTimeout(() => { observer.disconnect(); resolveCount(count); }, 1500);
      }));
      assert(redraws < 4, "A Marketplace shelf at rest must not keep redrawing itself", { label, redraws });
    };

    await page.setViewportSize({ width: 1280, height: 900 });
    await waitForFrameWidth(frame, 1280);
    await frame.locator('[data-destination="media"]').click();
    await frame.locator('.store-row-media').first().waitFor();
    await assertNoHorizontalOverflow(frame, "wide Marketplace layout");
    await shelfRedrawsAtRest("wide Marketplace layout");

    await page.setViewportSize({ width: 640, height: 900 });
    await waitForFrameWidth(frame, 640);
    await assertNoHorizontalOverflow(frame, "narrow Marketplace layout");
    await shelfRedrawsAtRest("narrow Marketplace layout");
    const narrowTitleTop = await frame.locator(".store-product-name").evaluate((node) => node.getBoundingClientRect().top);
    assert(narrowTitleTop >= 52, "The narrow Marketplace title must clear the Home window controls", { narrowTitleTop });

    // A copy someone owns can be built again, whether it never arrived or was
    // deleted. The control belongs to copies they hold and to nothing else.
    const downloadsBefore = requestLog.filter(
      (entry) => entry.token === normalToken && entry.path === "/api/provider/object/download_owned_copy",
    ).length;
    await ensureCard(mediaPurchasedMint);
    // Focus the resized nested sandboxed iframe so Brave refreshes its OOPIF hit-test before scrolling.
    await frame.locator("#store-title").click();
    const ownedMenuBtn = frame.locator(`.store-row-media[data-mint="${mediaPurchasedMint}"] [data-action="card-menu"]`);
    await ownedMenuBtn.click();
    await frame.locator(`.store-row-media[data-mint="${mediaPurchasedMint}"] [data-action="download-copy"]`).click();
    await waitForRequestCount(requestLog, normalToken, "/api/provider/object/download_owned_copy", downloadsBefore + 1);
    const downloadRequest = requestLog.filter(
      (entry) => entry.path === "/api/provider/object/download_owned_copy",
    ).at(-1);
    assert(
      downloadRequest?.method === "POST"
        && JSON.stringify(downloadRequest.body) === JSON.stringify({ mint_id: mediaPurchasedMint }),
      "Download must ask Runtime to rebuild exactly the copy the row names",
      downloadRequest,
    );

    // The person who listed an item has a link to pass on, inside the card menu.
    const creatorCard = frame.locator(`.card[data-mint="${mediaCreatorMint}"]`);
    const creatorRowText = await creatorCard.textContent();
    const shareLabel = await creatorCard
      .locator('.menu [data-action="share-listing"]')
      .textContent();
    assert(
      shareLabel?.trim() === "Share" && /Listed by you/.test(creatorRowText || ""),
      "A creator's own card must offer the link to their listing in its menu",
      { creatorRowText, shareLabel },
    );
    assert(
      (await frame.locator(`.store-row-media[data-mint="${mediaPurchasedMint}"] [data-action="share-listing"]`).count()) === 0,
      "A bought copy is not a listing to share",
    );
    await ensureCard(mediaCreatorMint);
    await creatorCard.locator('[data-action="card-menu"]').click();
    await frame.locator(`.store-row-media[data-mint="${mediaCreatorMint}"] [data-action="share-listing"]`).click();
    await frame.locator("#share-listing-uri").waitFor();
    const instructions = await frame.locator("#detail-content").innerText();
    assert(instructions.includes("Open link") && !/buy a copy|Add a listing/i.test(instructions),
      "Share explains how to open the link without promising a sale", instructions);
    assert(
      (await frame.locator("#share-listing-uri").inputValue()) === importedListingUri,
      "The share control must show the address Runtime published the listing at",
    );
    await frame.locator('#detail-content .modal-btn[data-action="close-detail"]').click();

    await frame.locator('[data-destination="discover"]').click();
    await frame.locator('.store-row[data-app="people"]').first().waitFor();
    await page.setViewportSize(PHONE_VIEWPORT);
    await waitForFrameWidth(frame, PHONE_VIEWPORT.width);
    await setPhoneFormFactor(frame);
    await page.waitForTimeout(DRAWER_SETTLE_MS);
    await assertNoHorizontalOverflow(frame, "phone Marketplace layout");
    await page.screenshot({ path: PHONE_SCREENSHOT });
    const modeSwitchVisible = await frame.locator("#store-mode-switch").isVisible();
    const modePills = await frame.locator("#store-mode-switch .store-mode-pill").evaluateAll((pills) =>
      pills.map((pill) => ({
        label: pill.textContent.trim(),
        height: Math.round(pill.getBoundingClientRect().height),
      })),
    );
    assert(
      modeSwitchVisible
        && modePills.length === 2
        && modePills.every((pill) => pill.height >= PHONE_TOUCH_TARGET_PX),
      "phone Marketplace must show 44 px Media | Apps quick switcher without opening the drawer",
      { modeSwitchVisible, modePills },
    );
    await frame.locator('#store-mode-switch [data-quick-destination="media"]').click();
    await frame.locator(".card.video").first().waitFor();
    const mobileCardWidth = await frame.locator(".card.video").first().evaluate((card) =>
      Math.round(card.getBoundingClientRect().width),
    );
    assert(
      mobileCardWidth >= 340,
      "phone Marketplace video cards must fill the viewport width",
      { mobileCardWidth },
    );
    await frame.locator('#store-mode-switch [data-quick-destination="discover"]').click();
    await frame.locator('.store-row[data-app="people"]').first().waitFor();
    const phonePills = await frame.locator(".store-pill").evaluateAll((pills) =>
      pills.map((pill) => {
        const rect = pill.getBoundingClientRect();
        return { label: pill.textContent.trim(), height: Math.round(rect.height) };
      }),
    );
    assert(
      phonePills.length > 0 && phonePills.every((pill) => pill.height >= PHONE_TOUCH_TARGET_PX),
      "phone row actions must be 44 px targets",
      phonePills,
    );
    await assertPhoneDrawer(page, frame, {
      label: "Marketplace",
      drawer: "#store-sidebar",
      room: "#store-main",
      closeTarget: '[data-destination="installed"]',
      screenshot: PHONE_DRAWER_SCREENSHOT,
    });
    await assertModelsPhone(page, frame);
    await frame.evaluate(() => {
      document.querySelector("#fee-replacement-dialog")?.showModal();
    });
    await frame.locator("#fee-replacement-dialog #fee-replacement-hash").waitFor();
    const replacementInput = await frame.locator("#fee-replacement-dialog #fee-replacement-hash").evaluate((node) => {
      const rect = node.getBoundingClientRect();
      return { height: Math.round(rect.height), fontSize: getComputedStyle(node).fontSize };
    });
    const replacementButtons = await frame.locator("#fee-replacement-dialog .modal-btn").evaluateAll((btns) =>
      btns.map((btn) => ({ label: btn.textContent.trim(), height: Math.round(btn.getBoundingClientRect().height) })),
    );
    assert(
      replacementInput.height >= PHONE_TOUCH_TARGET_PX && replacementInput.fontSize === "16px",
      "phone fee-replacement input must meet 44 px height and 16 px font size",
      replacementInput,
    );
    assert(
      replacementButtons.length >= 2 && replacementButtons.every((btn) => btn.height >= PHONE_TOUCH_TARGET_PX),
      "phone fee-replacement dialog buttons must be 44 px targets",
      replacementButtons,
    );
    await frame.evaluate(() => {
      document.querySelector("#fee-replacement-dialog")?.close();
    });

    await frame.evaluate(() => document.querySelector('[data-destination="media"]')?.click());
    await frame.locator(".card.video").first().waitFor();
    const phoneLinkCollapsed = !(await frame.locator("#import-listing").isVisible());
    const phoneCardTop = await frame.locator(".card.video").first().evaluate((card) =>
      Math.round(card.getBoundingClientRect().top),
    );
    const phoneLinkToggleRect = await frame.locator("#import-listing-toggle").evaluate((btn) => {
      const rect = btn.getBoundingClientRect();
      return { visible: rect.width > 0 && rect.height > 0, height: Math.round(rect.height) };
    });
    assert(
      phoneLinkCollapsed && phoneLinkToggleRect.visible && phoneLinkToggleRect.height >= PHONE_TOUCH_TARGET_PX && phoneCardTop <= 125,
      "phone Feed must collapse Open link behind a 44 px Link toggle and keep artwork <= 125px",
      { phoneLinkCollapsed, phoneLinkToggleRect, phoneCardTop },
    );
    const phoneFilterLayout = await frame.evaluate(() => {
      const chips = document.getElementById("media-chips");
      const docs = chips?.querySelector('[data-action="explore-filter"][data-filter="documents"]');
      const optToggle = document.getElementById("media-options-toggle");
      if (!chips || !docs || !optToggle) return null;
      const c = chips.getBoundingClientRect();
      const d = docs.getBoundingClientRect();
      const o = optToggle.getBoundingClientRect();
      const overlaps = (a, b) => a.left < b.right - 0.5 && a.right > b.left + 0.5 && a.top < b.bottom - 0.5 && a.bottom > b.top + 0.5;
      return {
        chipsLeft: Math.round(c.left),
        chipsRight: Math.round(c.right),
        docLeft: Math.round(d.left),
        docRight: Math.round(d.right),
        docWidth: Math.round(d.width),
        docScrollWidth: docs.scrollWidth,
        docClientWidth: docs.clientWidth,
        overlapsOptions: overlaps(c, o),
      };
    });
    assert(
      phoneFilterLayout
        && phoneFilterLayout.docWidth > 0
        && phoneFilterLayout.docLeft >= phoneFilterLayout.chipsLeft - 1
        && phoneFilterLayout.docRight <= phoneFilterLayout.chipsRight + 1
        && phoneFilterLayout.docRight <= PHONE_VIEWPORT.width
        && phoneFilterLayout.docScrollWidth <= phoneFilterLayout.docClientWidth + 1
        && !phoneFilterLayout.overlapsOptions,
      "phone Feed Documents filter chip must remain fully visible and unclipped without overlapping options toggle",
      phoneFilterLayout,
    );
    await frame.locator("#import-listing-toggle").click();
    await frame.locator("#import-listing-uri").waitFor({ state: "visible" });
    await frame.locator("#import-listing-uri").fill(marketUnresolvedLink);
    await frame.locator("#import-listing-submit").click();
    const connectPoolBtn = frame.locator('#detail-content .modal-footer-actions [data-action="connect-default-pool"]');
    await connectPoolBtn.waitFor();
    const connectPoolRect = await connectPoolBtn.evaluate((node) => ({
      text: node.textContent.trim(),
      height: Math.round(node.getBoundingClientRect().height),
    }));
    assert(
      connectPoolRect.text === "Connect default hosting pool" && connectPoolRect.height >= PHONE_TOUCH_TARGET_PX,
      "phone offer sheet for unresolved pool must offer a 44 px Connect default hosting pool action",
      connectPoolRect,
    );
    await frame.locator('#detail-content .listing-back').click();
    await frame.evaluate(() => document.querySelector('[data-destination="discover"]')?.click());
    await setPhoneFormFactor(frame, false);

    // The Media checks below run at the narrow desktop width they were
    // written for, not on the phone stage.
    await page.setViewportSize({ width: 640, height: 900 });
    await waitForFrameWidth(frame, 640);

    // A purchase waiting on the person is not a failed purchase. Its own held-clock
    // page checks resume/recovery timers without affecting the main page's clock
    // or console counts.
    const pendingPage = await browser.newPage({ viewport: { width: 640, height: 900 } });
    const pendingPageErrors = [];
    const pendingConsoleErrors = [];
    const pendingNonOkResponses = [];
    pendingPage.on("pageerror", (error) => {
      pendingPageErrors.push(error?.stack || String(error));
    });
    pendingPage.on("console", (message) => {
      if (message.type() === "error") {
        pendingConsoleErrors.push(message.text());
      }
    });
    pendingPage.on("response", (response) => {
      if (response.status() >= 400) {
        pendingNonOkResponses.push({ url: response.url(), status: response.status() });
      }
    });
    try {
      await pendingPage.clock.install();
      await pendingPage.goto(`http://127.0.0.1:${port}/fixture-media-pending-buy`);
      const pendingBuyFrame = await waitForMarketplaceFrame(pendingPage);
      await pendingBuyFrame.locator('[data-destination="media"]').click();
      // A shelf is one row, and at this width a row holds one video: the
      // purchase already under way leads it rather than waiting behind See
      // all. The checks below are about both purchases, so Videos is then
      // opened in full.
      await pendingBuyFrame.locator(".card:not(.skeleton)").first().waitFor();
      const videosRow = await pendingBuyFrame
        .locator("#store-sections .pc2-feed-grid > .store-row-media")
        .evaluateAll((cards) => cards.map((card) => card.dataset.mint));
      assert(
        videosRow[0] === mediaImportedMint,
        "A purchase under way leads the unified Feed grid",
        { videosRow, mediaImportedMint },
      );
      // A card is read for access only near the viewport, so the person
      // scrolls to it first, as they would to press it.
      // The shelf may repaint meanwhile, so the card is found afresh.
      await pendingBuyFrame.locator("#store-title").click();
      await pendingBuyFrame.waitForFunction((mint) => {
        const card = document.querySelector(`.store-row-media[data-mint="${mint}"]`);
        card?.scrollIntoView({ block: "center" });
        return Boolean(card);
      }, mediaAvailableMint);
      await pendingBuyFrame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"] [data-action="buy-media"]`).click();
      await pendingBuyFrame.locator('[data-action="confirm-buy"]').click();
      await pendingBuyFrame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"] [data-action="open-wallet"]`).waitFor();
      const pendingRowText = await pendingBuyFrame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"]`).textContent();
      assert(
        /Approve in wallet/.test(pendingRowText || "")
          && /Approve this purchase in wallet-metamask/.test(pendingRowText || ""),
        "A purchase waiting on the person must say whose turn it is and where",
        { pendingRowText },
      );
      assert(
        (await pendingBuyFrame.locator(".store-error-card").count()) === 0,
        "A purchase in progress must not be reported as a failed surface",
      );
      // A purchase Runtime is still holding, from a visit this page does not
      // remember. The row says so and offers to carry on rather than looking
      // untouched, which is what it did before.
      assert(
        (await pendingBuyFrame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"] [data-action="download-copy"]`).count()) === 0,
        "An item on offer is not a copy to download",
      );
      const resumeRowText = await pendingBuyFrame.locator(`.store-row-media[data-mint="${mediaImportedMint}"]`).textContent();
      assert(
        /Continue/.test(resumeRowText || "")
          && /A purchase of this is already under way/.test(resumeRowText || ""),
        "A purchase already under way must survive the page that started it",
        { resumeRowText },
      );

      const walletOpensBefore = (await readHomeMessages(pendingPage)).filter((entry) => entry.type === "home:open-target").length;
      await pendingBuyFrame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"] [data-action="open-wallet"]`).click();
      const walletMessages = await readHomeMessages(pendingPage);
      const walletOpen = walletMessages.filter((entry) => entry.type === "home:open-target").at(-1);
      assert(
        walletMessages.filter((entry) => entry.type === "home:open-target").length === walletOpensBefore + 1
          && walletOpen?.target === "wallet"
          && walletOpen.homeToken === mediaPendingBuyToken,
        "The approval control must take the person to the wallet holding the request",
        walletOpen,
      );

      // A refusal ends the old attempt. Only the person can start a new one.
      const scenario = state[mediaPendingBuyToken];
      const progress = (stage) => ({
        schema: "elastos.protected-content.buy-progress/v1",
        stage, resumable: stage !== "declined", awaits_person: false,
      });
      const requests = (method) => requestLog.filter((r) =>
        r.path === "/api/provider/object/" + method && r.token === mediaPendingBuyToken);
      const card = pendingBuyFrame.locator(`.store-row-media[data-mint="${mediaAvailableMint}"]`);
      const again = card.getByRole("button", { name: "Buy again" });
      const confirm = pendingBuyFrame.locator('#detail-modal.active [data-action="confirm-buy"]');
      await pendingPage.clock.fastForward(16 * 60_000);
      const check = card.getByRole("button", { name: "Check status" });
      await check.waitFor({ timeout: 3_000 });
      assert(await card.locator('[data-action="open-wallet"]').isVisible(), "Approval stays available");
      scenario.buyProgress = progress("declined");
      await check.click();
      await again.waitFor();
      const declinedCount = requests("buy").length;
      await again.click();
      await confirm.waitFor({ timeout: 3_000 });
      await pendingBuyFrame.locator('#detail-content .modal-footer [data-action="close-detail"]').click();
      await again.click();
      await confirm.waitFor();
      assert(requests("buy").length === declinedCount, "Reviewing or cancelling terms must leave payment alone");

      // After the page stops polling, resume the same purchase, even on the offer sheet.
      scenario.buyProgress = progress("chain_settlement");
      await confirm.click();
      await card.getByText("Confirming...", { exact: true }).waitFor();
      await pendingPage.clock.fastForward(16 * 60_000);
      await check.waitFor({ timeout: 3_000 });
      assert(requests("buy").length === declinedCount + 2, "Confirm and one status poll were expected");
      scenario.buyProgress = progress("declined");
      await check.click();
      await again.waitFor();
      assert(requests("buy").length === declinedCount + 3 && !await confirm.isVisible(),
        "Check status must continue once without offering a new purchase");

      // A missing receipt is uncertain. Read this mint before restoring the
      // normal confirmation path, without submitting another purchase.
      scenario.missingReceipt = true;
      await again.click();
      await confirm.click();
      await check.waitFor({ timeout: 3000 });
      const attempts = requests("buy").length;
      const reads = requests("list_runtime_custody").length;
      await check.click();
      await card.locator('[data-action="buy-media"]:enabled').click({ timeout: 3000 });
      await confirm.waitFor({ timeout: 3000 });
      assert(requests("buy").length === attempts && requests("list_runtime_custody").length > reads,
        "Checking an idle purchase must read custody and reopen terms without a second buy");
      await pendingBuyFrame.locator('#detail-content .modal-footer [data-action="close-detail"]').click();
      scenario.missingReceipt = false;

      scenario.buyOfferWaitingSellers = new Set([marketSellerDeclined]);
      await pendingBuyFrame.locator("#import-listing-uri").fill(marketScenarioLink);
      await pendingBuyFrame.locator("#import-listing-submit").click();
      const sellerRow = pendingBuyFrame.locator(`.offer-row[data-seller="${marketSellerDeclined}"]`);
      const price = sellerRow.locator(".offer-row-price");
      const agreedPrice = await price.getAttribute("title");
      await sellerRow.locator('[data-action="buy-offer"]').click();
      await sellerRow.getByText("Confirming...", { exact: true }).waitFor();
      await pendingPage.clock.fastForward(16 * 60_000);
      const resumeOffer = sellerRow.getByRole("button", { name: /Check status/ });
      await resumeOffer.waitFor({ timeout: 3_000 });
      await pendingBuyFrame.locator('#detail-modal [data-action="close-detail"]').click();
      const refreshed = marketScenarioListingFixture();
      // A different asset cannot continue the purchase, even on the same chain row.
      const otherAsset = marketScenarioListingFixture();
      otherAsset.asset.uri = marketOtherAssetLink;
      scenario.refreshedListing = otherAsset;
      await pendingBuyFrame.locator("#import-listing-uri").fill(otherAsset.asset.uri);
      await pendingBuyFrame.locator("#import-listing-submit").click();
      await pendingBuyFrame.locator("#detail-modal.active .offer-list").waitFor();
      assert(await resumeOffer.count() === 0, "The previous asset's payment belongs only to that asset");
      await pendingBuyFrame.locator('#detail-modal [data-action="close-detail"]').click();
      const changedOffer = refreshed.offers.find((row) => row.seller === marketSellerDeclined);
      changedOffer.price = "0x7a1200";
      changedOffer.pay_token = mediaPayToken;
      refreshed.offers.find((row) => row.seller === marketSellerRace).pay_token = marketUnknownPayToken;
      refreshed.buyer_balances = [
        { pay_token: marketUnknownPayToken, balance: "0x0" },
        { pay_token: mediaPayToken, balance: "0x1e8480" },
      ];
      scenario.refreshedListing = refreshed;
      await pendingBuyFrame.locator("#import-listing-uri").fill(refreshed.asset.uri);
      await pendingBuyFrame.locator("#import-listing-submit").click();
      await resumeOffer.waitFor();
      assert(agreedPrice && await price.getAttribute("title") === agreedPrice,
        "A new price must not replace the terms of the purchase in progress");
      assert((await sellerRow.textContent()).includes("You have 0 units"),
        "Check status must show the remaining balance of the agreed token");
      scenario.buyOfferWaitingSellers.clear();
      await resumeOffer.click();
      await pendingBuyFrame.locator(".toast").filter({ hasText: "You declined this in your wallet." }).waitFor();
      const offerRequests = requests("buy_offer");
      assert(offerRequests.length === 3 && offerRequests.every((r) =>
        JSON.stringify(r.body) === JSON.stringify(offerRequests[0].body)),
        "The status check must send the original seller and terms once");

      assert((await price.getAttribute("title")) === "8 USDC" && (await sellerRow.textContent()).includes("You have 2 USDC"),
        "After decline the current offer must show its own price and explicit balance currency");
      for (const [code, text] of [
        ["insufficient_balance", "enough USDC"],
        ["insufficient_allowance", "USDC spending approval"],
      ]) {
        scenario.fundsRefusal = code;
        const before = requests("buy_offer").length;
        await sellerRow.locator('[data-action="buy-offer"]').click();
        await pendingBuyFrame.locator(".toast").filter({ hasText: text }).waitFor();
        await pendingPage.clock.fastForward(5_000);
        assert(requests("buy_offer").length === before + 1 && await sellerRow.getByText("Buy", { exact: true }).isVisible(),
          "A funds refusal must wait for a new buyer decision");
      }
      assert(pendingPageErrors.length === 0, "Pending buy scenario saw page errors", pendingPageErrors);
      assert(pendingConsoleErrors.length === 0, "Pending buy scenario saw console errors", pendingConsoleErrors);
      assert(pendingNonOkResponses.length === 0, "Pending buy scenario saw non-OK responses", pendingNonOkResponses);
    } finally {
      await pendingPage.close();
    }

    await page.goto(`http://127.0.0.1:${port}/fixture-media-error`);
    const mediaErrorFrame = await waitForMarketplaceFrame(page);
    await mediaErrorFrame.locator('[data-destination="media"]').waitFor({ state: "visible" });
    await mediaErrorFrame.locator('[data-destination="media"]').click();
    await mediaErrorFrame.locator(".store-error-card").waitFor();
    const mediaErrorText = await mediaErrorFrame.locator("#load-error").textContent();
    assert(/Couldn’t load your items/.test(mediaErrorText || ""), "Marketplace must show a bounded public error when the shelf itself cannot load", { mediaErrorText });
    assert(!/runtime service unavailable/.test(mediaErrorText || ""), "Marketplace must keep raw Runtime errors out of visible media text", { mediaErrorText });
    await mediaErrorFrame.locator('[data-destination="discover"]').click();
    await mediaErrorFrame.locator('.store-row[data-app="people"]').first().waitFor();

    await page.goto(`http://127.0.0.1:${port}/fixture-media-empty`);
    const mediaEmptyFrame = await waitForMarketplaceFrame(page);
    await mediaEmptyFrame.locator('[data-destination="media"]').click();
    await mediaEmptyFrame.locator(".empty-state").waitFor();
    const mediaEmptyText = await mediaEmptyFrame.locator("#store-main").textContent();
    assert(/No items in the catalog yet/.test(mediaEmptyText || ""), "Marketplace must keep a clear empty state for the protected shelf", { mediaEmptyText });

    await mediaEmptyFrame.locator('[data-media-tab="mine"]').click();
    const firstItem = mediaEmptyFrame.locator('[data-action="open-creator"]');
    await firstItem.waitFor({ state: "visible" });
    assert(await firstItem.count() === 1 && await firstItem.isVisible(), "My listings needs one first-item action");
    const creatorLaunches = async () => (await readHomeMessages(page))
      .filter(item => item.type === "home:open-target" && item.target === "creator").length;
    const beforeFirst = await creatorLaunches();
    await firstItem.click();
    assert(await creatorLaunches() === beforeFirst + 1, "The first listing opens Creator exactly once");

    // A row this app cannot read is refused on its own. It never reaches the
    // shelf, and the person is told one item is hidden rather than losing the
    // whole surface to it -- which is what used to happen, for every row,
    // whenever the listing contract moved.
    await page.goto(`http://127.0.0.1:${port}/fixture-media-malformed`);
    const mediaMalformedFrame = await waitForMarketplaceFrame(page);
    await mediaMalformedFrame.locator('[data-destination="media"]').click();
    await mediaMalformedFrame.locator("#store-sections .store-inline-note").waitFor();
    const mediaMalformedText = await mediaMalformedFrame.locator("#store-main").textContent();
    assert(
      /One item could not be read and is hidden/.test(mediaMalformedText || ""),
      "Marketplace must say when it refused a listing row",
      { mediaMalformedText },
    );
    assert(
      (await mediaMalformedFrame.locator(".store-row-media").count()) === 0,
      "Marketplace must keep a refused listing row off the shelf",
    );
    assert(
      (await mediaMalformedFrame.locator(".store-error-card").count()) === 0,
      "Marketplace must keep one refused row from reading as a failed surface",
    );

    // Explore is the market. A fresh page waits for it rather than passing
    // this Home's own items off as the market, and a first read that fails
    // is asked once more on its own, without the person pressing refresh.
    // All and every kind each read one page from the market.
    const marketReads = (token) => requestLog.filter((entry) =>
      entry.token === token && entry.path === "/api/apps/marketplace/items").length;
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketRetryToken)}`);
    const retryFrame = await waitForMarketplaceFrame(page);
    await retryFrame.locator('[data-destination="media"]').waitFor({ state: "visible" });
    await retryFrame.locator('[data-destination="media"]').click();
    await waitForRequestCount(requestLog, marketRetryToken, "/api/apps/marketplace/items", 1);
    await retryFrame.locator('#store-sections [role="status"]', { hasText: "Loading the market" }).waitFor();
    assert(
      (await retryFrame.locator(".store-row-media").count()) === 0
        && (await retryFrame.locator("#store-sections .card.skeleton").count()) > 0,
      "Explore must show a loading state, not this Home's own items, before the market answers",
    );
    state[marketRetryToken].firstMarketBarrier.release();
    await waitForRequestCount(requestLog, marketRetryToken, "/api/apps/marketplace/items", 2);
    await retryFrame.locator(`.store-row-media[data-id="${firstLoadMarketItemId}"]`).waitFor();
    const retryText = await retryFrame.locator("#store-sections").textContent();
    assert(
      marketReads(marketRetryToken) === 2
        // The market's video leads the one-row shelf; this Home's own video
        // is joined to it, after it, whatever the width shows.
        && (await retryFrame.locator('#store-sections .pc2-feed-grid > .card.pc2-card[data-media-kind="videos"]').count()) === 2
        && (await retryFrame.locator('[data-action="retry-market"]').count()) === 0
        && !/Couldn’t reach the market/.test(retryText || ""),
      "A first market read that fails must be retried once on its own, and the market shown with this Home's items joined to it",
      { reads: marketReads(marketRetryToken), retryText },
    );

    // A market that stays unreachable says so on Explore, with a way to ask
    // again, and the page stops asking by itself after the second read.
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketDownToken)}`);
    const downFrame = await waitForMarketplaceFrame(page);
    await downFrame.locator('[data-destination="media"]').waitFor({ state: "visible" });
    await downFrame.locator('[data-destination="media"]').click();
    await downFrame.locator('#store-sections [role="status"]', { hasText: "Loading the market" }).waitFor();
    state[marketDownToken].firstMarketBarrier.release();
    await downFrame.locator('#store-sections [data-action="retry-market"]').waitFor();
    const downText = await downFrame.locator('#store-sections [role="status"]').first().textContent();
    assert(
      /Couldn’t reach the market\./.test(downText || "")
        && (await downFrame.locator(".store-row-media").count()) === 0
        && marketReads(marketDownToken) === 2,
      "An unreachable market must be read twice, then named on Explore with Try again, and never replaced by this Home's own items",
      { downText, reads: marketReads(marketDownToken) },
    );
    await page.waitForTimeout(2_500);
    assert(
      marketReads(marketDownToken) === 2,
      "A failed market must not be asked again without the person",
      { reads: marketReads(marketDownToken) },
    );
    state[marketDownToken].marketFailuresRemaining = 0;
    await downFrame.locator('[data-action="retry-market"]').press("Enter");
    await downFrame.locator(`.store-row-media[data-id="${firstLoadMarketItemId}"]`).waitFor();
    assert(
      marketReads(marketDownToken) === 3
        && (await downFrame.evaluate(() => document.activeElement !== document.body)),
      "Try again must read the market once and keep keyboard focus on the surface",
      { reads: marketReads(marketDownToken) },
    );

    await page.goto(`http://127.0.0.1:${port}/fixture-error`);
    const errorFrame = await waitForMarketplaceFrame(page);
    await errorFrame.locator(".store-error-card").waitFor();
    const errorText = await errorFrame.locator("#load-error").textContent();
    assert(/Couldn’t load apps/.test(errorText || ""), "Marketplace must show a bounded public error state", { errorText });
    assert(!/provider launch failed/.test(errorText || ""), "Marketplace must not expose raw internal load errors", { errorText });
    const errorMessagesBeforeRetry = (await readHomeMessages(page)).filter((entry) => entry.type === "home:menu-manifest").length;
    await errorFrame.locator('[data-action="retry"]').click();
    await errorFrame.locator('[data-destination="media"]').waitFor({ state: "visible" });
    await errorFrame.locator('[data-destination="discover"]').click();
    await errorFrame.locator('.store-row[data-app="people"]').first().waitFor();
    const errorMessagesAfterRetry = (await readHomeMessages(page)).filter((entry) => entry.type === "home:menu-manifest").length;
    assert(errorMessagesAfterRetry === errorMessagesBeforeRetry, "Marketplace must deduplicate unchanged menu manifests across retry");

    // Mixed-category sorting (kind=all), 4-page pointer + keyboard pagination,
    // and untruncated single-column filtered phone layouts (incl. Documents).
    const sortExpectedAsc = [
      "Strata",
      "Second Light",
      "Forms in Motion",
      "Blue Hour",
      "Wavelength",
      "The Alpine Route",
      "Between Peaks",
      "Valley Atlas",
    ];
    const sortExpectedDesc = [...sortExpectedAsc].reverse();
    await page.setViewportSize({ width: 1040, height: 860 });
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketSortPaginationToken)}`);
    const sortFrame = await waitForMarketplaceFrame(page);
    await sortFrame.locator('[data-destination="media"]').click();
    await sortFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card").first().waitFor();
    if (await sortFrame.locator("#media-options-toggle").isVisible()) {
      await sortFrame.locator("#media-options-toggle").click();
    }
    await sortFrame.locator("#media-sort").waitFor({ state: "visible" });
    await sortFrame.locator("#media-sort").selectOption("price-asc");
    await sortFrame.locator('#store-sections .pc2-feed-grid .card-title').filter({ hasText: "Strata" }).waitFor();
    const readFeedTitles = () => sortFrame.locator("#store-sections .pc2-feed-grid .card-title").allTextContents()
      .then((list) => list.map((s) => s.trim()));
    const eq = (a, b, msg) => assert(JSON.stringify(a) === JSON.stringify(b), msg, { actual: a, expected: b });
    eq(await readFeedTitles(), sortExpectedAsc.slice(0, 2), "price-asc page 1 starts with cheapest Image then Video");
    for (const expectedCount of [4, 6, 8]) {
      await sortFrame.locator('[data-action="explore-load-more"]').click();
      await sortFrame.locator(`#store-sections .pc2-feed-grid > .card.pc2-card:nth-child(${expectedCount})`).waitFor();
      eq(await readFeedTitles(), sortExpectedAsc.slice(0, expectedCount), `pointer Load more page reaches ${expectedCount} items in global price-asc order`);
    }
    eq(await sortFrame.locator('[data-action="explore-load-more"]').count(), 0, "Load more disappears after last page");

    await sortFrame.locator("#media-sort").selectOption("price-desc");
    await sortFrame.locator('#store-sections .pc2-feed-grid .card-title').filter({ hasText: "Valley Atlas" }).waitFor();
    eq(await readFeedTitles(), sortExpectedDesc.slice(0, 2), "price-desc page 1 starts with most expensive Document");
    // Focus Load more ONCE and press Enter across 4 pages without refocusing,
    // waiting past async metadata redraws after each page.
    await sortFrame.locator('[data-action="explore-load-more"]').focus();
    for (const expectedCount of [4, 6, 8]) {
      const metaBefore = requestLog.filter((entry) =>
        entry.token === marketSortPaginationToken && entry.path?.endsWith("/metadata.json")).length;
      await page.keyboard.press("Enter");
      await sortFrame.locator(`#store-sections .pc2-feed-grid > .card.pc2-card:nth-child(${expectedCount})`).waitFor();
      const targetMeta = metaBefore + 2;
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        const metaNow = requestLog.filter((entry) =>
          entry.token === marketSortPaginationToken && entry.path?.endsWith("/metadata.json")).length;
        if (metaNow >= targetMeta) break;
        await page.waitForTimeout(25);
      }
      await page.waitForTimeout(140);
      eq(await readFeedTitles(), sortExpectedDesc.slice(0, expectedCount), `keyboard Load more reaches ${expectedCount} items in global price-desc order`);
      if (expectedCount < 8) {
        const activeAction = await sortFrame.evaluate(() => document.activeElement?.dataset?.action || "");
        eq(activeAction, "explore-load-more", `Load more keeps keyboard focus after async metadata redraw on page ${expectedCount / 2}`);
      } else {
        const focusInside = await sortFrame.evaluate(() => document.activeElement !== document.body && document.activeElement !== null);
        eq(focusInside, true, "keyboard focus stays inside Marketplace after final page");
      }
    }
    eq(await sortFrame.locator('[data-action="explore-load-more"]').count(), 0, "Load more disappears after last keyboard page");

    // Search across unloaded pages: starting on page 1 (2 loaded, 8 total),
    // searching "Valley Atlas" (on page 4) finds it without falsely showing "No results".
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketSortPaginationToken)}`);
    const searchFrame = await waitForMarketplaceFrame(page);
    await searchFrame.locator('[data-destination="media"]').click();
    await searchFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card:nth-child(2)").waitFor();
    const sawFalseNoResults = await searchFrame.evaluate(() => {
      window.__sawNoResults = false;
      const root = document.getElementById("store-sections");
      if (root) {
        const observer = new MutationObserver(() => {
          if (/\bNo results\b/.test(root.textContent || "")) {
            window.__sawNoResults = true;
          }
        });
        observer.observe(root, { childList: true, subtree: true, characterData: true });
        window.__noResultsObserver = observer;
      }
      return false;
    });
    assert(!sawFalseNoResults, "observer setup");
    await searchFrame.locator("#search-input").fill("Valley Atlas");
    await searchFrame.locator("#store-sections .pc2-feed-grid .card-title").filter({ hasText: "Valley Atlas" }).waitFor();
    const falseNoResults = await searchFrame.evaluate(() => {
      window.__noResultsObserver?.disconnect();
      return Boolean(window.__sawNoResults);
    });
    eq(falseNoResults, false, "searching an item on page 4 never flashes 'No results'");
    await searchFrame.locator("#search-input").fill("NoSuchReleaseXYZ");
    await searchFrame.locator("#store-sections").filter({ hasText: "No results" }).waitFor();
    eq(await searchFrame.locator('[data-action="explore-load-more"]').count(), 0, "Load more absent after exhausting search");
    await searchFrame.locator("#search-input").fill("");
    await searchFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card").first().waitFor();

    // Held-page-2 typing race: type "v", hold offset=2 while typing "alley"
    // past the 50 ms debounce, release page 2, and confirm search resumes past
    // 4 items to find "Valley Atlas" on page 4 without flashing "No results".
    await page.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketSortPaginationToken)}`);
    const raceFrame = await waitForMarketplaceFrame(page);
    await raceFrame.locator('[data-destination="media"]').click();
    await raceFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card:nth-child(2)").waitFor();
    let releaseRacePage2;
    const racePage2Gate = new Promise((resolve) => { releaseRacePage2 = resolve; });
    let racePage2Arrived;
    const racePage2ArrivedPromise = new Promise((resolve) => { racePage2Arrived = resolve; });
    state[marketSortPaginationToken].holdOffsetOnce = {
      offset: 2,
      onArrived: () => racePage2Arrived(),
      gate: racePage2Gate,
    };
    state[marketSortPaginationToken].catalogPageDelayMs = 40;
    try {
      await raceFrame.evaluate(() => {
        window.__sawNoResultsRace = false;
        const root = document.getElementById("store-sections");
        if (root) {
          const observer = new MutationObserver(() => {
            if (/\bNo results\b/.test(root.textContent || "")) {
              window.__sawNoResultsRace = true;
            }
          });
          observer.observe(root, { childList: true, subtree: true, characterData: true });
          window.__noResultsRaceObserver = observer;
        }
      });
      const raceInput = raceFrame.locator("#search-input");
      await raceInput.click();
      await raceInput.pressSequentially("v", { delay: 15 });
      await racePage2ArrivedPromise;
      await raceInput.pressSequentially("alley", { delay: 15 });
      await page.waitForTimeout(140);
      releaseRacePage2();
      await raceFrame.locator("#store-sections .pc2-feed-grid .card-title").filter({ hasText: "Valley Atlas" }).waitFor();
      eq(await raceInput.inputValue(), "valley", "search input preserves latest typed query");
      const raceFalseNoResults = await raceFrame.evaluate(() => {
        window.__noResultsRaceObserver?.disconnect();
        return Boolean(window.__sawNoResultsRace);
      });
      eq(raceFalseNoResults, false, "held-page-2 typing race never flashes 'No results'");
    } finally {
      releaseRacePage2?.();
      state[marketSortPaginationToken].holdOffsetOnce = null;
      state[marketSortPaginationToken].catalogPageDelayMs = 0;
    }
    await raceFrame.locator("#search-input").fill("");
    await raceFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card").first().waitFor();

    // Delayed metadata search: "Valley Atlas" is absent from catalog displayName
    // and arrives only via metadata while a peer metadata read is held open.
    const atlasCatalogItem = state[marketSortPaginationToken].catalogItems.find((entry) => entry.tokenId === "0x17");
    const origAtlasDisplayName = atlasCatalogItem.displayName;
    let releaseSlowMeta;
    const slowMetaGate = new Promise((resolve) => { releaseSlowMeta = resolve; });
    atlasCatalogItem.displayName = "Protected item";
    state[marketSortPaginationToken].metaNameOverride = { "0x17": "Valley Atlas" };
    state[marketSortPaginationToken].holdMetaTokenOnce = { tokenId: "0x11", gate: slowMetaGate };
    const metaPage = await browser.newPage({ viewport: { width: 1040, height: 900 } });
    metaPage.on("pageerror", (error) => pageErrors.push(String(error)));
    metaPage.on("console", recordConsoleError);
    metaPage.on("response", (response) => { if (response.status() >= 400) nonOkResponses.push({ url: response.url(), status: response.status(), method: response.request().method(), token: response.request().headers()["x-elastos-home-token"] || "" }); });
    metaPage.on("requestfailed", (request) => requestFailures.push({ url: request.url(), error: request.failure()?.errorText || "failed" }));
    try {
      await metaPage.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketSortPaginationToken)}`);
      const metaFrame = await waitForMarketplaceFrame(metaPage);
      await metaFrame.locator('[data-destination="media"]').click();
      await metaFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card:nth-child(2)").waitFor();
      await metaFrame.locator("#search-input").fill("Valley Atlas");
      await metaFrame.locator("#store-sections .pc2-feed-grid .card-title").filter({ hasText: "Valley Atlas" }).waitFor();
      releaseSlowMeta();
      await metaPage.waitForTimeout(100);
    } finally {
      releaseSlowMeta?.();
      atlasCatalogItem.displayName = origAtlasDisplayName;
      state[marketSortPaginationToken].metaNameOverride = null;
      state[marketSortPaginationToken].holdMetaTokenOnce = null;
      await metaPage.close();
    }

    // Phone touch pagination inside the real opaque sandboxed iframe.
    const touchContext = await browser.newContext({ viewport: PHONE_VIEWPORT, hasTouch: true, isMobile: true });
    try {
      const touchPage = await touchContext.newPage();
      touchPage.setDefaultTimeout(10000);
      await touchPage.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketSortPaginationToken)}`);
      const touchFrame = await waitForMarketplaceFrame(touchPage);
      if (await touchFrame.locator('[data-destination="media"]').isVisible()) {
        await touchFrame.locator('[data-destination="media"]').click();
      }
      await touchFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card:nth-child(2)").waitFor();
      await setPhoneFormFactor(touchFrame, true);
      if (await touchFrame.locator("#media-options-toggle").isVisible()) {
        await touchFrame.locator("#media-options-toggle").click();
      }
      await touchFrame.locator("#media-sort").selectOption("price-asc");
      await touchFrame.locator("#store-sections .pc2-feed-grid .card-title").filter({ hasText: "Strata" }).waitFor();
      await touchPage.waitForTimeout(160);
      const readTouchTitles = () => touchFrame.locator("#store-sections .pc2-feed-grid .card-title").allTextContents()
        .then((list) => list.map((s) => s.trim()));
      for (const expectedCount of [4, 6, 8]) {
        const tapBtn = touchFrame.locator('[data-action="explore-load-more"]');
        await tapBtn.tap();
        await touchFrame.locator(`#store-sections .pc2-feed-grid > .card.pc2-card:nth-child(${expectedCount})`).waitFor();
        await touchPage.waitForTimeout(160);
        eq(await readTouchTitles(), sortExpectedAsc.slice(0, expectedCount), `phone touch Load more reaches ${expectedCount} items`);
      }
      eq(await touchFrame.locator('[data-action="explore-load-more"]').count(), 0, "Load more disappears after last phone tap");
    } finally {
      await touchContext.close();
    }

    await page.setViewportSize(PHONE_VIEWPORT);
    await waitForFrameWidth(raceFrame, PHONE_VIEWPORT.width);
    await setPhoneFormFactor(raceFrame, true);
    await raceFrame.locator('.chip[data-filter="documents"]').click();
    await raceFrame.locator("#store-sections .pc2-feed-grid .card-title").filter({ hasText: "Between Peaks" }).waitFor();
    const docsPhone = await raceFrame.evaluate(() => {
      const grid = document.querySelector("#store-sections .pc2-feed-grid");
      const hasLegacyDocsGrid = Boolean(document.querySelector("#store-sections .grid.docs"));
      const cols = grid ? getComputedStyle(grid).gridTemplateColumns.trim().split(/\s+/).length : 0;
      const titles = [...document.querySelectorAll("#store-sections .card-title")].map((el) => ({
        text: el.textContent.trim(),
        scrollW: Math.round(el.scrollWidth),
        clientW: Math.round(el.clientWidth),
      }));
      const publishers = [...document.querySelectorAll("#store-sections .card-meta")].map((el) => ({
        text: el.textContent.trim(),
        scrollW: Math.round(el.scrollWidth),
        clientW: Math.round(el.clientWidth),
      }));
      return { hasLegacyDocsGrid, cols, overflowX: document.documentElement.scrollWidth > window.innerWidth + 1, titles, publishers };
    });
    eq(docsPhone.hasLegacyDocsGrid, false, "Documents must reuse unified pc2-feed-grid instead of .grid.docs");
    eq(docsPhone.cols, 1, "Documents must render 1 column on phone");
    eq(docsPhone.overflowX, false, "Documents phone view must not overflow horizontally");
    eq(docsPhone.titles.map((t) => t.text).sort(), ["Between Peaks", "Valley Atlas"], "Documents phone titles");
    for (const entry of [...docsPhone.titles, ...docsPhone.publishers]) {
      assert(entry.scrollW <= entry.clientW + 1, `Documents phone label truncated: ${JSON.stringify(entry)}`);
    }
    for (const filter of ["videos", "musics", "images"]) {
      await raceFrame.locator(`.chip[data-filter="${filter}"]`).click();
      await raceFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card").first().waitFor();
      const check = await raceFrame.evaluate(() => {
        const grid = document.querySelector("#store-sections .pc2-feed-grid");
        return {
          cols: grid ? getComputedStyle(grid).gridTemplateColumns.trim().split(/\s+/).length : 0,
          overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
        };
      });
      eq(check.cols, 1, `${filter} must render 1 column on phone`);
      eq(check.overflowX, false, `${filter} must not overflow horizontally on phone`);
    }
    await raceFrame.locator('[data-action="explore-all"]').click();
    await raceFrame.locator("#store-sections .pc2-feed-grid > .card.pc2-card").first().waitFor();
    await setPhoneFormFactor(raceFrame, false);

    // PC2 navigation shortcuts: authorized My Library launch + Subscriptions
    // shortcut & Channels filter across desktop, 390px phone, and 320px phone,
    // plus signed-out/empty and standalone unauthorized gating.
    const navPage = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    navPage.on("pageerror", (error) => pageErrors.push(String(error)));
    navPage.on("console", recordConsoleError);
    navPage.on("response", (response) => { if (response.status() >= 400) nonOkResponses.push({ url: response.url(), status: response.status(), method: response.request().method(), token: response.request().headers()["x-elastos-home-token"] || "" }); });
    navPage.on("requestfailed", (request) => requestFailures.push({ url: request.url(), error: request.failure()?.errorText || "failed" }));
    try {
      const channelsReadsFor = (tok) => requestLog.filter((entry) =>
        entry.token === tok && entry.path === "/api/apps/marketplace/channels").length;
      await navPage.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketNavLibraryToken)}`);
      const navFrame = await waitForMarketplaceFrame(navPage);
      await navFrame.locator("#media-library-shortcut").waitFor({ state: "visible" });
      await navFrame.locator("#media-subscriptions-shortcut").waitFor({ state: "visible" });
      assert(
        channelsReadsFor(marketNavLibraryToken) === 0,
        "Subscriptions shortcut must not trigger a background /channels read before selection",
      );
      const libOpenBefore = (await readHomeMessages(navPage)).filter((entry) => entry.type === "home:open-target").length;
      await navFrame.locator("#media-library-shortcut").click();
      const libOpens = (await readHomeMessages(navPage)).filter((entry) => entry.type === "home:open-target");
      const libOpen = libOpens.at(-1);
      assert(
        libOpens.length === libOpenBefore + 1
          && libOpen?.target === "library"
          && libOpen.homeToken === marketNavLibraryToken
          && JSON.stringify(libOpen.keys) === JSON.stringify(["homeToken", "target", "type"]),
        "My Library shortcut must send the exact authorized Home launch command",
        libOpen,
      );
      await navFrame.locator("#media-subscriptions-shortcut").click();
      await navFrame.locator('.store-row-shop[data-shop="0x1234567890abcdef1234567890abcdef12345678"]').waitFor();
      assert(
        channelsReadsFor(marketNavLibraryToken) === 1
          && (await navFrame.locator(".store-row-shop").count()) === 1
          && (await navFrame.locator("#store-title").textContent())?.trim() === "Subscriptions"
          && /Showing subscriptions in this channel list\./.test((await navFrame.locator("[data-shops-scope-note]").textContent()) || ""),
        "Subscriptions shortcut must load channels on demand, filter to subscribed channels, and state list scope",
      );
      await navFrame.locator("#search-input").fill("Subscribed");
      assert((await navFrame.locator(".store-row-shop").count()) === 1, "Search must match subscribed channel");
      await navFrame.locator("#search-input").fill("NoSuchChannelXYZ");
      await navFrame.locator("#store-sections").filter({ hasText: "No results" }).waitFor();
      await navFrame.locator('.store-empty-actions [data-action="shops-filter"][data-clear-search="true"]').click();
      await navFrame.locator(".store-row-shop").nth(2).waitFor();
      assert(
        (await navFrame.locator("#search-input").inputValue()) === ""
          && (await navFrame.locator(".store-row-shop").count()) === 3,
        "Empty-state Show all channels must clear the no-match search and reveal all loaded channels",
      );
      await navFrame.locator("#media-subscriptions-shortcut").click();
      await navFrame.locator(".store-row-shop").first().waitFor();

      // Verify 390px phone and 320px narrow phone layouts & interactions.
      for (const vp of [{ width: 390, height: 844 }, { width: 320, height: 640 }]) {
        await navPage.setViewportSize(vp);
        await waitForFrameWidth(navFrame, vp.width);
        await setPhoneFormFactor(navFrame, true);
        await navFrame.locator("#media-view-trigger").click();
        await navFrame.locator("#media-view-menu").waitFor({ state: "visible" });
        const menuButtons = await navFrame.locator("#media-view-menu button:visible").evaluateAll((nodes) =>
          nodes.map((node) => ({
            text: node.textContent?.trim() || "",
            height: Math.round(node.getBoundingClientRect().height),
          })),
        );
        assert(
          menuButtons.map((b) => b.text).join("|") === "Feed|Channels|Subscriptions|My listings|Earnings|My Library"
            && menuButtons.every((b) => b.height >= 44),
          `Phone media view menu at ${vp.width}px must expose Subscriptions, Earnings and My Library as >= 44px targets`,
          menuButtons,
        );
        const beforeMenuLib = (await readHomeMessages(navPage)).filter((entry) => entry.type === "home:open-target").length;
        await navFrame.locator("#media-view-library").click();
        const afterMenuLib = (await readHomeMessages(navPage)).filter((entry) => entry.type === "home:open-target");
        assert(
          afterMenuLib.length === beforeMenuLib + 1 && afterMenuLib.at(-1)?.target === "library",
          `Phone view menu My Library at ${vp.width}px must launch Library through Home`,
          afterMenuLib.at(-1),
        );
        await navFrame.locator("#media-view-trigger").click();
        await navFrame.locator("#media-view-subscriptions").click();
        await navFrame.locator(".store-row-shop").first().waitFor();
        const subOverflow = await navFrame.evaluate(() => ({
          label: document.getElementById("media-view-label")?.textContent?.trim() || "",
          overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
          scrollW: document.documentElement.scrollWidth,
          innerW: window.innerWidth,
        }));
        assert(
          subOverflow.label === "Subscriptions" && !subOverflow.overflowX,
          `Phone Subscriptions at ${vp.width}px must fit without horizontal overflow`,
          subOverflow,
        );
        await navFrame.locator('[data-action="shops-filter"][data-shops-filter="all"]').click();
        await navFrame.locator(".store-row-shop").nth(2).waitFor();
        const allOverflow = await navFrame.evaluate(() => ({
          overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
          scrollW: document.documentElement.scrollWidth,
          innerW: window.innerWidth,
        }));
        assert(
          !allOverflow.overflowX,
          `Phone All channels at ${vp.width}px must fit without horizontal overflow`,
          allOverflow,
        );
        await navFrame.locator('[data-el-drawer-toggle="store-sidebar"]').click();
        await navFrame.locator('#store-sidebar[data-el-drawer-state="open"]').waitFor();
        const drawerItems = await navFrame.locator("#media-subscriptions-shortcut, #media-library-shortcut").evaluateAll((nodes) =>
          nodes.map((node) => ({
            id: node.id,
            visible: node.getBoundingClientRect().height > 0,
            height: Math.round(node.getBoundingClientRect().height),
          })),
        );
        assert(
          drawerItems.length === 2 && drawerItems.every((item) => item.visible && item.height >= 44),
          `Phone drawer at ${vp.width}px must expose Subscriptions and My Library as >= 44px targets`,
          drawerItems,
        );
        const beforeDrawerLib = (await readHomeMessages(navPage)).filter((entry) => entry.type === "home:open-target").length;
        await navFrame.locator("#media-library-shortcut").click();
        const afterDrawerLib = (await readHomeMessages(navPage)).filter((entry) => entry.type === "home:open-target");
        assert(
          afterDrawerLib.length === beforeDrawerLib + 1 && afterDrawerLib.at(-1)?.target === "library",
          `Phone drawer My Library at ${vp.width}px must launch Library through Home`,
          afterDrawerLib.at(-1),
        );
      }

      // Signed-out / zero-subscriptions state: excludes owned & none, offers Show all channels.
      await navPage.setViewportSize({ width: 1280, height: 900 });
      await navPage.goto(`http://127.0.0.1:${port}/fixture-token/${encodeURIComponent(marketNavNoSubToken)}`);
      const noSubFrame = await waitForMarketplaceFrame(navPage);
      await noSubFrame.locator("#media-subscriptions-shortcut").waitFor({ state: "visible" });
      await noSubFrame.locator("#media-subscriptions-shortcut").click();
      await noSubFrame.locator("#store-sections").filter({ hasText: "No subscriptions found in this list" }).waitFor();
      assert(
        (await noSubFrame.locator(".store-row-shop").count()) === 0,
        "Owned and unsubscribed channels must not appear under Subscriptions",
      );
      await noSubFrame.locator('.store-empty-actions [data-action="shops-filter"][data-clear-search="true"]').click();
      await noSubFrame.locator(".store-row-shop").nth(1).waitFor();
      assert(
        (await noSubFrame.locator(".store-row-shop").count()) === 2,
        "Show all channels from empty Subscriptions must reveal all channels",
      );

      // Standalone / missing Home authorization: My Library shortcuts stay hidden.
      await navPage.goto(`http://127.0.0.1:${port}/apps/marketplace/`);
      await navPage.locator("#store-title").waitFor();
      assert(
        !(await navPage.locator("#media-library-shortcut").isVisible())
          && !(await navPage.locator("#media-view-library").isVisible()),
        "Standalone Marketplace without Home authorization must hide My Library shortcuts",
      );
    } finally {
      await navPage.close();
    }

    assert(notFoundPaths.length === 0, "Marketplace layout smoke hit unexpected fixture paths", notFoundPaths);
    // An item that published no metadata document answers 404, and the shelf
    // renders its file name instead. That is an expected answer rather than a
    // failure, so it is named here rather than counted.
    const metadataMisses = nonOkResponses.filter((entry) =>
      entry.url.endsWith(`/content/${mediaBareMetadataCid}/metadata.json`) && entry.status === 404);
    const importedMisses = nonOkResponses.filter((entry) =>
      entry.url.endsWith(importedMetadataPath) && entry.status === 404 && entry.token === normalToken);
    assert(importedMisses.length === 1, "Only the first imported preview document read should fail", importedMisses);
    // The deliberate `/listing` refusals whose wording the sheet test reads.
    const listingRefusals = nonOkResponses.filter((entry) =>
      entry.url.endsWith("/api/apps/marketplace/listing") && [400, 404, 409, 503].includes(entry.status));
    const unexpectedNonOk = nonOkResponses.filter((entry) =>
      !metadataMisses.includes(entry) && !importedMisses.includes(entry) && !listingRefusals.includes(entry));
    assert(
      metadataMisses.length > 0,
      "An item with no published document must be answered, not left hanging",
    );
    assert(
      unexpectedNonOk.length === 2
        && unexpectedNonOk.some((entry) =>
          entry.url === `http://127.0.0.1:${port}/api/capsules/catalog`
            && entry.status === 500
            && entry.token === errorToken
            && entry.method === "GET",
        )
        && unexpectedNonOk.some((entry) =>
          entry.url === `http://127.0.0.1:${port}/api/provider/object/list_runtime_custody`
            && entry.status === 500
            && entry.token === mediaErrorToken
            && entry.method === "POST",
        ),
      "Marketplace layout smoke must see only the deliberate catalog and media fixture failures",
      unexpectedNonOk,
    );
    assert(pageErrors.length === 0, "Marketplace layout smoke saw page errors", pageErrors);
    const expectedConsoleError = "Failed to load resource: the server responded with a status of 500 (Internal Server Error)";
    const expectedConsole500Urls = [
      `http://127.0.0.1:${port}/api/capsules/catalog`,
      `http://127.0.0.1:${port}/api/provider/object/list_runtime_custody`,
    ];
    const expectedMetadataMiss = "Failed to load resource: the server responded with a status of 404 (Not Found)";
    const expectedListingRefusals = [
      "Failed to load resource: the server responded with a status of 400 (Bad Request)",
      "Failed to load resource: the server responded with a status of 409 (Conflict)",
      "Failed to load resource: the server responded with a status of 503 (Service Unavailable)",
    ];
    assert(listingRefusals.length === 4, "Each deliberate listing refusal must be answered once", listingRefusals);
    const console500Errors = consoleErrors.filter((entry) => entry.text === expectedConsoleError);
    const unexpectedConsoleErrors = consoleErrors.filter(
      (entry) => entry.text !== expectedConsoleError
        && entry.text !== expectedMetadataMiss
        && !expectedListingRefusals.includes(entry.text),
    );
    const observedConsole500Urls = [...new Set(console500Errors.map((entry) => entry.url))].sort();
    assert(
      console500Errors.every((entry) => expectedConsole500Urls.includes(entry.url))
        && JSON.stringify(observedConsole500Urls) === JSON.stringify([...expectedConsole500Urls].sort()),
      "Marketplace layout smoke must see console 500 errors only for the deliberate catalog and media fixture URLs",
      { console500Errors, expectedConsole500Urls },
    );
    assert(unexpectedConsoleErrors.length === 0, "Marketplace layout smoke saw console errors", unexpectedConsoleErrors);
    // A person can leave the shelf while its documents are still arriving, and
    // the browser abandons those reads. The shelf keeps the file names Runtime
    // sent and says nothing, which is the whole point of asking for titles
    // after the items are already on screen.
    const abandonedReads = requestFailures.filter((entry) =>
      entry.url.endsWith("/metadata.json") && entry.error === "net::ERR_ABORTED");
    assert(
      requestFailures.length === abandonedReads.length,
      "Marketplace layout smoke saw failed browser requests",
      requestFailures.filter((entry) => !abandonedReads.includes(entry)),
    );
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolveClose) => server.close(() => resolveClose()));
    await browser.close();
  }
}

run()
  .then(() => {
    console.log("marketplace-product-layout-smoke: OK");
  })
  .catch((error) => {
    console.error(error.stack || String(error));
    process.exitCode = 1;
  });
