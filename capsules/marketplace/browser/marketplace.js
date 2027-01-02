// Marketplace reads the capsule catalog and the protected-item shelf, and asks
// Home to launch what a person chooses. The listing contract it reads lives in
// `src/listing.js`, beside the tests that pin it against Runtime's producer.
import {
  MAX_RUNTIME_CUSTODY_LISTINGS,
  RUNTIME_CUSTODY_MINT_ID,
  buyOutcomeFromAnswer,
  isCustodyPurchaseComplete,
  parseRuntimeCustodyListings,
  uint256Decimal,
  viewerForListing,
  marketListingStartFromInput,
  runtimeListingStateCopy,
  feeReplacementStatusCopy,
} from "./src/listing.js";
// The market listing contract (Runtime's `elastos.marketplace.listing/v1`)
// and the `buy_offer` answer contract, read exactly as `src/market-listing.js`
// and its test pin them against Runtime's producer. Buy is a separate
// workflow from open (shared-context.md D1): these never touch a mint.
import {
  CUSTODY_ELSEWHERE_COPY,
  buyOpenWarning,
  buyRefusalCopy,
  offerCompletionMessage,
  DOWNLOAD_SAVED_COPY,
  MAX_MARKET_OFFERS,
  downloadControl,
  downloadRefusalCopy,
  isMarketplaceOfferBuyBlocked,
  marketItemClaim,
  marketItemKey,
  offerRightsSummary,
  offerSheetReadabilityCopy,
  offersWithRecordedAttempt,
  parseBuyOfferAnswer,
  parseMarketListing,
} from "./src/market-listing.js";
// An item Base has not finalized yet: Runtime answers a click's listing read
// `pending_finality`, and the person is told how long it usually takes.
import {
  PENDING_FINALITY_CODE,
  finalityCopy,
  pendingFinalityFromAnswer,
} from "./src/market-finality.js";
// Explore cards come from the catalog alone (#781): each row carries its buy
// claim, its offers and `cardAction`, and a click's own answer is kept as a
// card override. No card reads the chain.
import { catalogItemFromAnswer, offerListingFromCatalogRow, updateCatalogOffers } from "./src/catalog-item.js";
import {
  cardIdentityKey,
  createCardOverrides,
  effectiveCardAction,
  overrideFromBuyOutcome,
  overrideFromListing,
  overrideFromOpenRefusal,
} from "./src/card-overrides.js";
// The controls each Explore card offers, from what the page knows.
import { cardMenuMarkup, catalogCardControl, catalogSecondaryActions, formatBadge } from "./src/market-card.js";
// Shops cards from the channel list alone.
import {
  elaCityChannelUrl,
  isSubscribedShop,
  planWithCurrentTerms,
  sheetPlans,
  shopActionMarkup,
  shopFromAnswer,
  subscribeSheetMarkup,
} from "./src/shop-card.js?v=marketplace-20270101";
import { parseSubscribePlanAnswer, subscribePlanRequestBody } from "./src/subscribe-plan.js";
import {
  autoResumeKeyForAttempt,
  computeResaleSplitPreview,
  earningsTotalBadges,
  formatDeciPercent,
  formatTokenDecimal,
  parseDecimalToHex,
  parseHexBigInt,
  resaleAttemptStatusCopy,
  shortContractAddress,
  validateResaleForm,
  withdrawAttemptStatusCopy,
} from "./src/earnings-resale.js?v=marketplace-20270101";
// Covers and metadata come from this Home's own content store, with its token.
import { createContentReader, hydrateContentImages } from "./src/content-reads.js?v=marketplace-20261218c";
import { createInlineOfferPreview, createPreviewDialog, publicPreview } from "./src/listing-preview.js";
import { sharedModelOffers, REMOTE_MODEL_ID, detailPublisher, rowSubtitle } from "./model-services.js?v=download-progress-20261112";
import { createHomeNavigationClient } from "/apps/home/home-navigation-client.js";

(function () {
  const params = new URLSearchParams(window.location.search);
  let homeToken = new URLSearchParams(window.location.hash.replace(/^#/, "")).get("home_token") || "";
  const contentReader = createContentReader({ token: homeToken });
  const homeParentOrigin = params.get("home_origin") || "";
  const DEFAULT_POOL_CONNECT_API = "/api/protected-content/default-pool/connect";
  const DEFAULT_POOL_CONNECT_OPERATION = "protected_content.default_pool.connect";
  const DEFAULT_POOL_CONNECT_SCHEMA = "elastos.protected-content.default-pool.connect/v1";
  // Home renews this frame's launch authority before it expires (#532):
  // requests, content reads and an open model detail take the current token.
  createHomeNavigationClient({ homeToken, homeOrigin: homeParentOrigin, target: "marketplace",
    onHomeToken(token) {
      contentReader.setToken(token);
      detailModels?.setToken(token);
      homeToken = token;
      if (typeof syncLibraryShortcuts === "function") syncLibraryShortcuts();
    },
  });

  const state = {
    apps: [],
    mediaListings: [],
    destination: "discover",
    // Which of Media's three surfaces is showing. Held here and nowhere else:
    // this capsule keeps no browser storage, so a reload returns to Explore,
    // which is the surface that works without anything external.
    mediaTab: "explore",
    search: "",
    appLoading: true,
    mediaLoading: true,
    appLoadError: null,
    mediaLoadError: null,
    mediaTruncated: false,
    // Runtime policy: protected content (Media) ships after 0.8.0 (#91).
    protectedContent: false,
    defaultPoolStatus: "unknown",
    modelCatalogState: "unconfigured",
    sharedModels: [],
    sharedLoading: false,
    sharedLoaded: false,
    remoteAvailability: [],
    mediaRejected: 0,
    hiddenExploreAccessKeys: [],
    // Shops reads an outside index, so it carries the three answers that are
    // not "here are the channels": nobody has approved the read, the index
    // could not be reached, or it answered with nothing.
    shops: [],
    shopsLoading: false,
    shopsLoaded: false,
    shopsLoadError: null,
    shopsNeedsApproval: false,
    shopsUnavailable: false,
    shopsAwaitingApproval: false,
    shopsFilter: "all",
    selectedShop: "",
    importLinkOpen: false,
    // The group a person opened from a "See all" link, or "" for the shelf.
    exploreGroup: "",
    // What anyone has minted, as the index reports it, each with the
    // index's own Buy or Open answer. Explore shows these; My listings
    // never does.
    catalog: [],
    // First page in flight, so a channel can supersede a filtered Feed read.
    catalogLoading: "",
    catalogLoaded: false,
    // When the last market read finished (ms), for CATALOG_STALE_MS.
    catalogReadAt: 0,
    // Explore shows the market only once the market has answered: with its
    // items, or with a request for approval. Until then it is loading, and a
    // market that could not be reached is said to be one.
    catalogReady: false,
    catalogFailed: false,
    catalogNeedsApproval: false,
    catalogAwaitingApproval: false,
    mediaRefreshing: false,
    // Which kind the chips are filtering to, and the order items arrive in.
    exploreFilter: "all",
    exploreSort: "newest",
    // How many items the market holds for the order and kind shown, and where
    // its next page starts (null: none). The market counts; this page does not.
    catalogTotal: null,
    catalogNextOffset: null,
    catalogLoadingMore: false,
    // The read the rows in `catalog` answer. Rows of another order or kind
    // are never shown under this one's title.
    catalogQuery: "",
    // Earnings (#787): strictly read from Runtime (`rewardsOf` + observational
    // pending withdrawal status). Never persisted in browser storage.
    earningsData: null,
    earningsLoading: false,
    earningsReadId: 0,
    earningsLoaded: false,
    earningsError: null,
    earningsBusyKey: "",
    earningsStatusNote: "",
    earningsStatusError: false,
  };
  const resaleTermsByKey = new Map();
  const resaleReads = new Map();
  const resaleUiByKey = new Map();

  // The title, cover and public preview belong to the immutable metadata
  // folder. An item that changes folders gets a new read, and a shelf and
  // offer sheet showing the same folder can share one read.
  //
  // Presentation only. Price, quantity, availability and who may open it are
  // answered by Runtime in the listing itself and are never taken from here.
  const listingMetadata = new Map();
  const previewMetadata = new Map();
  const pendingMetadataReads = new Map();
  const listingMetadataAsked = new Set();
  let metadataRenderScheduled = false;
  // What identifies one item on this shelf.
  //
  // A listing this Home holds answers to its mint. An item known only to the
  // index has no mint here at all, and is named by the asset instead --
  // channel and token, which is how the chain names it.
  const itemKey = (item) => item.mintId || item.catalogId || "";
  // What a price is denominated in, keyed by the token's address: its decimals
  // and the name a person knows it by. Read once from this Home, which holds
  // the same allow-list a mint is priced against.
  const payTokens = new Map();

  // What each purchase in flight is waiting for, keyed by mint. A purchase
  // lives in Runtime, not here: this only remembers what to show while this
  // page stays open. After a reload, Continue resumes the same attempt.
  const pendingMediaBuys = new Map();
  const pendingDownloads = new Set();
  let importInFlight = false;
  let defaultPoolConnectPending = false;
  const BUY_POLL_MS = 4000;
  // A first market read that fails is asked once more, after this long, and
  // then the page waits for the person. One retry per page open.
  const CATALOG_RETRY_MS = 2000;
  // How long one market read stays current. Explore looked at again after
  // this -- the tab chosen, or the page back in sight -- asks the market
  // again, so a page left open still shows what was minted since.
  const CATALOG_STALE_MS = 5 * 60 * 1000;
  let catalogRetryUsed = false;
  // Which market read is the latest. An older read that lands after a newer
  // one started (a refresh during the first load) changes nothing.
  let catalogReadSeq = 0;
  let earningsPollTimer = 0;
  let resalePollTimer = 0;
  const autoResumedAttempts = new Set();
  let pendingAutoplayPreviewKey = "";
  const MAX_SEARCH_AUTO_PAGES = 16;
  let searchScanSeq = 0;
  let searchScanTimer = 0;
  let searchScanPending = false;
  let mediaReadSeq = 0;
  let myListingsRead = null;
  let shellVisible = true;
  let pageVisible = !document.hidden;
  // Home can also send the launch query as a message while the first read runs.
  let launchListingUri = params.get("listing_uri");
  const BUY_POLL_BUDGET_MS = 15 * 60 * 1000;
  let detailPreviousFocus = null;
  let detailReturnTarget = null;
  let detailModels = null;
  let pendingModelLaunch = null;
  const MODEL_CONTENT_CID = /^bafybei[a-z2-7]{51}[aeimquy4]$/;
  const MODEL_OFFER_ID = /^model:[0-9a-f]{64}$/;

  // Runtime owns each purchase. The page keeps its controls for the same
  // account and asset, even if the seller changes the price or payment token.
  const pendingOfferBuys = new Map();
  // A purchase of an item Runtime answered is already in progress on terms
  // recorded earlier (`attempt_in_progress`), keyed like `pendingOfferBuys`:
  // The recorded offer belongs to this buyer and asset. It is null if the purchase
  // runs through another path and names no seller here. It lasts for this
  // page's life, and clears on any other answer for the item.
  const recordedOfferAttempts = new Map();
  // The last account each chain's listing answer named (chainNamespace ->
  // opaque access subject). A sheet opened from the catalog has no answer
  // yet, so its purchase belongs to this account.
  const knownAccessSubjects = new Map();
  // Which items a click is reading now, keyed by `catalogLedgerKey`, so a
  // second press on the same Explore card cannot start a second read.
  const catalogListingLoading = new Set();
  // Items whose cached quote reverted on chain, keyed by `catalogLedgerKey`.
  // Forces a live `readMarketListing` call before Buy can be offered again.
  const catalogQuoteInvalidated = new Set();
  // Which market items' copies are being fetched now, keyed by
  // `catalogLedgerKey`, so a second press asks nothing more.
  const pendingMarketDownloads = new Set();
  // What a click learned about one Explore card (already owned, pool not
  // connected, no access...), for this page's life. A card shows the
  // catalog's answer unless a click learned otherwise.
  const cardOverrides = createCardOverrides();
  // The copies a download on this page built, keyed by `cardIdentityKey`:
  // `{mintId, contentKind}`. A bought copy is on no shelf, so this is how
  // Open finds it again without asking the chain.
  const downloadedMints = new Map();
  // What a Buy click says when neither the catalog nor the listing names an offer.
  const NOT_FOR_SALE_COPY = "This item is not for sale right now.";
  // The Inbox id of the market catalog approval request, as Runtime files it
  // (notifications.rs `external_http_request_notification_id` with
  // MARKETPLACE_DIRECTORY_HTTP_REQUEST_ID). Home accepts this one id from
  // Marketplace, beside wallet approval ids.
  const MARKET_CATALOG_INBOX_REQUEST = "external-http-request:marketplace-directory";
  // The listing the offer sheet is currently showing, so a click on one of
  // its rows knows which offer it is buying.
  let currentOfferListing = null;
  // The channel the Subscribe sheet is showing, and per channel: the
  // subscription this page is driving, the attempt Runtime recorded on other
  // terms (`attempt_in_progress`), and the sheet's note.
  let currentSubscribeShop = null;
  const pendingSubscriptions = new Map();
  const recordedSubscriptions = new Map();
  const subscribeNotes = new Map();
  const subscribeWalletMissing = new Set();
  let homeChromeReady = false;
  let lastHomeMenuManifestSignature = "";
  let pendingImportLink = "";
  let userSelectedDestination = false;

  const els = {
    categoryList: document.querySelector("#category-list"),
    loadingState: document.querySelector("#loading-state"),
    loadError: document.querySelector("#load-error"),
    storeMain: document.querySelector("#store-main"),
    storeSections: document.querySelector("#store-sections"),
    storeTitle: document.querySelector("#store-title"),
    storeModeSwitch: document.querySelector("#store-mode-switch"),
    installedBadge: document.querySelector("#installed-badge"),
    detailModal: document.querySelector("#detail-modal"),
    detailContent: document.querySelector("#detail-content"),
    previewDialog: document.querySelector("#listing-preview"),
    feeReplacementDialog: document.querySelector("#fee-replacement-dialog"),
    searchInput: document.querySelector("#search-input"),
    mediaHead: document.querySelector("#media-head"),
    mediaNavGroup: document.querySelector("#media-nav-group"),
    mediaTabs: document.querySelector("#media-tabs"),
    mediaSubscriptionsShortcut: document.querySelector("#media-subscriptions-shortcut"),
    mediaLibraryShortcut: document.querySelector("#media-library-shortcut"),
    mediaViewPicker: document.querySelector("#media-view-picker"),
    mediaViewTrigger: document.querySelector("#media-view-trigger"),
    mediaViewLabel: document.querySelector("#media-view-label"),
    mediaViewMenu: document.querySelector("#media-view-menu"),
    mediaViewLibrary: document.querySelector("#media-view-library"),
    mediaToolbar: document.querySelector("#media-toolbar"),
    mediaChips: document.querySelector("#media-chips"),
    mediaOptionsToggle: document.querySelector("#media-options-toggle"),
    mediaOptionsPane: document.querySelector("#media-options-pane"),
    mediaSort: document.querySelector("#media-sort"),
    importForm: document.querySelector("#import-listing"),
    importToggle: document.querySelector("#import-listing-toggle"),
    importInput: document.querySelector("#import-listing-uri"),
    importSubmit: document.querySelector("#import-listing-submit"),
    toast: document.querySelector("#toast"),
  };

  const previewDialog = createPreviewDialog(els.previewDialog, contentReader);
  const inlinePreview = createInlineOfferPreview(contentReader, {
    onRestore: (stage) => bindAppActions(stage),
  });

  const categories = [
    { id: "apps", label: "Apps", icon: "package" },
    { id: "viewers", label: "Viewers", icon: "play" },
    { id: "models", label: "Models", icon: "package" },
    { id: "content", label: "Home content", icon: "document" },
  ];

  // Every model row and detail, local or shared, uses the content icon.
  const MODEL_ICON = { icon: "document", gradient: "gradient-green", iconRoute: "" };

  const icons = {
    package: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16.5 9.4l-9-5.19M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>',
    play: '<svg viewBox="0 0 24 24" fill="currentColor"><polygon points="5 3 19 12 5 21 5 3"></polygon></svg>',
    document: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 3h7l4 4v14H7V3zm6 1.5V8h3.5L13 4.5zM9 12h6v1.5H9V12zm0 3h6v1.5H9V15z"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"></circle><path d="m21 21-4.35-4.35"></path></svg>',
    close: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M19 6.41 17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M9 16.17 4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg>',
    share: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v12"></path><path d="m8 7 4-4 4 4"></path><path d="M5 13v6a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-6"></path></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v12"></path><path d="m8 11 4 4 4-4"></path><path d="M5 19h14"></path></svg>',
    mediaOutline: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><rect x="2.5" y="5.5" width="19" height="13" rx="3"></rect><path d="m10.5 9.8 4.6 2.7-4.6 2.7V9.8Z"></path></svg>',
    playFill: '<svg viewBox="0 0 24 24" fill="currentColor"><polygon points="7 4 20 12 7 20 7 4"></polygon></svg>',
    media: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="14" rx="2"></rect><path d="m10 9 5 3-5 3V9Z" fill="currentColor" stroke="none"></path></svg>',
  };

  const CAPSULE_ICON_ROUTE = /^\/apps\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+\.png$/;
  const MEDIA_TABS = ["explore", "shops", "mine", "earnings"];
  // The shelf's sections, in the order a person sees them, each matched by the
  // MIME Runtime published. The kind comes from Runtime rather than from the
  // creator's chosen category: a category is a label on a document this app
  // fetches separately and may not have yet, and a shelf that regroups itself
  // once a fetch lands is a shelf that moved under someone's hand.
  // `shape` is how a card holds its cover, and it follows what the thing is
  // rather than which kind Runtime calls it: an image and a video both fill a
  // frame, and only a document stands a page at the foot of the card.
  // What a frame shows while it has no cover: the kind of thing it holds. A
  // page-shaped card (a document) shows its title on a page instead.
  const KIND_PLACEHOLDER_ICON = { videos: "i-media", musics: "i-music", images: "i-image", other: "i-box" };
  const EXPLORE_GROUPS = [
    { id: "videos", title: "Videos", shape: "wide", limit: 3, matches: (mime) => mime.startsWith("video/") },
    { id: "musics", title: "Audio", shape: "wide", limit: 3, matches: (mime) => mime.startsWith("audio/") },
    {
      id: "documents",
      title: "Documents",
      shape: "page",
      // A page is narrower than a frame, so one more fits the same row.
      limit: 5,
      matches: (mime) => mime === "application/pdf"
        || mime.startsWith("text/")
        || mime === "application/epub+zip"
        || mime.startsWith("application/vnd.comicbook")
        || mime === "application/x-cbz" || mime === "application/x-cbr"
        || mime === "application/msword"
        || mime.startsWith("application/vnd.openxmlformats-officedocument")
        || mime.startsWith("application/vnd.oasis.opendocument"),
    },
    { id: "images", title: "Images", shape: "wide", limit: 3, matches: (mime) => mime.startsWith("image/") },
    // Everything Runtime published that none of the above claims. It is named
    // rather than dropped: an item on this Home that no section wanted would
    // otherwise be invisible to the person who owns it.
    { id: "other", title: "Other", shape: "wide", limit: 3, matches: () => true },
  ];
  // How many items a section shows before it offers the rest, when its own
  // kind does not say and its width is not known yet. A shelf is meant to fit
  // on screen.
  const EXPLORE_ROW_LIMIT = 3;
  // A shelf on the Explore landing is one row of cards of one fixed size per
  // shape -- a frame is landscape, a page portrait -- holding as many as its
  // width fits. These are the stylesheet's track sizes (.grid.shelf).
  const SHELF_CARD_WIDTH = { wide: 300, page: 196 };
  const SHELF_GAP = 20;
  // The capacities the shelves on screen were drawn for (shelfCapacityKey).
  let shelfFitDrawn = "";
  // The app that makes a listing. Named once: this app launches it, and never
  // pretends to do its work.
  const CREATOR_CAPSULE_ID = "creator";
  const LIBRARY_CAPSULE_ID = "library";
  // A title longer than this is not a title. Bounded because it comes from a
  // document published by whoever minted the item.
  const MAX_LISTING_TITLE_CHARS = 120;
  // A shared link names the asset only (shared-context.md D3): the folder
  // CID, under either scheme a person might paste it with. No path, no
  // query, no seller -- the same shape `market-listing.js`'s own `ASSET_URI`
  // accepts, checked here before Runtime is asked anything.
  const NATIVE_PAY_TOKEN = "0x0000000000000000000000000000000000000000";

  boot();

  async function boot() {
    renderCategories();
    bindEvents();
    announceHomeChrome();
    await loadData();
    render();
    applyModelsLaunch(modelsQueryFromLocation());
    const listingUri = launchListingUri;
    launchListingUri = undefined;
    if (listingUri) await openHomeListing(listingUri);
  }

  function announceHomeChrome() {
    if (homeChromeReady || !homeToken || !homeParentOrigin || window.top === window) {
      return;
    }
    window.top.postMessage({ type: "home:app-ready", homeToken }, homeParentOrigin);
    homeChromeReady = true;
    syncHomeMenuManifest();
  }

  function syncHomeMenuManifest() {
    if (!homeChromeReady) {
      return;
    }
    const manifest = {
      type: "home:menu-manifest",
      homeToken,
      menus: [
        {
          title: "File",
          items: [
            { label: "New Window", cmd: "__new-window" },
            { label: "Close Window", cmd: "__close-window" },
          ],
        },
        {
          title: "View",
          items: [{ label: "Refresh", cmd: "refresh" }],
        },
      ],
    };
    const signature = JSON.stringify(manifest.menus);
    if (signature === lastHomeMenuManifestSignature) {
      return;
    }
    lastHomeMenuManifestSignature = signature;
    window.top.postMessage(manifest, homeParentOrigin);
  }

  // A hidden tab reads nothing on its own; back in sight, a surface whose
  // read went stale while the page was away is asked again.
  function onVisibilityChange() {
    const visible = shellVisible && !document.hidden;
    if (visible === pageVisible) return;
    pageVisible = visible;
    if (!visible) {
      previewDialog.close();
      return;
    }
    reloadMyListings();
    // A Wallet decision can arrive while Marketplace is in the background.
    ensureMediaTabData({ refreshEarnings: true });
  }

  function bindEvents() {
    document.addEventListener("visibilitychange", onVisibilityChange);
    document.addEventListener("visibilitychange", () => {
      if (
        shellVisible
        && !document.hidden
        && currentOfferListing
        && (currentOfferListing.manageResale || offerSheetOwnershipCopy(currentOfferListing.accessState))
      ) {
        void loadResaleTerms(currentOfferListing.item.ledger, currentOfferListing.item.tokenId, currentOfferListing.asset?.title || "", { force: true });
      }
    });
    window.addEventListener("pagehide", previewDialog.close);
    els.importToggle?.addEventListener("click", () => {
      state.importLinkOpen = !state.importLinkOpen;
      els.importForm.classList.toggle("is-open", state.importLinkOpen);
      els.importToggle.setAttribute("aria-expanded", state.importLinkOpen ? "true" : "false");
      if (state.importLinkOpen) {
        els.importInput.focus();
      }
    });
    els.importInput.addEventListener("input", () => {
      els.importInput.removeAttribute("aria-invalid");
      if (showToast.source === els.importInput) {
        window.clearTimeout(showToast.timer);
        els.toast.classList.remove("visible");
        showToast.source = null;
      }
    });
    els.importForm.addEventListener("submit", (event) => {
      event.preventDefault();
      importListing(els.importInput.value);
    });

  els.searchInput.addEventListener("input", (event) => {
      if (currentOfferListing) closeDetail({ restoreFocus: false });
      state.search = event.target.value.trim().toLowerCase();
      renderSections();
      if (state.search && catalogShelf() && state.catalogNextOffset !== null) {
        scheduleCatalogSearchScan();
      } else {
        cancelCatalogSearchScan();
      }
    });
    document.querySelectorAll("[data-destination]").forEach((node) => {
      if (node.closest("#category-list") || node.closest("#media-tabs")) {
        return;
      }
      node.addEventListener("click", () => {
        userSelectedDestination = true;
        selectDestination(node.dataset.destination);
      });
    });
    els.storeModeSwitch?.querySelectorAll("[data-quick-destination]").forEach((node) => {
      node.addEventListener("click", () => {
        userSelectedDestination = true;
        selectDestination(node.dataset.quickDestination);
      });
    });
    els.mediaTabs.querySelectorAll("[data-media-tab]").forEach((node) => {
      node.addEventListener("click", () => {
        userSelectedDestination = true;
        const tab = node.dataset.mediaTab;
        if (state.destination !== "media") {
          selectDestination("media", { silent: true });
          selectMediaTab(tab, { force: true });
        } else {
          selectMediaTab(tab);
        }
      });
    });
    els.mediaSubscriptionsShortcut?.addEventListener("click", () => {
      openSubscriptions();
    });
    els.mediaLibraryShortcut?.addEventListener("click", () => {
      openLibrary();
    });
    els.mediaViewTrigger?.addEventListener("click", (event) => {
      event.stopPropagation();
      const opening = Boolean(els.mediaViewMenu?.hidden);
      closeMediaPopovers();
      if (opening && els.mediaViewMenu) {
        els.mediaViewMenu.hidden = false;
        els.mediaViewTrigger.setAttribute("aria-expanded", "true");
      }
    });
    els.mediaViewMenu?.querySelectorAll("[data-media-view]").forEach((node) => {
      node.addEventListener("click", (event) => {
        event.stopPropagation();
        closeMediaPopovers();
        if (node.dataset.mediaView === "subscriptions") {
          openSubscriptions();
          return;
        }
        selectMediaTab(node.dataset.mediaView);
      });
    });
    els.mediaViewLibrary?.addEventListener("click", (event) => {
      event.stopPropagation();
      openLibrary();
    });
    els.mediaOptionsToggle?.addEventListener("click", (event) => {
      event.stopPropagation();
      const opening = !els.mediaOptionsPane?.classList.contains("is-open");
      closeMediaPopovers();
      if (opening && els.mediaOptionsPane) {
        els.mediaOptionsPane.classList.add("is-open");
        els.mediaOptionsToggle.setAttribute("aria-expanded", "true");
      }
    });
    // The toolbar is in the page rather than rendered, so its controls are
    // bound here. `bindAppActions` only reaches markup this app drew.
    bindAppActions(els.mediaToolbar);
    // A shelf's row follows the window.
    watchShelfWidth(els.storeSections, refitShelves);
    els.mediaSort.addEventListener("change", (event) => {
      const order = String(event.target.value || "newest");
      const changed = order !== state.exploreSort;
      state.exploreSort = order;
      // The market sorts, so a new order is a new read from its first page.
      // The same order again is only a repaint.
      if (changed && catalogShelf()) {
        loadCatalogItems().then(render);
      }
      renderSections();
    });
    els.detailModal.addEventListener("click", (event) => {
      if (event.target === els.detailModal && !currentOfferListing) {
        closeDetail();
      }
    });
    document.addEventListener("keydown", (event) => {
      if (els.feeReplacementDialog?.open || els.previewDialog.open) return;
      if (event.key === "Escape" && (document.querySelector(".menu-list:not([hidden])")
        || (els.mediaViewMenu && !els.mediaViewMenu.hidden)
        || els.mediaOptionsPane?.classList.contains("is-open"))) {
        event.preventDefault();
        const trigger = document.activeElement?.closest(".menu")?.querySelector('[aria-expanded="true"]');
        closeCardMenus();
        closeMediaPopovers();
        trigger?.focus({ preventScroll: true });
        return;
      }
      if (event.key === "Escape" && els.detailModal.classList.contains("active")) {
        event.preventDefault();
        if (inlinePreview.isActive()) {
          inlinePreview.close({ restoreFocus: true });
          return;
        }
        closeDetail();
        return;
      }
      if (event.key === "Tab" && !currentOfferListing && els.detailModal.classList.contains("active")) {
        trapDetailFocus(event);
      }
    });
    document.querySelector(".store-sidebar")?.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowDown" && event.key !== "ArrowUp") {
        return;
      }
      const field = event.target;
      if (
        field instanceof HTMLElement &&
        (field.matches("input, textarea, select") || field.isContentEditable)
      ) {
        return;
      }
      const items = [...document.querySelectorAll(".store-nav-item")]
        .filter((node) => !node.hidden && !node.closest("[hidden]"));
      if (!items.length) {
        return;
      }
      const current = event.target.closest?.(".store-nav-item");
      let index = current
        ? items.indexOf(current)
        : items.findIndex((node) => node.classList.contains("selected"));
      if (index < 0) {
        index = 0;
      }
      event.preventDefault();
      const next = event.key === "ArrowDown"
        ? Math.min(items.length - 1, index + 1)
        : Math.max(0, index - 1);
      const item = items[next];
      item.focus();
      if (item.dataset.destination && !item.dataset.mediaTab) {
        selectDestination(item.dataset.destination);
      } else if (item.dataset.mediaTab) {
        userSelectedDestination = true;
        if (state.destination !== "media") {
          selectDestination("media", { silent: true });
          selectMediaTab(item.dataset.mediaTab, { force: true });
        } else {
          selectMediaTab(item.dataset.mediaTab);
        }
      }
    });
    document.addEventListener("click", (event) => {
      if (!event.target.closest(".menu")) {
        closeCardMenus();
      }
      if (!event.target.closest("#media-view-picker")
          && !event.target.closest("#media-options-pane")
          && !event.target.closest("#media-options-toggle")) {
        closeMediaPopovers();
      }
    }, true);
    window.addEventListener("message", handleTrustedHomeMessage);
  }

  function handleTrustedHomeMessage(event) {
    if (event.origin !== "null" || event.source !== window.parent) {
      return;
    }
    const data = event.data;
    if (data?.type === "elastos:shell-layout" && typeof data.layout?.visible === "boolean") {
      shellVisible = data.layout.visible;
      onVisibilityChange();
      return;
    }
    if (data?.type === "elastos.marketplace.navigate/v1") {
      const keys = data && typeof data === "object" ? Object.keys(data).sort() : [];
      if (data.homeToken !== homeToken || keys.length !== 3
          || keys[0] !== "homeToken" || keys[1] !== "query" || keys[2] !== "type") {
        return;
      }
      if (
        data.query &&
        typeof data.query === "object" &&
        !Array.isArray(data.query) &&
        Object.keys(data.query).length === 1 &&
        typeof data.query.listing_uri === "string"
      ) {
        if (launchListingUri !== undefined) {
          launchListingUri = data.query.listing_uri;
        } else {
          void openHomeListing(data.query.listing_uri, { refresh: true });
        }
      } else {
        applyModelsLaunch(data.query);
      }
      return;
    }
    if (data?.type !== "elastos:menu-command" || typeof data.cmd !== "string") {
      return;
    }
    handleHomeMenuCommand(data.cmd);
  }

  function modelsQueryFromLocation() {
    const query = {};
    const category = params.get("category");
    const modelCid = params.get("model_cid");
    if (category) query.category = category;
    if (modelCid) query.model_cid = modelCid;
    return query;
  }

  function modelsLaunchQuery(query) {
    if (!query || typeof query !== "object" || Array.isArray(query) || query.category !== "models") {
      return null;
    }
    const keys = Object.keys(query);
    if (keys.length === 1 && keys[0] === "category") {
      return { category: "models" };
    }
    if (keys.length === 2 && Object.prototype.hasOwnProperty.call(query, "model_cid")
        && MODEL_CONTENT_CID.test(query.model_cid)) {
      return { category: "models", model_cid: query.model_cid };
    }
    return null;
  }

  function applyModelsLaunch(query) {
    const launch = modelsLaunchQuery(query);
    if (!launch) {
      return;
    }
    pendingModelLaunch = launch.model_cid ? launch : null;
    selectDestination("models");
    openPendingModelDetail();
  }

  function openPendingModelDetail() {
    const launch = pendingModelLaunch;
    if (!launch?.model_cid) {
      return;
    }
    const app = state.apps.find((candidate) => candidate.modelCid === launch.model_cid);
    if (!app) {
      return;
    }
    pendingModelLaunch = null;
    showAppDetail(app.id);
  }

  function openReadyModelInAssistant({ cid, offer_id }) {
    if (!MODEL_CONTENT_CID.test(cid || "")) {
      return;
    }
    if (window.top === window || !homeParentOrigin) {
      showToast("Open Marketplace from Home to use this model.", true);
      return;
    }
    const query = { model_cid: cid };
    if (MODEL_OFFER_ID.test(offer_id || "")) {
      query.offer_id = offer_id;
    }
    window.top.postMessage({
      type: "home:open-target",
      target: "assistant",
      query,
      homeToken,
    }, homeParentOrigin);
  }

  function handleHomeMenuCommand(command) {
    if (command === "refresh") {
      // View > Refresh also reads an open model detail again, in place.
      void detailModels?.refresh();
      loadData()
        .then(render)
        .catch((error) => {
          showToast(publicError(error.message, "Couldn’t load apps."), true);
        });
    }
  }

  function renderCategories() {
    els.categoryList.replaceChildren();
    for (const category of categories) {
      const button = document.createElement("button");
      button.className = "store-nav-item";
      button.type = "button";
      button.dataset.destination = category.id;
      button.hidden = category.id === "content";
      button.innerHTML = `
        <span class="store-nav-icon" aria-hidden="true">${icons[category.icon] || icons.package}</span>
        <span class="store-nav-label-text">${escapeHtml(category.label)}</span>
      `;
      button.addEventListener("click", () => selectDestination(category.id));
      els.categoryList.append(button);
    }
  }

  async function loadData() {
    state.appLoading = true;
    state.mediaLoading = true;
    state.appLoadError = null;
    state.mediaLoadError = null;
    renderSurfaceState();
    await Promise.all([
      loadCatalogData().then(() => {
        render();
        if (!state.protectedContent) {
          state.mediaLoading = false;
          state.defaultPoolStatus = "unknown";
          return undefined;
        }
        return Promise.all([loadMediaData(), loadDefaultPoolStatus()]).then(render);
      }),
      ...(state.sharedLoaded ? [loadSharedModels()] : []),
      loadPayTokens().then(render),
    ]);
  }

  async function loadSharedModels() {
    if (state.sharedLoading) return;
    state.sharedLoading = true;
    state.sharedLoaded = true;
    state.sharedModels = [];
    state.remoteAvailability = [];
    render();
    let failed = false;
    try {
      const response = await fetch("/api/provider/model/offers_list", { method: "POST", headers: {
        "x-elastos-home-token": homeToken, "content-type": "application/json",
      }, body: "{}", signal: AbortSignal.timeout(35000) });
      if (!response.ok) throw new Error("Model access unavailable");
      const reply = await response.json();
      if (reply?.status === "error") throw new Error("Model access unavailable");
      state.sharedModels = sharedModelOffers(reply);
      state.remoteAvailability = (reply?.data ?? reply)?.remote_services || [];
    } catch {
      failed = true;
    }
    state.sharedLoading = false;
    render();
    if (failed && state.destination === "models") showToast("Couldn’t load shared models.", true);
  }

  async function loadCatalogData() {
    state.appLoadError = null;
    try {
      const [catalogResponse, interfacesResponse] = await Promise.all([
        fetch("/api/capsules/catalog", { headers: { "x-elastos-home-token": homeToken } }),
        fetch("/api/capsules/interfaces", { headers: { "x-elastos-home-token": homeToken } }),
      ]);
      const catalog = await catalogResponse.json().catch(() => ({}));
      const interfaces = await interfacesResponse.json().catch(() => ({}));
      if (!catalogResponse.ok) {
        throw new Error(catalogErrorMessage(catalogResponse, catalog));
      }
      if (!interfacesResponse.ok) {
        throw new Error(catalogErrorMessage(interfacesResponse, interfaces));
      }
      const capsules = Array.isArray(catalog.capsules) ? catalog.capsules : [];
      state.modelCatalogState = catalog.model_catalog_state || "unconfigured";
      state.protectedContent = catalog.policy?.protected_content === true;
      if (state.protectedContent && !userSelectedDestination && !launchListingUri && !modelsLaunchQuery(modelsQueryFromLocation()) && state.destination === "discover") {
        state.destination = "media";
      }
      const modelCids = new Set();
      for (const capsule of capsules.filter(item => item.source === "signed-model-catalog")) {
        if (catalog.model_catalog_state !== "verified" || capsule.role !== "content" || capsule.installed !== false || capsule.launchable !== false ||
            capsule.signature_state !== "catalog-signature-verified" || !/^bafybei[a-z2-7]{52}$/.test(capsule.cid) ||
            typeof capsule.publisher_did !== "string" || !capsule.publisher_did.startsWith("did:") ||
            !Number.isSafeInteger(capsule.content_size_bytes) || capsule.content_size_bytes <= 0 || modelCids.has(capsule.cid)) {
          throw new Error("Model catalog verification is unavailable.");
        }
        modelCids.add(capsule.cid);
      }
      const capsulesByName = new Map(capsules.map((capsule) => [String(capsule.name || ""), capsule]));
      const interfacesByCapsule = new Map();
      for (const entry of Array.isArray(interfaces.interfaces) ? interfaces.interfaces : []) {
        const capsule = String(entry && entry.capsule || "");
        if (!capsule) {
          continue;
        }
        const records = interfacesByCapsule.get(capsule) || [];
        records.push(entry);
        interfacesByCapsule.set(capsule, records);
      }
      state.apps = capsules
        .filter(listedInMarketplace)
        .map((capsule) => capsuleToApp(
          capsule,
          capsulesByName,
          interfacesByCapsule.get(String(capsule.name || "")) || [],
        ))
        .sort((left, right) => appSortKey(left).localeCompare(appSortKey(right)));
    } catch (error) {
      state.apps = [];
      state.appLoadError = publicError(error.message, "Couldn’t load apps.");
    } finally {
      state.appLoading = false;
    }
  }

  async function loadMediaData(checkMint = "") {
    const read = ++mediaReadSeq;
    state.mediaLoadError = null;
    try {
      const payload = await postObjectProvider("list_runtime_custody", {});
      if (read !== mediaReadSeq) return;
      const parsed = parseRuntimeCustodyListings(payload);
      // A missing or ambiguous record cannot settle a payment. Keep the
      // original card and its Check status control available for another read.
      if (checkMint && parsed.listings.filter((entry) => entry.mintId === checkMint).length !== 1) return;
      state.mediaListings = parsed.listings;
      state.mediaTruncated = parsed.truncated;
      state.mediaRejected = parsed.rejected;
      return parsed.listings;
    } catch (error) {
      if (read !== mediaReadSeq) return;
      if (checkMint) return;
      state.mediaListings = [];
      state.mediaTruncated = false;
      state.mediaRejected = 0;
      state.mediaLoadError = publicError(error.message, "Couldn’t load your items.");
    } finally {
      if (read === mediaReadSeq) state.mediaLoading = false;
    }
  }

  // The channels publishing protected items. Discovery, never authority: what
  // it lists is what exists, and what a Home may do with any of it is decided
  // on chain when it tries.
  // The market: everything anyone has minted, not only what this Home holds.
  //
  // Runtime has already converted the index's dialect into the values this
  // app speaks, and joined each item against this Home's own listings. What
  // arrives is therefore the same kind of thing the shelf already renders,
  // with one difference that matters: an item with no `mintId` is one this
  // Home holds nothing for, so it can be bought and cannot be opened.
  //
  // `retryOnce` is for the read a page makes by itself when Explore opens: a
  // market that fails to answer is asked once more after CATALOG_RETRY_MS,
  // and Explore keeps its loading state through the wait. A read a person
  // asked for (refresh, Try again) is made once.
  function cancelCatalogSearchScan() {
    searchScanSeq += 1;
    searchScanPending = false;
    if (searchScanTimer) {
      window.clearTimeout(searchScanTimer);
      searchScanTimer = 0;
    }
  }

  function scheduleCatalogSearchScan({ delayMs = 50 } = {}) {
    cancelCatalogSearchScan();
    if (!state.search || !catalogShelf() || state.catalogNextOffset === null) {
      return;
    }
    const scanId = searchScanSeq;
    const runScan = async () => {
      searchScanTimer = 0;
      if (
        scanId !== searchScanSeq
        || !state.search
        || !catalogShelf()
        || state.catalogNextOffset === null
        || state.catalogLoading
      ) {
        return;
      }
      if (state.catalogLoadingMore) {
        searchScanPending = true;
        return;
      }
      let pages = 0;
      while (
        scanId === searchScanSeq
        && pages < MAX_SEARCH_AUTO_PAGES
        && state.search
        && catalogShelf()
        && state.catalogNextOffset !== null
        && !state.catalogLoading
      ) {
        if (state.catalogLoadingMore) {
          searchScanPending = true;
          return;
        }
        pages += 1;
        const ok = await loadMoreCatalog({ fromSearch: true });
        if (!ok) {
          return;
        }
      }
    };
    searchScanTimer = window.setTimeout(runScan, delayMs);
  }

  async function loadCatalogItems({ retryOnce = false } = {}) {
    cancelCatalogSearchScan();
    const read = ++catalogReadSeq;
    const current = () => read === catalogReadSeq;
    state.catalogLoading = catalogItemsUrl(0);
    state.catalogFailed = false;
    // A next page of the order or kind left behind is no longer wanted.
    state.catalogLoadingMore = false;
    renderSurfaceState();
    try {
      let answered = await readCatalogOnce(current);
      if (!answered && retryOnce && !catalogRetryUsed && current()) {
        catalogRetryUsed = true;
        await new Promise((resolveWait) => setTimeout(resolveWait, CATALOG_RETRY_MS));
        if (current()) {
          answered = await readCatalogOnce(current);
        }
      }
      if (current()) {
        state.catalogFailed = !answered;
      }
    } finally {
      // Attempted either way. Without this a failure is retried on every
      // paint, and a paint follows every retry -- which is a loop that asks
      // an outside service as fast as the page can draw.
      if (current()) {
        state.catalogLoaded = true;
        state.catalogLoading = "";
        state.catalogReadAt = Date.now();
        if (state.search && catalogShelf() && state.catalogNextOffset !== null) {
          scheduleCatalogSearchScan();
        }
      }
    }
  }

  // What Explore asks the market for: the order and the kind a person chose,
  // from `offset`. The market sorts and filters across everything it holds;
  // this page never re-sorts the rows of one page as if they were all.
  function catalogItemsUrl(offset = 0, kind = state.exploreGroup || "all") {
    const params = new URLSearchParams({
      sort: state.exploreSort,
      kind,
      offset: String(offset || 0),
    });
    return `/api/apps/marketplace/items?${params}`;
  }

  // Explore shows the market's own rows, in the market's order, once the
  // market has answered. Until then -- and in My listings -- the shelf is this
  // Home's own listings.
  function catalogShelf() {
    return state.mediaTab === "explore" && state.catalogReady && !state.catalogNeedsApproval;
  }

  // Explore's rows answer another order or kind than the one shown -- a tab
  // was left inside a section -- so the market is asked again. Called on a
  // person's move, never from a paint: a market that cannot be read must not
  // be asked once per frame.
  function refreshCatalogForView() {
    const channel = state.mediaTab === "shops" && state.selectedShop && state.catalogReady && !state.catalogNeedsApproval;
    if ((catalogShelf() || channel) && (state.catalogLoading || state.catalogQuery) !== catalogItemsUrl(0)) {
      loadCatalogItems().then(render);
    }
  }

  // The market's next page, added below the rows already shown. A fresh read
  // (another order or kind) started meanwhile wins, and this one is dropped.
  async function loadMoreCatalog({ fromSearch = false } = {}) {
    if (!fromSearch) {
      cancelCatalogSearchScan();
    }
    if (state.catalogLoading || state.catalogLoadingMore || state.catalogNextOffset === null) {
      return false;
    }
    const loadMoreFocused = !fromSearch && document.activeElement?.dataset?.action === "explore-load-more";
    const prevCount = state.catalog.length;
    const read = catalogReadSeq;
    const current = () => read === catalogReadSeq;
    let answered = false;
    state.catalogLoadingMore = true;
    renderSections();
    try {
      answered = await readCatalogOnce(current, { append: true });
      if (!answered && current() && !fromSearch) {
        showToast("Couldn’t load more items. Try again.", true);
      }
    } finally {
      // A fresh read started meanwhile already ended this one.
      if (current()) {
        state.catalogLoadingMore = false;
        render();
        if (loadMoreFocused) {
          const nextMore = els.storeSections?.querySelector?.('[data-action="explore-load-more"]');
          if (nextMore && !nextMore.disabled) {
            nextMore.focus({ preventScroll: true });
          } else {
            const cards = els.storeSections?.querySelectorAll?.(".pc2-feed-grid > .card.pc2-card") || [];
            const targetCard = cards[prevCount] || cards[cards.length - 1];
            const focusable = targetCard?.querySelector?.("button:not([disabled]), a[href], [tabindex]");
            if (focusable) {
              focusable.focus({ preventScroll: true });
            } else if (els.storeSections?.focus) {
              if (!els.storeSections.hasAttribute?.("tabindex")) els.storeSections.setAttribute?.("tabindex", "-1");
              els.storeSections.focus({ preventScroll: true });
            }
          }
        }
        if (searchScanPending) {
          searchScanPending = false;
          if (answered && state.search && catalogShelf() && state.catalogNextOffset !== null) {
            scheduleCatalogSearchScan({ delayMs: 0 });
          }
        }
      }
    }
    return Boolean(answered);
  }

  // One read of the market. True when the market answered -- with items, or
  // with a request for approval -- and false when it could not be reached.
  // A read that is no longer the latest leaves the state alone.
  // One page of the market, or null when it could not be read.
  async function fetchCatalogPage(url) {
    try {
      const response = await fetchWithTimeout(url, {
        headers: { accept: "application/json", "x-elastos-home-token": homeToken, "x-elastos-action-id": newActionId() },
      });
      const payload = await response.json().catch(() => ({}));
      if (response.ok && !(payload.unavailable === true && payload.needsApproval !== true)) {
        return payload;
      }
    } catch {
      // Unreachable is told apart from empty by the caller.
    }
    return null;
  }

  function catalogCount(value) {
    return Number.isSafeInteger(value) && value >= 0 ? value : null;
  }

  async function readCatalogOnce(current, { append = false } = {}) {
    const asked = catalogItemsUrl(0);
    // All and every category chip read one page from the market so global sort
    // order and nextOffset pagination work identically across mixed categories.
    const answer = await fetchCatalogPage(catalogItemsUrl(append ? state.catalogNextOffset : 0));
    if (!current()) {
      return answer !== null;
    }
    if (!answer) {
      // A page that could not be added leaves the pages already shown.
      if (append) {
        return false;
      }
      // An unreachable market is not an empty one, and this Home's own items
      // are not the market: Explore says the market could not be read.
      state.catalog = [];
      state.catalogTotal = null;
      state.catalogNextOffset = null;
      state.catalogQuery = "";
      state.catalogReady = false;
      state.catalogNeedsApproval = false;
      return false;
    }
    // Each row is final as it arrives: its Buy or Open comes from the index's
    // own answer, and nothing here asks the chain.
    const rowsOf = (page) => (Array.isArray(page.items) ? page.items : [])
      .map(catalogItemFromAnswer)
      .filter(Boolean);
    // Rows of one kind's view are filed under that kind; rows on All keep the
    // category/MIME classification supplied by Runtime.
    const rows = rowsOf(answer).map((row) => (state.exploreGroup ? { ...row, shelfKind: state.exploreGroup } : row));
    // A later page may repeat a row the market moved while a person read the
    // first: it is shown once, where it first appeared.
    const shown = new Set(append ? state.catalog.map(cardIdentityKey) : []);
    state.catalog = (append ? state.catalog : []).concat(rows.filter((row) => {
      const key = cardIdentityKey(row);
      if (shown.has(key)) return false;
      shown.add(key);
      return true;
    }));
    state.catalogTotal = catalogCount(answer.total);
    state.catalogNextOffset = Number.isSafeInteger(answer.nextOffset) && answer.nextOffset > 0 ? answer.nextOffset : null;
    state.catalogQuery = asked;
    state.catalogNeedsApproval = answer.needsApproval === true;
    state.catalogReady = true;
    const answerChain = typeof answer.chainNamespace === "string" && answer.chainNamespace
      ? answer.chainNamespace
      : state.catalog.find((row) => row.chainNamespace)?.chainNamespace || "";
    if (answerChain) {
      if (typeof answer.accessSubject === "string" && /^[0-9a-f]{32}$/.test(answer.accessSubject)) {
        observeAccessSubject(answerChain, answer.accessSubject);
      } else if (answer.hasWalletAccount === false) {
        observeAccessSubject(answerChain, "");
      }
    }
    return true;
  }

  // Read-only hosting readiness for checkout guidance. Failures keep "unknown"
  // so mock hosts and older runtimes stay harmless.
  async function loadDefaultPoolStatus() {
    if (!state.protectedContent) {
      state.defaultPoolStatus = "unknown";
      return;
    }
    try {
      const response = await fetchWithTimeout("/api/protected-content/default-pool/status", {
        headers: { accept: "application/json", "x-elastos-home-token": homeToken },
      });
      if (!response.ok) {
        state.defaultPoolStatus = "unknown";
        return;
      }
      const body = await response.json().catch(() => ({}));
      const next = String(body && body.state || "");
      state.defaultPoolStatus = ["needs_connect", "ready", "custom_pool", "unavailable"].includes(next)
        ? next
        : "unknown";
    } catch {
      state.defaultPoolStatus = "unknown";
    }
  }

  // Asked once, early: a price is unreadable without it, and it is local
  // configuration rather than anything this Home has to reach out for.
  async function loadPayTokens() {
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/pay-tokens", {
        headers: { accept: "application/json", "x-elastos-home-token": homeToken },
      });
      if (!response.ok) {
        return;
      }
      const answer = await response.json().catch(() => ({}));
      for (const token of Array.isArray(answer.payTokens) ? answer.payTokens : []) {
        const address = String(token && token.address || "").toLowerCase();
        const decimals = Number(token && token.decimals);
        const symbol = String(token && token.symbol || "").slice(0, 12);
        if (/^0x[0-9a-f]{40}$/.test(address) && Number.isInteger(decimals) && decimals >= 0 && decimals <= 36) {
          payTokens.set(address, { decimals, symbol });
        }
      }
    } catch {
      // A shelf without this shows base units.
    }
  }

  async function loadShopsData() {
    state.shopsLoading = true;
    state.shopsLoadError = null;
    renderSurfaceState();
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/channels", {
        headers: { accept: "application/json", "x-elastos-home-token": homeToken, "x-elastos-action-id": newActionId() },
      });
      const answer = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(catalogErrorMessage(response, answer));
      }
      state.shops = Array.isArray(answer.channels) ? answer.channels.map(shopFromAnswer) : [];
      state.shopsNeedsApproval = answer.needsApproval === true;
      state.shopsUnavailable = answer.unavailable === true;
      // Each channel says whether it is this person's, subscribed, or
      // neither: the card shows that answer and asks the chain nothing.
      state.shopsLoaded = true;
    } catch (error) {
      state.shops = [];
      state.shopsNeedsApproval = false;
      state.shopsUnavailable = false;
      state.shopsLoadError = publicError(error.message, "Couldn’t load channels.");
    } finally {
      state.shopsLoading = false;
    }
  }

  function skeletonRows(count) {
    return `<div class="store-row-grid store-skeleton-grid">${Array.from({ length: count }, () => `
      <div class="store-row store-row-skeleton" aria-hidden="true">
        <span class="store-skel-icon"></span>
        <span class="store-skel-text"><span></span><span></span></span>
        <span class="store-skel-pill"></span>
      </div>
    `).join("")}</div>`;
  }

  // Marketplace lists only what a person can open or get: apps, viewers and
  // content Home can open, and signed models. Home views, services and helpers
  // Home cannot open are not listed.
  function listedInMarketplace(capsule) {
    if (capsule.source === "signed-model-catalog") return true;
    return capsule.launchable === true && Boolean(capsule.launch_target) && String(capsule.role || "").toLowerCase() !== "shell";
  }

  function capsuleToApp(capsule, capsulesByName, interfaceEntries) {
    const model = capsule.source === "signed-model-catalog";
    const role = String(capsule.role || "").toLowerCase();
    const installed = capsule.installed === true;
    // Wallet owns connector windows. Marketplace asks Home to open through Wallet.
    const walletConnector = ["wallet-metamask", "wallet-unisat", "wallet-walletconnect"].includes(capsule.name);
    const launchable = !model && Boolean(capsule.launchable && capsule.launch_target);
    const dependencies = (Array.isArray(capsule.requires) ? capsule.requires : [])
      .map((entry) => {
        const dependency = capsulesByName.get(String(entry && entry.name || ""));
        return dependency ? publicTitle(dependency) : "";
      })
      .filter(Boolean);
    return {
      id: model ? `model:${capsule.cid}` : String(capsule.name || ""),
      modelCid: model ? capsule.cid : null,
      contentBytes: model ? capsule.content_size_bytes : null,
      modelFit: model ? String(capsule.model_memory_fit || "") : "",
      name: publicTitle(capsule),
      // Runtime names a publisher only for a signed model or an installed item
      // whose package matches a record signed by a release key it trusts.
      developer: typeof capsule.publisher_did === "string" && capsule.publisher_did.startsWith("did:") ? capsule.publisher_did : "",
      category: appCategory(capsule, role),
      description: model ? modelDescription(capsule) : publicDescription(capsule),
      version: String(capsule.version || ""),
      installed,
      walletConnector,
      launchable,
      launchTarget: model ? "" : String(capsule.launch_target || ""),
      role,
      capsuleType: String(capsule.type || capsule.capsule_type || ""),
      trustState: String(capsule.trust_state || ""),
      signatureState: String(capsule.signature_state || ""),
      paymentState: String(capsule.payment_state || ""),
      drmState: String(capsule.drm_state || ""),
      iconRoute: catalogIconRoute(capsule),
      icon: appIcon(role),
      gradient: appGradient(role),
      badges: model ? ["model"] : appBadges(role, capsule, installed),
      acceptedContent: acceptedContentLabels(capsule, capsulesByName, interfaceEntries),
      dependencies,
      availableActions: model ? ["Get and keep on this device", "Open in Assistant", "Remove in System → Models"] : executableActions(interfaceEntries),
      viewerTitle: String(capsule.viewer_title || ""),
      sourceSummary: capsule.cid ? "SmartWeb" : "Local",
    };
  }

  // A signed catalogue entry may carry its own one-line description; without
  // one, Runtime's generic capsule text is replaced by the model's purpose.
  function modelDescription(capsule) {
    const description = String(capsule.description || "").trim();
    return description && !/\bruntime\b/i.test(description) ? description : "Language model for Assistant.";
  }

  function appCategory(capsule, role) {
    if (capsule.source === "signed-model-catalog") return "models";
    const category = String(capsule.category || "").toLowerCase();
    const canonical = {
      apps: "apps",
      viewers: "viewers",
      content: "content",
    };
    return canonical[category] || canonical[`${role}s`] || "apps";
  }

  function catalogIconRoute(capsule) {
    const capsuleName = String(capsule?.name || "").trim();
    const variants = (Array.isArray(capsule?.icon) ? capsule.icon : [])
      .filter((entry) => isValidCapsuleIconVariant(capsuleName, entry))
      .sort((left, right) => Number(left.size) - Number(right.size));
    if (!variants.length) {
      return "";
    }
    const preferred = variants.find((entry) => Number(entry.size) === 128) || variants[variants.length - 1];
    return preferred.route;
  }

  function isValidCapsuleIconVariant(capsuleName, entry) {
    if (!capsuleName) {
      return false;
    }
    const size = Number(entry?.size);
    const route = String(entry?.route || "");
    return Number.isFinite(size)
      && size > 0
      && CAPSULE_ICON_ROUTE.test(route)
      && !route.includes("..")
      && route.startsWith(`/apps/${capsuleName}/`);
  }

  function appIcon(role) {
    if (role === "viewer") return "play";
    if (role === "content") return "document";
    return "package";
  }

  function appGradient(role) {
    if (role === "viewer") return "gradient-blue";
    if (role === "content") return "gradient-green";
    return "gradient-teal";
  }

  function appBadges(role, capsule, installed) {
    const badges = [role || "app"];
    if (installed) badges.push("installed");
    if (String(capsule.drm_state || "") === "provider") badges.push("ddrm");
    if (String(capsule.payment_state || "") === "provider") badges.push("wallet");
    return [...new Set(badges)];
  }

  function executableActions(interfaceEntries) {
    const actions = [];
    for (const entry of interfaceEntries) {
      for (const binding of Array.isArray(entry?.bindings) ? entry.bindings : []) {
        if (binding?.executable !== true) {
          continue;
        }
        const methodId = String(binding.method || "");
        if (methodId === "capsule.open") {
          actions.push("Open");
          continue;
        }
        const operation = methodId.split(".").filter(Boolean).at(-1);
        if (operation) {
          actions.push(titleCase(operation));
        }
      }
    }
    return [...new Set(actions.filter(Boolean))];
  }

  function acceptedContentLabels(capsule, capsulesByName, interfaceEntries) {
    const labels = (Array.isArray(capsule.accepted_content) ? capsule.accepted_content : [])
      .map((entry) => entry.title || capsulesByName.get(String(entry.name || ""))?.title || entry.name)
      .filter(Boolean);
    const extensions = new Set();
    for (const entry of interfaceEntries) {
      for (const method of Array.isArray(entry?.interface?.methods) ? entry.interface.methods : []) {
        for (const accepted of Array.isArray(method?.input_schema?.accepts) ? method.input_schema.accepts : []) {
          if (accepted?.mode === "unsupported_family_diagnostic") {
            continue;
          }
          for (const extension of Array.isArray(accepted?.extensions) ? accepted.extensions : []) {
            if (extension) {
              extensions.add(String(extension));
            }
          }
        }
      }
    }
    if (extensions.size) {
      labels.push(`${[...extensions].join(", ")} files`);
    }
    return [...new Set(labels)];
  }

  function appSortKey(app) {
    const categoryIndex = categories.findIndex((category) => category.id === app.category);
    return `${String(categoryIndex < 0 ? 99 : categoryIndex).padStart(2, "0")}:${app.name.toLowerCase()}`;
  }

  function render() {
    syncProtectedContent();
    // Only launchable Home items belong here. The Feed has its own media catalog.
    const homeContent = els.categoryList.querySelector('[data-destination="content"]');
    homeContent.hidden = !state.apps.some((app) => app.category === "content");
    const removed = homeContent.hidden && state.destination === "content";
    selectDestination(removed ? "discover" : state.destination, { silent: true });
    updateInstalledBadge();
    const surfaceBlocked = renderSurfaceState();
    if (!surfaceBlocked) {
      renderSections();
    }
    syncHomeMenuManifest();
    openPendingModelDetail();
  }

  function canLaunchHomeTarget() {
    return Boolean(String(homeToken || "").trim() && homeParentOrigin && window.top && window.top !== window);
  }

  function canOpenLibrary() {
    if (!state.protectedContent || state.appLoading || state.appLoadError || !canLaunchHomeTarget()) {
      return false;
    }
    const library = state.apps.find((app) => app.id === LIBRARY_CAPSULE_ID);
    return Boolean(library && library.installed && library.launchable && library.launchTarget);
  }

  function syncLibraryShortcuts() {
    const available = canOpenLibrary();
    if (els.mediaLibraryShortcut) {
      els.mediaLibraryShortcut.hidden = !available;
    }
    if (els.mediaViewLibrary) {
      els.mediaViewLibrary.hidden = !available;
    }
  }

  function openLibrary() {
    if (!canOpenLibrary()) {
      return;
    }
    closeMediaPopovers();
    openApp(LIBRARY_CAPSULE_ID);
  }

  function openSubscriptions() {
    if (!state.protectedContent) {
      return;
    }
    userSelectedDestination = true;
    state.shopsFilter = "subscribed";
    state.selectedShop = "";
    if (state.destination !== "media") {
      selectDestination("media", { silent: true });
    }
    selectMediaTab("shops", { force: true, shopsFilter: "subscribed" });
  }

  function syncProtectedContent() {
    document.querySelectorAll('[data-destination="media"]').forEach((node) => {
      node.hidden = !state.protectedContent;
    });
    if (els.mediaNavGroup) {
      els.mediaNavGroup.hidden = !state.protectedContent;
    }
    if (els.mediaTabs) {
      els.mediaTabs.hidden = !state.protectedContent;
    }
    if (els.mediaSubscriptionsShortcut) {
      els.mediaSubscriptionsShortcut.hidden = !state.protectedContent;
    }
    if (typeof syncLibraryShortcuts === "function") {
      syncLibraryShortcuts();
    }
    if (els.storeModeSwitch) {
      els.storeModeSwitch.hidden = !state.protectedContent;
    }
    const mediaOffNote = document.querySelector?.("#media-off-note");
    if (mediaOffNote) {
      mediaOffNote.hidden = state.appLoading || Boolean(state.appLoadError) || state.protectedContent;
    }
    if (!state.protectedContent && state.destination === "media") selectDestination("discover", { silent: true });
  }

  function mediaViewLabel(tab) {
    if (tab === "shops") return state.shopsFilter === "subscribed" ? "Subscriptions" : "Channels";
    if (tab === "mine") return "My listings";
    if (tab === "earnings") return "Earnings";
    return "Feed";
  }

  function closeMediaPopovers() {
    if (els.mediaViewMenu) {
      els.mediaViewMenu.hidden = true;
    }
    els.mediaViewTrigger?.setAttribute("aria-expanded", "false");
    els.mediaOptionsPane?.classList.remove("is-open");
    els.mediaOptionsToggle?.setAttribute("aria-expanded", "false");
  }

  function normalizeDestination(id) {
    if (id === "media") return state.protectedContent ? "media" : "discover";
    if (id === "installed") return "installed";
    if (categories.some((category) => category.id === id)) return id;
    return "discover";
  }

  function destinationTitle(id) {
    if (id === "media") return mediaViewLabel(state.mediaTab);
    if (id === "installed") return "Installed";
    const category = categories.find((entry) => entry.id === id);
    if (category) return category.label;
    return "Home apps";
  }

  function selectDestination(id, options = {}) {
    if (currentOfferListing && !options.silent) closeDetail({ restoreFocus: false });
    state.destination = normalizeDestination(id);
    if (state.destination !== "media") {
      state.selectedShop = "";
      state.shopsFilter = "all";
    }
    if (state.destination === "models" && !state.sharedLoaded) void loadSharedModels();
    document.querySelectorAll("[data-destination]").forEach((node) => {
      const selected = node.dataset.destination === state.destination;
      node.classList.toggle("selected", selected);
      if (selected) node.setAttribute("aria-current", "page");
      else node.removeAttribute("aria-current");
    });
    els.storeModeSwitch?.querySelectorAll("[data-quick-destination]").forEach((node) => {
      const onMediaQuick = node.dataset.quickDestination === "media";
      const selected = onMediaQuick ? state.destination === "media" : state.destination !== "media";
      node.classList.toggle("selected", selected);
      node.setAttribute("aria-pressed", selected ? "true" : "false");
    });
    els.storeTitle.textContent = destinationTitle(state.destination);
    const onMedia = state.destination === "media";
    // `media-studio.css` is the design's own stylesheet, scoped to this class
    // so it governs the Media surface and leaves the catalog alone. The scope
    // is switched on with the surface rather than wrapped around part of the
    // page, because both surfaces render into the same sections element.
    els.storeMain.classList.toggle("media-studio", onMedia);
    els.mediaHead.classList.toggle("hidden", !onMedia);
    els.mediaViewPicker?.classList.toggle("hidden", !onMedia);
    if (!onMedia) {
      closeMediaPopovers();
    }
    syncMediaTabSelection();
    syncMediaChrome(onMedia);
    if (!options.silent) {
      reloadMyListings();
      const surfaceBlocked = renderSurfaceState();
      if (!surfaceBlocked) {
        renderSections();
      }
    }
  }

  function normalizeMediaTab(id) {
    return MEDIA_TABS.includes(id) ? id : "explore";
  }

  // Creator can publish in another Home window. Only a return to this
  // view or a deliberate selection reads the local list, never a repaint.
  function reloadMyListings() {
    if (state.destination !== "media" || state.mediaTab !== "mine" || state.mediaLoading) return;
    state.mediaLoading = true;
    renderSurfaceState();
    readMyListings().then(render);
  }

  // Restoring a hidden window and navigating to a listing can arrive together.
  function readMyListings() {
    if (!myListingsRead) {
      myListingsRead = loadMediaData().finally(() => { myListingsRead = null; });
    }
    return myListingsRead;
  }

  async function openHomeListing(uri, { refresh = false } = {}) {
    if (!uri || !state.protectedContent || state.appLoadError) return;
    if (refresh) await readMyListings();
    if (state.mediaLoadError) {
      showToast("Couldn’t load your items. Open the link again to retry.", true);
      return;
    }
    const listingUri = uri.replace(/^ipfs:\/\//, "elastos://");
    const listing = state.mediaListings.find((item) =>
      item.listingUri === listingUri && item.accessState === "creator");
    if (!listing) return importListing(uri);

    if (els.detailModal.classList.contains("active")) closeDetail();
    pendingModelLaunch = null;
    state.search = "";
    els.searchInput.value = "";
    userSelectedDestination = true;
    state.destination = "media";
    state.mediaTab = "mine";
    state.exploreFilter = "all";
    state.exploreGroup = exploreGroupId(listing);
    render();
    focusListing(listing.mintId)?.scrollIntoView({ block: "nearest" });
  }

  function focusListing(mintId) {
    const button = els.storeSections.querySelector(`.card-actions [data-action="open-media"][data-mint="${mintId}"]`);
    if (button) {
      try { window.focus?.(); } catch {}
      button.focus({ preventScroll: true });
      if (document.activeElement !== button) {
        button.setAttribute("tabindex", "0");
        button.focus({ preventScroll: true });
      }
    }
    return button?.closest(".card");
  }

  function selectMediaTab(id, { force = false, shopsFilter = "all" } = {}) {
    if (currentOfferListing) closeDetail({ restoreFocus: false });
    const next = normalizeMediaTab(id);
    const nextShopsFilter = next === "shops" && shopsFilter === "subscribed" ? "subscribed" : "all";
    const previousTab = state.mediaTab;
    if (!force && next === state.mediaTab && next !== "mine") {
      // The tab a person is already on still takes them back to the whole of
      // it. Pressing Explore while inside one of its sections is how anyone
      // would expect to leave that section.
      if (next === "earnings") {
        ensureMediaTabData({ refreshEarnings: true });
      } else if (state.exploreGroup) {
        state.exploreGroup = "";
        state.exploreFilter = "all";
        refreshCatalogForView();
        renderSections();
      } else if (next === "shops" && (state.shopsFilter !== nextShopsFilter || state.selectedShop)) {
        state.shopsFilter = nextShopsFilter;
        state.selectedShop = "";
        if (els.storeTitle && state.destination === "media") {
          els.storeTitle.textContent = mediaViewLabel(state.mediaTab);
        }
        syncMediaTabSelection();
        renderSections();
      }
      return;
    }
    state.mediaTab = next;
    state.exploreGroup = "";
    state.exploreFilter = "all";
    state.selectedShop = "";
    state.shopsFilter = nextShopsFilter;
    closeMediaPopovers();
    if (els.storeTitle && state.destination === "media") {
      els.storeTitle.textContent = mediaViewLabel(state.mediaTab);
    }
    syncMediaTabSelection();
    syncMediaChrome(true);
    // The surface a person left must not still be in the page while the one
    // they chose is loading. It is hidden rather than gone otherwise, which
    // leaves a shelf of items sitting underneath the word "Shops".
    if (previousTab !== next || (next === "shops" && !state.shopsLoaded)) {
      els.storeSections.innerHTML = "";
    }
    reloadMyListings();
    // Asked for the first time the person looks, and not before: asking is
    // what raises the approval request, and a Home whose owner never opened
    // Shops should never be asked about it.
    ensureMediaTabData();
    refreshCatalogForView();
    const surfaceBlocked = renderSurfaceState();
    if (!surfaceBlocked) {
      renderSections();
    }
  }

  // The chrome each surface needs. Open link and Explore filters belong on Explore only.
  function syncMediaChrome(onMedia) {
    if (!onMedia || state.mediaTab !== "earnings") {
      state.earningsLoaded = false;
      state.earningsError = null;
    }
    const explore = onMedia && state.mediaTab === "explore";
    els.importForm.classList.toggle("hidden", !explore);
    els.importToggle?.classList.toggle("hidden", !explore);
    if (!explore) {
      state.importLinkOpen = false;
      els.importForm.classList.remove("is-open");
      els.importToggle?.setAttribute("aria-expanded", "false");
    }
    els.mediaToolbar.classList.toggle("hidden", !explore);
    ensureMediaTabData();
  }

  // Read this surface again, because a person asked.
  //
  // The market is an outside service and this Home's own records are on disk;
  // either can have moved since the page was drawn, and until now the only
  // way to find out was to reopen the app. A failure to reach the market used
  // to leave Explore quietly showing this Home's own items -- so this also
  // says what it found, which is how anyone would notice it found nothing.
  async function refreshMediaSurface(control) {
    if (state.mediaRefreshing) {
      return;
    }
    state.mediaRefreshing = true;
    if (control) {
      control.disabled = true;
      control.setAttribute("aria-busy", "true");
    }
    try {
      state.catalogLoaded = false;
      state.shopsLoaded = false;
      cardOverrides.clearTransient();
      if (typeof listingMetadataAsked !== "undefined") listingMetadataAsked.clear();
      if (typeof previewMetadata !== "undefined") {
        for (const [cid, meta] of previewMetadata) {
          if (meta === null) previewMetadata.delete(cid);
        }
      }
      const reads = state.mediaTab === "shops"
        ? [loadShopsData()]
        : [loadMediaData(), loadCatalogItems(), loadPayTokens(), loadDefaultPoolStatus()];
      await Promise.all(reads);
      render();
      showToast(refreshSummary(), false, refreshSummary);
    } finally {
      state.mediaRefreshing = false;
      if (control) {
        control.disabled = false;
        control.removeAttribute("aria-busy");
      }
    }
  }

  // What the refresh found, in the terms a person would check it against.
  function refreshSummary() {
    if (state.mediaTab === "shops") {
      if (state.shopsNeedsApproval) {
        return "Channels need your approval.";
      }
      if (state.shopsUnavailable) {
        return "Channel list unavailable.";
      }
      if (state.shopsFilter === "subscribed") {
        const subscribed = state.shops.filter(isSubscribedShop).length;
        return `${subscribed} ${subscribed === 1 ? "subscription" : "subscriptions"} in this list.`;
      }
      return `${state.shops.length} ${state.shops.length === 1 ? "channel" : "channels"}.`;
    }
    const mine = state.mediaListings.filter((listing) => listing.accessState === "creator").length;
    const total = exploreSourceItems().length;
    if (state.catalogFailed && state.mediaTab === "explore") {
      // The important half: the market was not read, which is not the same
      // as a market with nothing in it.
      return "Couldn’t reach the market.";
    }
    return `${total} ${total === 1 ? "item" : "items"} · ${mine} yours.`;
  }

  // What the surface a person is looking at needs, asked for once.
  //
  // Called when Media is opened as well as when a tab is chosen, because
  // Explore is where a person lands: a load that only happened on a switch
  // would never happen for the tab they never switch to.
  //
  // Asking is what raises an approval, so a surface nobody opens asks for
  // nothing.
  function ensureMediaTabData(options) {
    if (state.destination !== "media") {
      return;
    }
    if (state.mediaTab === "shops" && !state.shopsLoaded && !state.shopsLoading) {
      loadShopsData().then(render);
    }
    const catalogStale = !state.catalogLoaded || Date.now() - state.catalogReadAt >= CATALOG_STALE_MS;
    if (state.mediaTab === "explore" && catalogStale && !state.catalogLoading) {
      loadCatalogItems({ retryOnce: true }).then(render);
    }
    if (state.mediaTab === "earnings" && !state.earningsLoading && !state.earningsBusyKey
        && (options?.refreshEarnings || (!state.earningsLoaded && !state.earningsError))) {
      loadEarningsData().then(render);
    }
  }

  function syncMediaTabSelection() {
    const onMedia = state.destination === "media";
    const onSubscriptions = onMedia && state.mediaTab === "shops" && state.shopsFilter === "subscribed";
    els.mediaTabs.querySelectorAll("[data-media-tab]").forEach((node) => {
      const selected = onMedia
        && node.dataset.mediaTab === state.mediaTab
        && !(node.dataset.mediaTab === "shops" && onSubscriptions);
      node.classList.toggle("selected", selected);
      node.setAttribute("aria-selected", selected ? "true" : "false");
      if (selected) node.setAttribute("aria-current", "page");
      else node.removeAttribute("aria-current");
    });
    if (els.mediaSubscriptionsShortcut) {
      els.mediaSubscriptionsShortcut.classList.toggle("selected", onSubscriptions);
      if (onSubscriptions) els.mediaSubscriptionsShortcut.setAttribute("aria-current", "page");
      else els.mediaSubscriptionsShortcut.removeAttribute("aria-current");
    }
    if (els.mediaViewLabel) {
      els.mediaViewLabel.textContent = mediaViewLabel(state.mediaTab);
    }
    els.mediaViewMenu?.querySelectorAll("[data-media-view]").forEach((node) => {
      const checked = onSubscriptions
        ? node.dataset.mediaView === "subscriptions"
        : node.dataset.mediaView === state.mediaTab;
      node.setAttribute("aria-checked", checked ? "true" : "false");
      node.classList.toggle("selected", checked);
    });
  }

  function matchesSearch(app) {
    if (!state.search) return true;
    const haystack = [app.name, app.description, app.developer, app.role, app.category, app.badges.join(" ")]
      .join(" ")
      .toLowerCase();
    return haystack.includes(state.search);
  }

  function filteredByDestination() {
    return state.apps.filter((app) => {
      if (state.destination === "installed") return app.installed && matchesSearch(app);
      if (state.destination !== "discover" && app.category !== state.destination) return false;
      return matchesSearch(app);
    });
  }

  function renderSurfaceState() {
    const surface = surfaceState();
    els.loadingState.classList.toggle("hidden", !surface.loading);
    if (surface.loading) {
      els.loadingState.innerHTML = skeletonRows(surface.destination === "media" ? 3 : 6);
      els.storeSections.classList.add("hidden");
      els.loadError.classList.add("hidden");
      els.loadError.innerHTML = "";
      return true;
    }
    els.loadingState.innerHTML = "";
    els.loadingState.classList.add("hidden");
    if (!surface.error) {
      els.loadError.classList.add("hidden");
      els.loadError.innerHTML = "";
      return false;
    }
    els.storeSections.classList.add("hidden");
    els.loadError.classList.remove("hidden");
    const norm = (text) => String(text || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
    const errorBody = norm(surface.error) === norm(surface.title)
      ? "Other Marketplace views are unaffected. Choose Retry to ask this Home for the list again."
      : surface.error;
    els.loadError.innerHTML = `
      <div class="store-error-card">
        <div class="store-error-title">${escapeHtml(surface.title)}</div>
        <div class="store-error-body">${escapeHtml(errorBody)}</div>
        <button type="button" class="store-pill" data-action="${surface.retryAction}">Retry</button>
      </div>
    `;
    bindAppActions(els.loadError);
    return true;
  }

  function surfaceState() {
    if (state.destination === "media") {
      // Each Media tab reports its own loading and failure, so a channel
      // directory that cannot be reached leaves the shelf exactly as it was.
      if (state.mediaTab === "shops") {
        return {
          destination: "shops",
          loading: state.shopsLoading,
          error: state.shopsLoadError,
          retryAction: "retry-shops",
          title: "Couldn’t load channels",
        };
      }
      if (state.mediaTab === "earnings") {
        return {
          destination: "earnings",
          loading: state.earningsLoading && !state.earningsLoaded,
          error: state.earningsError,
          retryAction: "refresh-earnings",
          title: "Couldn’t load earnings",
        };
      }
      return {
        destination: "media",
        loading: state.mediaLoading,
        error: state.mediaLoadError,
        retryAction: "retry-media",
        title: "Couldn’t load your items",
      };
    }
    return {
      destination: "apps",
      loading: state.appLoading,
      error: state.appLoadError,
      retryAction: "retry",
      title: "Couldn’t load apps",
    };
  }

  function renderSections() {
    // Access and metadata can change while someone is using a card. Keep
    // their place, but take the available actions from the new card.
    const activeEl = document.activeElement;
    const menu = els.storeSections.querySelector?.('[data-action="card-menu"][aria-expanded="true"]')
      || els.storeSections.querySelector?.('[data-action="card-menu"]:focus');
    const focusedAction = menu?.parentElement.contains(activeEl)
      ? activeEl.dataset.action : null;
    const activeOpen = activeEl?.matches?.('.card-actions [data-action="open-media"]')
      && els.storeSections.contains(activeEl)
      ? activeEl
      : null;
    const open = state.mediaTab === "mine"
      && (activeOpen || els.storeSections.querySelector?.('.card-actions [data-action="open-media"]:focus'));
    const focusedStoreAction = activeEl && els.storeSections.contains?.(activeEl)
      && ["explore-load-more", "retry-market", "explore-all"].includes(activeEl.dataset?.action)
      ? activeEl.dataset.action
      : null;
    const activeCard = !focusedStoreAction && activeEl && els.storeSections.contains?.(activeEl)
      ? activeEl.closest?.(".pc2-card")
      : null;
    const focusedCardTarget = activeCard && activeCard.dataset?.id && activeEl.dataset?.action
      ? { id: activeCard.dataset.id, action: activeEl.dataset.action }
      : null;
    drawSections();
    if (!els.detailModal.classList.contains("active")) {
      if (open && !open.isConnected) focusListing(open.dataset.mint);
      if (menu && !menu.isConnected) {
        const trigger = cardMenuTrigger(menu.dataset.mint, menu.dataset.catalogKey);
        if (trigger) {
          if (menu.getAttribute("aria-expanded") === "true") openCardMenu(trigger);
          if (focusedAction) {
            const action = Array.from(trigger.parentElement.querySelectorAll("button:enabled"))
              .find(button => button.dataset.action === focusedAction);
            (action || trigger).focus({ preventScroll: true });
          }
        }
      }
      if (activeEl && !activeEl.isConnected && !open && !(menu && focusedAction)) {
        if (focusedStoreAction) {
          const target = els.storeSections.querySelector?.(`[data-action="${focusedStoreAction}"]:enabled`);
          target?.focus?.({ preventScroll: true });
        } else if (focusedCardTarget) {
          const cards = Array.from(els.storeSections.querySelectorAll?.(".pc2-card") || []);
          const card = cards.find((node) => node.dataset?.id === focusedCardTarget.id);
          const btn = Array.from(card?.querySelectorAll?.("button:enabled, a[href]") || [])
            .find((node) => node.dataset?.action === focusedCardTarget.action);
          btn?.focus?.({ preventScroll: true });
        }
      }
    }
  }

  function drawSections() {
    if (surfaceState().loading || surfaceState().error) {
      return;
    }
    els.storeSections.classList.remove("hidden");
    if (state.destination === "media") {
      renderMediaSections();
      return;
    }
    if (state.destination === "installed") {
      renderInstalledSections();
      return;
    }
    if (state.destination !== "discover") {
      renderCategorySections();
      return;
    }
    renderDiscoverSections();
  }

  function renderDiscoverSections() {
    const parts = [];
    const installed = state.apps.filter((app) => app.installed && matchesSearch(app));
    if (installed.length) {
      parts.push(renderSection("Installed", installed.slice(0, 9), {
        seeAllDestination: "installed",
      }));
    }
    for (const category of categories) {
      const apps = state.apps.filter((app) => app.category === category.id && matchesSearch(app));
      if (!apps.length) {
        continue;
      }
      parts.push(renderSection(category.label, apps, {
        seeAllDestination: category.id,
      }));
    }
    if (!parts.length) {
      els.storeSections.innerHTML = emptyState(
        state.search ? "No results" : "No apps to show",
        state.search ? "Try a different search." : "Apps on this Home will appear here.",
        icons.search,
      );
      return;
    }
    els.storeSections.innerHTML = parts.join("");
    bindAppActions(els.storeSections);
  }

  // Models use the same store rows as every category: models this Home can run,
  // then models shared with it.
  function renderModels() {
    const matches = item => !state.search || JSON.stringify(item).toLowerCase().includes(state.search);
    const rows = [
      ...filteredByDestination().map(renderAppRow),
      ...state.sharedModels.filter(matches).map(renderSharedModelRow),
    ];
    if (!rows.length) {
      els.storeSections.innerHTML = state.sharedLoading ? skeletonRows(3)
        : state.search ? emptyState("No results", "Try a different search.", icons.search)
        : state.modelCatalogState === "unavailable" ? emptyState("Models are not available right now.", "", icons.search)
        : emptyState("No models to show", "Choose another category from the sidebar.", icons.search);
      return;
    }
    const unreachable = state.sharedLoading ? 0 : state.remoteAvailability.filter(service => service.status !== "reachable").length;
    els.storeSections.innerHTML = `
      <section class="store-section">
        <div class="store-row-grid">${rows.join("")}</div>
        ${unreachable ? `<p class="store-inline-note" role="status">${unreachable} approved service${unreachable === 1 ? " is" : "s are"} not reachable right now.</p>` : ""}
      </section>
    `;
    bindAppActions(els.storeSections);
  }

  function renderSharedModelRow(model) {
    return `
      <article class="store-row" data-action="shared-detail" data-offer="${escapeAttr(model.id)}" tabindex="0">
        ${appIconHtml(MODEL_ICON, "store-row-icon")}
        <div class="store-row-text">
          <div class="store-row-title">${escapeHtml(model.title)}</div>
          <div class="store-row-sub">Shared by ${escapeHtml(model.owner)}</div>
        </div>
        <button class="store-pill" type="button" data-action="use-shared-model" data-offer="${escapeAttr(model.id)}">Open</button>
      </article>
    `;
  }

  function renderCategorySections() {
    if (state.destination === "models") { renderModels(); return; }
    const apps = filteredByDestination();
    if (!apps.length) {
      els.storeSections.innerHTML = emptyState(
        state.search ? "No results" : "No apps in this category",
        state.search ? "Try a different search." : "Choose another category from the sidebar.",
        icons.search,
      );
      return;
    }
    els.storeSections.innerHTML = renderSection(destinationTitle(state.destination), apps, { showHeading: false });
    bindAppActions(els.storeSections);
  }

  function renderInstalledSections() {
    const installed = filteredByDestination();
    if (!installed.length) {
      els.storeSections.innerHTML = emptyState(
        state.search ? "No results" : "No apps installed",
        state.search ? "Try a different search." : "Installed apps appear here.",
        icons.package,
      );
      return;
    }
    els.storeSections.innerHTML = renderSection("Installed", installed, { showHeading: false });
    bindAppActions(els.storeSections);
  }

  function renderMediaSections() {
    if (state.mediaTab === "shops") {
      renderShopsSections();
      return;
    }
    if (state.mediaTab === "earnings") {
      renderEarningsSections();
      return;
    }
    // "My listings" is the same shelf asked a narrower question, so it is the
    // same rendering rather than a second one that could disagree with it.
    renderExploreSections();
  }

  function withdrawalKey(operative, payToken) {
    return `${String(operative || "").toLowerCase()}|${String(payToken || "").toLowerCase()}`;
  }

  function isPendingWalletResult(status) {
    return ["awaiting_approval", "awaiting_chain_settlement", "awaiting_external_wallet_result"].includes(status);
  }

  async function loadEarningsData({ afterWithdrawal = false } = {}) {
    // A refresh started before the withdrawal cannot settle its outcome.
    if (state.earningsLoading && !afterWithdrawal) return;
    const readId = ++state.earningsReadId;
    state.earningsLoading = true;
    state.earningsError = null;
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/earnings", {
        method: "GET",
        headers: { "x-elastos-home-token": homeToken },
      });
      const payload = await response.json();
      if (readId !== state.earningsReadId) return;
      if (!response.ok || !["ready", "wallet_missing"].includes(payload.status)) {
        state.earningsError = payload.message || "Earnings could not be loaded right now.";
        return;
      }
      const hasCurrentAttempt = Array.isArray(payload.pending_attempts) && payload.pending_attempts.some(
        attempt => withdrawalKey(attempt?.operative, attempt?.pay_token) === state.earningsBusyKey,
      );
      if (!afterWithdrawal || state.earningsData?.account !== payload.account || (hasCurrentAttempt && !state.earningsStatusError)) {
        state.earningsStatusNote = "";
        state.earningsStatusError = false;
      }
      state.earningsData = payload;
      state.earningsLoaded = true;
      window.clearTimeout(earningsPollTimer);
      const hasPendingEarnings = (Array.isArray(payload.pending_attempts) && payload.pending_attempts.length > 0)
        || (Array.isArray(payload.positions) && payload.positions.some((p) =>
          Array.isArray(p.rewards) && p.rewards.some((r) => Boolean(r.pending_attempt))));
      if (hasPendingEarnings && state.destination === "media" && state.mediaTab === "earnings") {
        earningsPollTimer = window.setTimeout(() => {
          if (state.destination === "media" && state.mediaTab === "earnings") {
            void loadEarningsData().then(render);
          }
        }, BUY_POLL_MS);
      }
      if (
        !afterWithdrawal
        && !state.earningsBusyKey
        && pageVisible
        && shellVisible
        && state.destination === "media"
        && state.mediaTab === "earnings"
        && payload.account
      ) {
        const pendingByKey = new Map();
        for (const attempt of Array.isArray(payload.pending_attempts) ? payload.pending_attempts : []) {
          if (attempt?.operative && attempt.pay_token) {
            pendingByKey.set(withdrawalKey(attempt.operative, attempt.pay_token), attempt);
          }
        }
        let scheduled = false;
        for (const pos of Array.isArray(payload.positions) ? payload.positions : []) {
          if (scheduled) break;
          const op = String(pos?.operative || "");
          for (const reward of Array.isArray(pos?.rewards) ? pos.rewards : []) {
            const payToken = String(reward?.pay_token || "");
            const pending = reward?.pending_attempt || pendingByKey.get(withdrawalKey(op, payToken));
            const resumeKey = autoResumeKeyForAttempt(pending);
            if (!resumeKey || autoResumedAttempts.has(resumeKey)) continue;
            autoResumedAttempts.add(resumeKey);
            const resumeMeta = {
              operative: op,
              payToken,
              title: String(pos?.title || ""),
              expectedAccount: payload.account,
            };
            window.setTimeout(() => {
              if (
                pageVisible
                && shellVisible
                && state.destination === "media"
                && state.mediaTab === "earnings"
                && !state.earningsBusyKey
                && state.earningsData?.account === resumeMeta.expectedAccount
              ) {
                void submitEarningsWithdraw(null, resumeMeta);
              }
            }, 0);
            scheduled = true;
            break;
          }
        }
      }
    } catch {
      if (readId !== state.earningsReadId) return;
      state.earningsError = "Earnings could not be reached. Try again.";
    } finally {
      if (readId === state.earningsReadId) state.earningsLoading = false;
    }
  }

  async function submitEarningsWithdraw(target, resumeMeta = null) {
    const operative = resumeMeta ? resumeMeta.operative : target.dataset.operative;
    const payToken = resumeMeta ? resumeMeta.payToken : target.dataset.payToken;
    const title = resumeMeta ? resumeMeta.title : target.dataset.title;
    const expectedAccount = resumeMeta
      ? resumeMeta.expectedAccount
      : target.closest(".earnings-view")?.dataset.account;
    const busyKey = withdrawalKey(operative, payToken);
    if (!expectedAccount || state.earningsBusyKey) return;
    let accountChangeMessage = "";
    state.earningsBusyKey = busyKey;
    state.earningsStatusNote = "";
    state.earningsStatusError = false;
    renderEarningsSections();
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/earnings/withdraw", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-elastos-home-token": homeToken,
        },
        body: JSON.stringify({ operative, pay_token: payToken, title, expected_account: expectedAccount }),
      }, 30_000);
      const payload = await response.json();
      if (payload.status === "confirmed") {
        state.earningsStatusNote = "Withdrawal transaction confirmed.";
        state.earningsStatusError = false;
        showToast(state.earningsStatusNote);
      } else if (isPendingWalletResult(payload.status)) {
        // Use a neutral fallback if the next read no longer includes this attempt.
        state.earningsStatusNote = "Check Wallet for the latest withdrawal status.";
      } else if (payload.status === "declined") {
        state.earningsStatusNote = "Withdrawal declined. No funds were moved.";
        state.earningsStatusError = false;
      } else if (payload.status === "expired") {
        state.earningsStatusNote = "Withdrawal approval expired before signing.";
        state.earningsStatusError = false;
      } else {
        if (payload.code === "earnings_account_changed") accountChangeMessage = payload.message;
        state.earningsStatusNote = payload.message || "Could not start withdrawal right now.";
        state.earningsStatusError = true;
      }
    } catch {
      state.earningsStatusNote = "Withdrawal response interrupted. Check Wallet before trying again.";
      state.earningsStatusError = false;
    } finally {
      // Runtime may have recorded the withdrawal even if its reply was lost.
      // Only read its status. A new POST needs a separate user action.
      await loadEarningsData({ afterWithdrawal: true });
      if (accountChangeMessage) {
        state.earningsStatusNote = accountChangeMessage;
        state.earningsStatusError = true;
      }
      state.earningsBusyKey = "";
      if (state.destination === "media" && state.mediaTab === "earnings") render();
    }
  }

  function earningsDetails(label, fields) {
    const rows = fields.filter(([, value]) => value).map(([name, value]) =>
      `<dt>${escapeHtml(name)}</dt><dd>${escapeHtml(value)}</dd>`);
    return rows.length ? `<details class="earnings-details">
      <summary>${escapeHtml(label)}</summary><dl>${rows.join("")}</dl>
    </details>` : "";
  }

  function renderEarningsSections() {
    const data = state.earningsData;
    if (!data) {
      els.storeSections.innerHTML = `<div class="earnings-view">${skeletonRows(3)}</div>`;
      return;
    }
    if (data.status === "wallet_missing") {
      els.storeSections.innerHTML = `
        <section class="earnings-view">
          ${emptyState("Set up a wallet to view earnings", "Choose a default wallet account to check claimable creator, royalty, and resale proceeds.", icons.media)}
          <div class="store-empty-actions">
            <button type="button" class="btn btn-primary" data-action="open-wallet">Open Wallet</button>
            <button type="button" class="btn" data-action="refresh-earnings">Refresh</button>
          </div>
        </section>
      `;
      bindAppActions(els.storeSections);
      return;
    }
    const totals = earningsTotalBadges(data.totals);
    const positions = Array.isArray(data.positions) ? data.positions : [];
    const royaltyPositions = positions.filter((pos) => Number(pos.royalty_units || 0) > 0).length;
    const withRewards = positions.filter((pos) => Boolean(pos.has_claimable)).length;
    const walletDetails = earningsDetails("Wallet details", [["Wallet address", data.account]]);
    const statusMarkup = state.earningsStatusNote
      ? `<p class="${state.earningsStatusError ? "resale-error-note" : "earnings-pending-note"}" role="status">${escapeHtml(state.earningsStatusNote)}</p>`
      : "";
    const totalsMarkup = totals.length
      ? totals.map((entry) => `<span class="earnings-total-amount">${escapeHtml(entry.display)}</span>`).join("")
      : `<span class="earnings-total-amount earnings-reward-zero">0</span>`;
    // Runtime enumerates saved requests independently of the current balance rows.
    const unlinked = new Map();
    for (const attempt of Array.isArray(data.pending_attempts) ? data.pending_attempts : []) {
      if (attempt?.operative && attempt.pay_token) {
        unlinked.set(withdrawalKey(attempt.operative, attempt.pay_token), attempt);
      }
    }
    const statusActions = `
      <button type="button" class="btn btn-sm" data-action="check-earnings-status">Check status</button>
      <button type="button" class="btn btn-sm" data-action="open-wallet">Open Wallet</button>`;
    let untitled = 0;
    const listMarkup = positions.length
      ? `<div class="earnings-list">${positions.map((pos) => {
          const op = String(pos.operative || "");
          const title = String(pos.title || "").trim();
          const displayTitle = !title || /^(?:Asset )?0x(?:[a-f0-9]{4}…[a-f0-9]{4}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(title)
            ? `Untitled item ${++untitled}` : title;
          const role = String(pos.role || "Holder");
          const royaltyUnits = Number(pos.royalty_units || 0);
          const rewards = Array.isArray(pos.rewards) ? pos.rewards : [];
          const rowsMarkup = rewards.map((reward) => {
            const payToken = String(reward.pay_token || "");
            const amountDisplay = String(reward.amount_display || `0 ${reward.symbol || ""}`).trim();
            const claimable = Boolean(reward.claimable);
            const busyKey = withdrawalKey(op, payToken);
            const pending = reward.pending_attempt || unlinked.get(busyKey);
            unlinked.delete(busyKey);
            if (!claimable && !pending) return "";
            const busy = state.earningsBusyKey === busyKey;
            const pendingNote = pending
              ? `<p class="earnings-pending-note" role="status">${escapeHtml(withdrawAttemptStatusCopy(pending))}</p>`
              : "";
            const actionsMarkup = pending
              ? `<div class="earnings-reward-actions">
                  ${statusActions}
                  <button type="button" class="btn btn-primary btn-sm" data-action="withdraw-earnings" data-operative="${escapeAttr(op)}" data-pay-token="${escapeAttr(payToken)}" data-title="${escapeAttr(title)}"${busy ? ' disabled aria-busy="true"' : ""}>${busy ? "Working…" : "Resume withdrawal"}</button>
                </div>`
              : `<div class="earnings-reward-actions">
                  <button type="button" class="btn btn-primary btn-sm" data-action="withdraw-earnings" data-operative="${escapeAttr(op)}" data-pay-token="${escapeAttr(payToken)}" data-title="${escapeAttr(title)}"${busy ? ' disabled aria-busy="true"' : ""}>${busy ? "Working…" : `Withdraw ${escapeHtml(amountDisplay || reward.symbol || "earnings")}`}</button>
                </div>`;
            return `
              <div class="earnings-reward-row">
                <span class="earnings-reward-amount${claimable ? "" : " earnings-reward-zero"}">${escapeHtml(amountDisplay)}</span>
                ${actionsMarkup}
              </div>
              ${pendingNote}
              ${pending?.tx_hash ? earningsDetails("Transaction details", [["Transaction ID", pending.tx_hash]]) : ""}
            `;
          }).join("");
          return `
            <article class="earnings-item" data-operative="${escapeAttr(op)}">
              <div class="earnings-item-head">
                <div class="earnings-item-title-wrap">
                  <div class="earnings-item-title">${escapeHtml(displayTitle)}</div>
                  <div class="earnings-item-meta">
                    <span class="earnings-role-badge">${escapeHtml(role)}</span>
                    ${royaltyUnits > 0 ? `<span>${escapeHtml(pos.royalty_percent_display || formatDeciPercent(royaltyUnits))} royalty</span>` : ""}
                  </div>
                </div>
              </div>
              <div class="earnings-reward-rows">${rowsMarkup || '<span class="earnings-reward-zero">Nothing to withdraw</span>'}</div>
              ${earningsDetails("Item details", [["Contract address", op]])}
            </article>
          `;
        }).join("")}</div>`
      : unlinked.size ? "" : emptyState(
          "No earnings yet",
          "Your sales and royalties will appear here.",
          `<svg class="icon" style="width:40px;height:40px" aria-hidden="true"><use href="#i-earnings"/></svg>`,
        );
    // A saved attempt alone is not a balance for the selected account. Keep it read-only.
    const savedMarkup = Array.from(unlinked.values(), attempt => {
      const progress = attempt.progress === "signed_awaiting_broadcast"
        ? "Signed in Wallet. Resume when the balance appears."
        : withdrawAttemptStatusCopy(attempt);
      return `<article class="earnings-item">
        <div class="earnings-item-title">Pending withdrawal</div>
        <div class="earnings-reward-row">
          <span class="earnings-reward-amount">${escapeHtml(attempt.amount_display || attempt.symbol || "")}</span>
          <div class="earnings-reward-actions">${statusActions}</div>
        </div>
        <p class="earnings-pending-note" role="status">${escapeHtml(progress)}</p>
        ${earningsDetails("Withdrawal details", [["Contract address", attempt.operative], ["Transaction ID", attempt.tx_hash]])}
      </article>`;
    }).join("");
    els.storeSections.innerHTML = `
      <section class="earnings-view" data-account="${escapeAttr(data.account || "")}">
        <div class="earnings-header-actions">
          ${walletDetails}
          <button type="button" class="btn btn-sm" data-action="refresh-earnings"${state.earningsLoading ? ' disabled aria-busy="true"' : ""}>${state.earningsLoading ? "Refreshing…" : "Refresh"}</button>
        </div>
        ${statusMarkup}
        ${positions.length || totals.length || savedMarkup ? `<div class="earnings-dashboard-cards">
          <div class="earnings-dash-card earnings-dash-primary">
            <span class="earnings-dash-label">Available to withdraw</span>
            <div class="earnings-total-list">${totalsMarkup}</div>
          </div>
          <div class="earnings-dash-card">
            <span class="earnings-dash-label">Items with royalties</span>
            <span class="earnings-dash-value">${royaltyPositions}</span>
          </div>
          <div class="earnings-dash-card">
            <span class="earnings-dash-label">Items with earnings</span>
            <span class="earnings-dash-value">${withRewards}</span>
          </div>
        </div>` : ""}
        ${withRewards ? '<p class="earnings-subtitle">Network fees apply to withdrawals.</p>' : ""}
        ${savedMarkup}
        ${listMarkup}
      </section>
    `;
    bindAppActions(els.storeSections);
  }

  function resaleKey(ledger, tokenId) {
    return `${String(ledger || "").toLowerCase()}|${String(tokenId || "").toLowerCase()}`;
  }

  function resaleUiState(key) {
    let ui = resaleUiByKey.get(key);
    if (!ui) {
      ui = { editing: false, busy: false, interrupted: false, error: "", note: "", priceText: "", payToken: "", quantityText: "1" };
      resaleUiByKey.set(key, ui);
    }
    return ui;
  }

  // A confirmed transaction and the current transfer permission are separate facts.
  function permissionScope(terms) {
    if (!terms?.account || !terms.operative || !terms.authority_gateway) return "";
    return [terms.chain_namespace, terms.account, terms.operative, terms.authority_gateway].join("|").toLowerCase();
  }

  function reconcileRevocation(ui, terms, key) {
    if (!ui.revokeScope) return;
    if (ui.revokeScope !== permissionScope(terms) || terms.pending_attempt) {
      ui.revokeScope = "";
      ui.note = "";
      return;
    }
    ui.note = "";
    if (terms.approved_for_all === false) {
      ui.revokeScope = "";
      ui.note = "Transfer permission revoked.";
    } else {
      ui.error = terms.approved_for_all === true
        ? "Revocation confirmed, but transfer permission still appears active. Check status."
        : "Revocation confirmed. Check status to verify transfer permission.";
    }
    if (currentOfferListing && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key) {
      showToast(ui.error || ui.note, Boolean(ui.error));
    }
  }

  async function loadResaleTerms(ledger, tokenId, title, { force = false } = {}) {
    const key = resaleKey(ledger, tokenId);
    if (!ledger || !tokenId) return;
    if (!force && (resaleReads.has(key) || resaleTermsByKey.has(key))) return;
    // A read started before a submission cannot replace its recovery result.
    const read = Symbol();
    resaleReads.set(key, read);
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/resale/terms", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-elastos-home-token": homeToken,
        },
        body: JSON.stringify({ ledger, token_id: tokenId, title: title || "" }),
      });
      const payload = await response.json().catch(() => ({}));
      if (resaleReads.get(key) !== read) return;
      if (response.ok) {
        resaleTermsByKey.set(key, payload);
        const ui = resaleUiState(key);
        if (!ui.busy) {
          ui.error = "";
          ui.note = "";
        }
        if (!ui.busy || payload.pending_attempt) ui.interrupted = false;
        reconcileRevocation(ui, payload, key);
        window.clearTimeout(resalePollTimer);
        if (payload.pending_attempt && currentOfferListing && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key) {
          resalePollTimer = window.setTimeout(() => {
            if (currentOfferListing && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key) {
              void loadResaleTerms(ledger, tokenId, title, { force: true });
            }
          }, BUY_POLL_MS);
        }
        const pendingResumeKey = autoResumeKeyForAttempt(payload.pending_attempt);
        if (
          pendingResumeKey
          && !ui.busy
          && pageVisible
          && shellVisible
          && !autoResumedAttempts.has(pendingResumeKey)
          && currentOfferListing
          && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key
        ) {
          autoResumedAttempts.add(pendingResumeKey);
          const pendingKind = payload.pending_attempt.kind;
          window.setTimeout(() => {
            if (
              !ui.busy
              && pageVisible
              && shellVisible
              && currentOfferListing
              && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key
            ) {
              if (pendingKind === "revoke") {
                void submitResaleRevoke(currentOfferListing);
              } else if (pendingKind === "cancel") {
                void submitResaleCancel(currentOfferListing);
              } else {
                void submitResaleList(currentOfferListing, { resumePending: true });
              }
            }
          }, 0);
        }
        const payTokens = Array.isArray(payload.pay_tokens) ? payload.pay_tokens : [];
        if (!ui.payToken && payTokens.length) {
          const activeTok = payload.active_listing?.pay_token;
          ui.payToken = activeTok || payTokens.find((t) => t.symbol === "USDC")?.address || payTokens[0].address;
        }
        if (!ui.priceText && payload.active_listing) {
          ui.priceText = formatTokenDecimal(payload.active_listing.price, payload.active_listing.decimals);
          ui.quantityText = formatTokenDecimal(payload.active_listing.quantity, 0) || "1";
        }
      } else {
        resaleTermsByKey.set(key, { status: "error", message: payload.message || "Resale options could not be loaded." });
      }
    } catch {
      if (resaleReads.get(key) !== read) return;
      resaleTermsByKey.set(key, { status: "error", message: "Resale options could not be reached." });
    } finally {
      if (resaleReads.get(key) === read) {
        resaleReads.delete(key);
        if (currentOfferListing && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key) {
          renderOfferSheetContent(currentOfferListing);
        }
      }
    }
  }

  function resaleRateHint(terms) {
    return terms.reseller_percent_display && terms.royalty_percent_display
      ? `Seller rate ${terms.reseller_percent_display} · Royalty rate ${terms.royalty_percent_display}.`
      : "Resale rates unavailable.";
  }

  function renderResalePanelMarkup(listing) {
    const key = resaleKey(listing.item.ledger, listing.item.tokenId);
    const terms = resaleTermsByKey.get(key);
    const ui = resaleUiState(key);
    if (!terms) {
      return `<section class="resale-panel"><div class="modal-section-title">Resale</div><p class="resale-terms-hint">Checking resale options…</p></section>`;
    }
    if (terms.status === "error") {
      return `<section class="resale-panel"><div class="modal-section-title">Resale</div><p class="resale-error-note">${escapeHtml(terms.message || "Resale options unavailable.")}</p><div class="resale-actions"><button type="button" class="modal-btn secondary" data-action="check-resale-status">Try again</button></div></section>`;
    }
    if (terms.status === "wallet_missing") {
      return `<section class="resale-panel"><div class="modal-section-title">Resale</div><p class="resale-terms-hint">Set up a default wallet to manage resale for this copy.</p><div class="resale-actions"><button type="button" class="modal-btn primary" data-action="open-wallet">Open Wallet</button></div></section>`;
    }
    if (!terms.resellable && !terms.is_owner) {
      return `<section class="resale-panel"><div class="modal-section-title">Resale</div><p class="resale-terms-hint">Personal license — this item cannot be resold.</p></section>`;
    }
    const balance = parseHexBigInt(terms.access_balance || "0x0") || 0n;
    const activeListing = terms.active_listing || null;
    const isBuyOnceCreator = !terms.resellable && Boolean(terms.is_owner);
    const panelTitle = isBuyOnceCreator ? "Listing" : "Resale";
    const activeTitle = isBuyOnceCreator ? "Active listing" : "Resale listing";
    const formTitle = activeListing
      ? (isBuyOnceCreator ? "Update listing" : "Update resale listing")
      : (isBuyOnceCreator ? "List copy" : "Sell copy");
    const submitLabel = activeListing ? "Update listing" : (isBuyOnceCreator ? "List copy" : "List for resale");
    const pending = terms.pending_attempt || null;
    const payTokens = Array.isArray(terms.pay_tokens) ? terms.pay_tokens : [];
    const selectedToken = payTokens.find((t) => String(t.address).toLowerCase() === String(ui.payToken).toLowerCase()) || payTokens[0] || null;
    const selectedDecimals = selectedToken ? Number(selectedToken.decimals || 0) : 6;
    const selectedSymbol = selectedToken ? String(selectedToken.symbol || "") : "";
    const parsedPreviewPrice = parseDecimalToHex(ui.priceText, selectedDecimals);
    const splitPreview = parsedPreviewPrice.ok
      ? computeResaleSplitPreview(parsedPreviewPrice.hex, selectedDecimals, selectedSymbol, terms.reseller_cut)
      : "";
    const gateway = terms.authority_gateway ? " " + shortContractAddress(terms.authority_gateway) : "";
    const permissionText = terms.approved_for_all
      ? `Marketplace${gateway} can still transfer all your tokens on this contract until you revoke permission. Cancelling a listing keeps this permission.`
      : `The first approval lets Marketplace${gateway} transfer all your tokens on this contract until you revoke permission. Cancelling a listing keeps this permission.`;
    const permissionMarkup = `<p class="resale-terms-hint" data-resale-permission>${escapeHtml(permissionText)}</p>`;
    const resumeAction = pending?.kind === "revoke"
      ? "resume-resale-revoke"
      : pending?.kind === "cancel"
      ? "resume-resale-cancel"
      : "resume-resale-list";
    const pendingMarkup = pending
      ? `<p class="resale-pending-note" role="status">${escapeHtml(resaleAttemptStatusCopy(pending))}</p>
         <div class="resale-actions">
           <button type="button" class="modal-btn secondary" data-action="check-resale-status">Check status</button>
           <button type="button" class="modal-btn secondary" data-action="open-wallet">Open Wallet</button>
           <button type="button" class="modal-btn primary" data-action="${resumeAction}"${ui.busy ? ' disabled aria-busy="true"' : ""}>${ui.busy ? "Working…" : "Resume"}</button>
         </div>`
      : "";
    const noteMarkup = ui.note
      ? `<p class="resale-pending-note" role="status">${escapeHtml(ui.note)}</p>`
      : "";
    const error = ui.error || (ui.interrupted ? "Response interrupted. Check the current status before trying again." : "");
    const errorMarkup = error
      ? `<p class="resale-error-note" role="alert">${escapeHtml(error)}</p>
         ${pending ? "" : '<button type="button" class="modal-btn secondary" data-action="check-resale-status">Check status</button>'}`
      : "";

    if (pending) {
      return `<section class="resale-panel"><div class="modal-section-title">${panelTitle}</div>${permissionMarkup}${pendingMarkup}${errorMarkup}</section>`;
    }
    const noCopyMarkup = balance <= 0n && !activeListing
      ? `<p class="resale-terms-hint">${isBuyOnceCreator ? "You do not currently hold a copy to list." : "You do not currently hold a transferable copy to list for resale."}</p>`
      : "";
    if (ui.revokeScope && ui.error) {
      return `<section class="resale-panel">
        <div class="modal-section-title">${panelTitle}</div>
        ${noCopyMarkup}
        ${terms.approved_for_all ? permissionMarkup : ""}
        <p class="resale-pending-note" role="status">${escapeHtml(ui.error)}</p>
        <div class="resale-actions">
          <button type="button" class="modal-btn primary" data-action="check-resale-status">Check status</button>
        </div>
      </section>`;
    }
    if (noCopyMarkup) {
      const revokeMarkup = terms.approved_for_all
        ? `${permissionMarkup}<div class="resale-actions"><button type="button" class="modal-btn secondary" data-action="revoke-resale-permission"${ui.busy ? ' disabled aria-busy="true"' : ""}>${ui.busy ? "Working…" : "Revoke transfer permission"}</button></div>`
        : "";
      return `<section class="resale-panel"><div class="modal-section-title">${panelTitle}</div>${noCopyMarkup}${revokeMarkup}${noteMarkup}${errorMarkup}</section>`;
    }
    if (activeListing && !ui.editing) {
      const qtyText = formatTokenDecimal(activeListing.quantity, 0) || "1";
      const proceeds = computeResaleSplitPreview(activeListing.price, activeListing.decimals, activeListing.symbol, terms.reseller_cut);
      const revokeHint = terms.approved_for_all
        ? `<p class="resale-terms-hint" data-resale-revoke-hint>Cancel your active listing first to revoke transfer permission.</p>`
        : "";
      return `
        <section class="resale-panel">
          <div class="modal-section-title">${activeTitle}</div>
          <p class="resale-active-summary">${isBuyOnceCreator ? "Listed" : "Listed for resale"}: ${escapeHtml(qtyText)} ${qtyText === "1" ? "copy" : "copies"} at ${escapeHtml(activeListing.price_display || "")}</p>
          <p class="resale-terms-hint">${escapeHtml(proceeds || "Resale estimate unavailable.")}</p>
          <p class="resale-terms-hint">You keep access until someone buys it.</p>
          ${noteMarkup}${errorMarkup}
          ${permissionMarkup}
          ${revokeHint}
          <div class="resale-actions">
            <button type="button" class="modal-btn secondary" data-action="edit-resale-listing"${ui.busy ? " disabled" : ""}>Update price</button>
            <button type="button" class="modal-btn secondary" data-action="cancel-resale-listing"${ui.busy ? ' disabled aria-busy="true"' : ""}>${ui.busy ? "Working…" : "Cancel listing"}</button>
          </div>
        </section>
      `;
    }
    const approvalNotice = terms.approved_for_all
      ? "Requires 1 Wallet approval (plus network gas)."
      : "Requires 2 separate Wallet approvals: 1) Resale approval, 2) List for resale (plus network gas).";
    const showQty = balance > 1n;
    const tokenOptions = payTokens.map((t) => {
      const addr = String(t.address || "");
      const sel = selectedToken && String(selectedToken.address).toLowerCase() === addr.toLowerCase() ? " selected" : "";
      return `<option value="${escapeAttr(addr)}"${sel}>${escapeHtml(t.symbol || addr)}</option>`;
    }).join("");
    return `
      <section class="resale-panel">
        <div class="modal-section-title">${formTitle}</div>
        <form class="resale-form" data-resale-form novalidate>
          <div class="resale-form-grid${showQty ? " has-qty" : ""}">
            <div class="resale-field">
              <label for="resale-price-input">Price</label>
              <input id="resale-price-input" name="resale_price" type="text" inputmode="decimal" autocomplete="off" placeholder="0.00" value="${escapeAttr(ui.priceText)}">
            </div>
            <div class="resale-field">
              <label for="resale-token-select">Currency</label>
              <select id="resale-token-select" name="resale_token">${tokenOptions}</select>
            </div>
            ${showQty ? `<div class="resale-field"><label for="resale-qty-input">Copies</label><input id="resale-qty-input" name="resale_qty" type="text" inputmode="numeric" value="${escapeAttr(ui.quantityText)}"></div>` : ""}
          </div>
          <p class="resale-split-preview" data-resale-split>${escapeHtml(splitPreview || resaleRateHint(terms))}</p>
          <p class="resale-terms-hint">${escapeHtml(approvalNotice)}</p>
          ${permissionMarkup}
          ${noteMarkup}${errorMarkup}
          <div class="resale-actions">
            <button type="submit" class="modal-btn primary"${ui.busy ? ' disabled aria-busy="true"' : ""}>${ui.busy ? "Working…" : submitLabel}</button>
            ${terms.approved_for_all && !activeListing ? `<button type="button" class="modal-btn secondary" data-action="revoke-resale-permission"${ui.busy ? ' disabled aria-busy="true"' : ""}>Revoke transfer permission</button>` : ""}
            ${activeListing ? `<button type="button" class="modal-btn secondary" data-action="cancel-resale-edit"${ui.busy ? " disabled" : ""}>Cancel</button>` : ""}
          </div>
        </form>
      </section>
    `;
  }

  function beginResaleAction(ui, listing) {
    ui.busy = true;
    ui.error = "";
    ui.note = "";
    ui.interrupted = false;
    ui.revokeScope = "";
    renderOfferSheetContent(listing);
  }

  async function submitResaleList(listing, { resumePending = false } = {}) {
    const key = resaleKey(listing.item.ledger, listing.item.tokenId);
    const terms = resaleTermsByKey.get(key);
    const ui = resaleUiState(key);
    if (!terms || ui.busy) return;
    let body;
    if (resumePending && terms.pending_attempt) {
      const p = terms.pending_attempt;
      body = {
        ledger: listing.item.ledger,
        token_id: listing.item.tokenId,
        quantity: p.quantity,
        price: p.price,
        pay_token: p.pay_token,
        title: listing.asset?.title || "",
      };
    } else {
      const payTokens = Array.isArray(terms.pay_tokens) ? terms.pay_tokens : [];
      const tok = payTokens.find((t) => String(t.address).toLowerCase() === String(ui.payToken).toLowerCase()) || payTokens[0];
      const check = validateResaleForm({
        priceText: ui.priceText,
        payToken: tok?.address || ui.payToken,
        quantityText: ui.quantityText || "1",
        accessBalanceHex: terms.access_balance || "0x0",
        decimals: Number(tok?.decimals || 0),
        payTokens,
      });
      if (!check.ok) {
        ui.error = check.error;
        renderOfferSheetContent(listing);
        return;
      }
      body = {
        ledger: listing.item.ledger,
        token_id: listing.item.tokenId,
        quantity: check.quantityHex,
        price: check.priceHex,
        pay_token: check.payToken,
        title: listing.asset?.title || "",
      };
    }
    beginResaleAction(ui, listing);
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/resale/list", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-elastos-home-token": homeToken,
        },
        body: JSON.stringify(body),
      }, 30_000);
      const payload = await response.json().catch(() => ({}));
      if (payload.status === "confirmed") {
        ui.editing = false;
        ui.note = payload.updating_existing ? "Resale listing updated." : "Listed for resale.";
        showToast(ui.note);
        await refreshOfferSheetItem(listing.item.ledger, listing.item.tokenId);
      } else if (isPendingWalletResult(payload.status)) {
        ui.note = "Check Wallet for the latest status.";
      } else if (payload.status === "declined") {
        ui.note = payload.stage === "list_resale" ? "Listing declined." : "Transfer permission declined.";
      } else if (payload.status === "expired") {
        ui.note = payload.stage === "list_resale" ? "Listing request expired before signing." : "Transfer request expired before signing.";
      } else {
        ui.error = payload.message || "Could not submit resale listing.";
      }
    } catch {
      ui.interrupted = true;
    } finally {
      await loadResaleTerms(listing.item.ledger, listing.item.tokenId, listing.asset?.title || "", { force: true });
      ui.busy = false;
      if (currentOfferListing && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key) {
        renderOfferSheetContent(currentOfferListing);
      }
    }
  }

  async function submitResaleCancel(listing) {
    const key = resaleKey(listing.item.ledger, listing.item.tokenId);
    const ui = resaleUiState(key);
    if (ui.busy) return;
    beginResaleAction(ui, listing);
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/resale/cancel", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-elastos-home-token": homeToken,
        },
        body: JSON.stringify({
          ledger: listing.item.ledger,
          token_id: listing.item.tokenId,
          title: listing.asset?.title || "",
        }),
      }, 30_000);
      const payload = await response.json().catch(() => ({}));
      if (payload.status === "confirmed") {
        ui.editing = false;
        ui.note = "Resale listing cancelled.";
        showToast(ui.note);
        await refreshOfferSheetItem(listing.item.ledger, listing.item.tokenId);
      } else if (isPendingWalletResult(payload.status)) {
        ui.note = "Check Wallet for the latest status.";
      } else if (payload.status === "declined") {
        ui.note = "Cancellation declined.";
      } else if (payload.status === "expired") {
        ui.note = "Cancellation approval expired before signing.";
      } else {
        ui.error = payload.message || "Could not cancel listing.";
      }
    } catch {
      ui.interrupted = true;
    } finally {
      await loadResaleTerms(listing.item.ledger, listing.item.tokenId, listing.asset?.title || "", { force: true });
      ui.busy = false;
      if (currentOfferListing && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key) {
        renderOfferSheetContent(currentOfferListing);
      }
    }
  }

  async function submitResaleRevoke(listing) {
    const key = resaleKey(listing.item.ledger, listing.item.tokenId);
    const ui = resaleUiState(key);
    if (ui.busy) return;
    const scope = permissionScope(resaleTermsByKey.get(key));
    beginResaleAction(ui, listing);
    try {
      const response = await fetchWithTimeout("/api/apps/marketplace/resale/revoke", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-elastos-home-token": homeToken,
        },
        body: JSON.stringify({
          ledger: listing.item.ledger,
          token_id: listing.item.tokenId,
          title: listing.asset?.title || "",
        }),
      }, 30_000);
      const payload = await response.json().catch(() => ({}));
      if (payload.status === "confirmed") {
        ui.editing = false;
        ui.revokeScope = scope;
        ui.note = "Revocation confirmed. Checking transfer permission.";
      } else if (isPendingWalletResult(payload.status)) {
        ui.note = "Check Wallet for the latest status.";
      } else if (payload.status === "declined") {
        ui.note = "Permission revocation declined.";
      } else if (payload.status === "expired") {
        ui.note = "Permission revocation expired before signing.";
      } else {
        ui.error = payload.message || "Could not revoke transfer permission.";
      }
    } catch {
      ui.interrupted = true;
    } finally {
      await loadResaleTerms(listing.item.ledger, listing.item.tokenId, listing.asset?.title || "", { force: true });
      ui.busy = false;
      if (currentOfferListing && resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId) === key) {
        renderOfferSheetContent(currentOfferListing);
      }
    }
  }

  function bindResaleForm(root, listing) {
    const form = root.querySelector("[data-resale-form]");
    if (!form || !listing) return;
    const key = resaleKey(listing.item.ledger, listing.item.tokenId);
    const ui = resaleUiState(key);
    const updatePreview = () => {
      const terms = resaleTermsByKey.get(key);
      const previewEl = form.querySelector("[data-resale-split]");
      if (!terms || !previewEl) return;
      const payTokens = Array.isArray(terms.pay_tokens) ? terms.pay_tokens : [];
      const tok = payTokens.find((t) => String(t.address).toLowerCase() === String(ui.payToken).toLowerCase()) || payTokens[0];
      const dec = Number(tok?.decimals || 0);
      const sym = String(tok?.symbol || "");
      const parsed = parseDecimalToHex(ui.priceText, dec);
      const estimate = parsed.ok ? computeResaleSplitPreview(parsed.hex, dec, sym, terms.reseller_cut) : "";
      previewEl.textContent = estimate || resaleRateHint(terms);
    };
    form.querySelector("#resale-price-input")?.addEventListener("input", (event) => {
      ui.priceText = event.target.value;
      ui.error = "";
      updatePreview();
    });
    form.querySelector("#resale-token-select")?.addEventListener("change", (event) => {
      ui.payToken = event.target.value;
      ui.error = "";
      updatePreview();
    });
    form.querySelector("#resale-qty-input")?.addEventListener("input", (event) => {
      ui.quantityText = event.target.value;
      ui.error = "";
    });
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void submitResaleList(listing);
    });
  }

  function applyShopsFilter(nextFilter, { clearSearch = false } = {}) {
    state.shopsFilter = nextFilter === "subscribed" ? "subscribed" : "all";
    state.selectedShop = "";
    if (clearSearch) {
      state.search = "";
      if (els.searchInput) {
        els.searchInput.value = "";
      }
    }
    if (els.storeTitle && state.destination === "media") {
      els.storeTitle.textContent = mediaViewLabel(state.mediaTab);
    }
    syncMediaTabSelection();
    renderSections();
  }

  function renderShopsFilterBar() {
    if (!state.shops.some(isSubscribedShop) && state.shopsFilter !== "subscribed") {
      return "";
    }
    const subscribed = state.shopsFilter === "subscribed";
    return `
      <div class="channels-toolbar">
        <div class="chips" role="group" aria-label="Filter channels">
          <button class="chip" type="button" data-action="shops-filter" data-shops-filter="all" aria-pressed="${subscribed ? "false" : "true"}">All</button>
          <button class="chip" type="button" data-action="shops-filter" data-shops-filter="subscribed" aria-pressed="${subscribed ? "true" : "false"}">Subscribed</button>
        </div>
      </div>
    `;
  }

  // Four answers, and each one says which it is. An unapproved read, an index
  // that could not be reached and a market with nothing in it look identical
  // on screen unless the page insists on telling them apart.
  function renderShopsSections() {
    if (state.shopsNeedsApproval) {
      els.storeSections.innerHTML = `
        ${emptyState(
          "Channels need your approval",
          state.shopsAwaitingApproval
            ? "Approve “Marketplace requests the channel list” in your Inbox, then choose Check again."
            : "Marketplace can list the channels publishing protected items by reading an on-chain index. Buying and opening work without it.",
          icons.package,
        )}
        <div class="store-empty-actions">
          <button type="button" class="store-pill" data-action="approve-shops">${
            state.shopsAwaitingApproval ? "Check again" : "Allow channel list"
          }</button>
        </div>
      `;
      bindAppActions(els.storeSections);
      return;
    }
    if (state.shopsUnavailable) {
      els.storeSections.innerHTML = `
        ${emptyState(
          "Channel list unavailable",
          "The on-chain index could not be reached. Nothing else is affected.",
          icons.package,
        )}
        <div class="store-empty-actions">
          <button type="button" class="store-pill" data-action="retry-shops">Try again</button>
        </div>
      `;
      bindAppActions(els.storeSections);
      return;
    }
    const shops = filteredShops();
    if (state.selectedShop) {
      const selected = state.shops.find((entry) => entry.address.toLowerCase() === state.selectedShop.toLowerCase());
      if (selected) {
        renderChannelDetail(selected);
        return;
      }
      state.selectedShop = "";
    }
    const filterBar = renderShopsFilterBar();
    const subscribedOnly = state.shopsFilter === "subscribed";
    if (!shops.length) {
      els.storeSections.innerHTML = `
        ${filterBar}
        ${emptyState(
          state.search
            ? "No results"
            : subscribedOnly
            ? "No subscriptions found in this list"
            : "No channels listed",
          state.search
            ? (subscribedOnly ? "Try a different search or show all channels in this list." : "Try a different search.")
            : subscribedOnly
            ? "Only channels in this list can appear here. Check your active wallet or browse all channels."
            : "The index answered with no channels.",
          icons.package,
        )}
        ${subscribedOnly ? `<div class="store-empty-actions"><button type="button" class="store-pill" data-action="shops-filter" data-shops-filter="all" data-clear-search="true">Show all channels</button></div>` : ""}
      `;
      bindAppActions(els.storeSections);
      return;
    }
    els.storeSections.innerHTML = `
      ${filterBar}
      ${subscribedOnly ? `<p class="store-inline-note" data-shops-scope-note>Showing subscriptions in this channel list.</p>` : ""}
      <section class="store-section">
        <div class="store-row-grid">
          ${shops.map(renderShopRow).join("")}
        </div>
      </section>
    `;
    bindAppActions(els.storeSections);
  }

  function channelItemsFor(address) {
    const target = String(address || "").trim().toLowerCase();
    if (!target) return [];
    const seen = new Set();
    const out = [];
    for (const entry of [...state.catalog, ...state.mediaListings]) {
      if (String(entry.ledger || "").trim().toLowerCase() !== target) continue;
      const key = itemKey(entry);
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(entry);
    }
    return sortExploreListings(out);
  }

  function channelCategoryLabel(category) {
    const key = String(category || "").trim().toLowerCase();
    const known = {
      musics: "Audio",
      music: "Audio",
      audio: "Audio",
      audios: "Audio",
      videos: "Videos",
      video: "Videos",
      documents: "Documents",
      document: "Documents",
      application: "Documents",
      text: "Documents",
      pdf: "Documents",
      ebook: "Documents",
      book: "Documents",
      books: "Documents",
      images: "Images",
      image: "Images",
      other: "Other",
    };
    return known[key] || titleCase(category);
  }

  function renderChannelDetail(shop) {
    const itemLabel = shop.itemsCount === 1 ? "1 item" : `${shop.itemsCount} items`;
    const loading = state.catalogLoading && state.catalogQuery !== catalogItemsUrl(0);
    const items = loading ? [] : channelItemsFor(shop.address);
    const more = !loading && state.catalogReady && !state.catalogNeedsApproval && items.length < shop.itemsCount
      ? catalogMoreMarkup() : "";
    const categories = [...new Set(shop.categories.map((category) => channelCategoryLabel(category)).filter(Boolean))]
      .map((label) => `<span class="store-row-fact">${escapeHtml(label)}</span>`)
      .join("");
    const backLabel = state.shopsFilter === "subscribed" ? "&larr; Subscribed channels" : "&larr; All channels";
    els.storeSections.innerHTML = `
      <section class="store-section channel-detail">
        <button type="button" class="store-see-all channel-detail-back" data-action="all-channels">${backLabel}</button>
        <div class="channel-detail-head">
          ${shopIconHtml(shop)}
          <div class="channel-detail-copy">
            <h2 class="channel-detail-title">${escapeHtml(shop.name || abbreviateAddress(shop.address))}</h2>
            ${shop.description ? `<p class="channel-detail-sub">${escapeHtml(shop.description)}</p>` : ""}
            <div class="channel-detail-meta">
              <span class="mono" title="${escapeAttr(shop.address)}">${escapeHtml(abbreviateAddress(shop.address))}</span>
              <span>${escapeHtml(itemLabel)}</span>
              ${categories}
            </div>
          </div>
          ${shopActionMarkup(shop, formatMoney)}
        </div>
        ${loading || items.length
          ? `<div class="grid videos">${loading ? skeletonCards("wide", 3) : items.map(renderMediaCard).join("")}</div>`
          : more ? "" : emptyState("No items loaded for this channel yet", "Open the Feed tab to browse newly published items.", icons.media)}
        ${more}
      </section>
    `;
    bindAppActions(els.storeSections);
    if (items.length) requestListingMetadata(items);
  }

  function filteredShops() {
    const subscribedOnly = state.shopsFilter === "subscribed";
    return state.shops.filter((shop) => {
      if (subscribedOnly && !isSubscribedShop(shop)) {
        return false;
      }
      if (!state.search) {
        return true;
      }
      return [shop.name, shop.description, shop.categories.join(" "), shop.address]
        .join(" ")
        .toLowerCase()
        .includes(state.search);
    });
  }

  // A shop card names the channel and says how much is in it. The address is
  // shown abbreviated because a channel with no name is still a channel a
  // person may recognise, and it is the only durable thing on the card.
  function renderShopRow(shop) {
    const itemLabel = shop.itemsCount === 1 ? "1 item" : `${shop.itemsCount} items`;
    const categories = [...new Set(shop.categories.map((category) => channelCategoryLabel(category)).filter(Boolean))]
      .map((label) => `<span class="store-row-fact">${escapeHtml(label)}</span>`)
      .join("");
    return `
      <article class="store-row store-row-static store-row-shop" data-shop="${escapeAttr(shop.address)}">
        <button type="button" class="store-row-open" data-action="open-channel" data-shop="${escapeAttr(shop.address)}">
          ${shopIconHtml(shop)}
          <div class="store-row-text">
            <div class="store-row-title">${escapeHtml(shop.name || abbreviateAddress(shop.address))}</div>
            <div class="store-row-sub">${escapeHtml(shop.description || abbreviateAddress(shop.address))}</div>
            <div class="store-row-facts">
              <span class="store-row-fact">${escapeHtml(itemLabel)}</span>
              ${categories}
            </div>
          </div>
        </button>
        ${shopActionMarkup(shop, formatMoney)}
      </article>
    `;
  }

  // CIDv0 or CIDv1, and nothing else. Runtime has already screened this; the
  // page screens it again because it is about to put it in a URL, and the one
  // thing that must never end up there is something the directory chose.
  function cidOrEmpty(value) {
    const cid = String(value || "").trim();
    return /^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{45,95})$/.test(cid) ? cid : "";
  }

  // A channel's own picture, read from this Home's own content store with its
  // token, like every other cover on this page.
  //
  // The glyph stays underneath for a picture that does not arrive: a CID no
  // node has yet is the ordinary case, not an error.
  function shopIconHtml(shop) {
    if (!shop.imageCid) {
      return `<span class="app-icon gradient-blue store-row-icon" aria-hidden="true">${icons.package}</span>`;
    }
    // The gradient rides along so that a picture which never arrives falls
    // back to the same tile a channel without one gets, rather than to a bare
    // glyph on nothing.
    return `<span class="app-icon app-icon-raster gradient-blue store-row-icon"><img class="app-icon-img" data-content-cid="${escapeAttr(shop.imageCid)}" alt="" draggable="false"><span class="app-icon-glyph" hidden>${icons.package}</span></span>`;
  }

  // The chips: every kind, with how many of it this shelf holds. A kind with
  // nothing in it is shown and disabled rather than hidden, so the set a
  // person can filter by does not change shape under them.
  // On the market's shelf the market counts: the chip in use shows its total,
  // and every kind stays pressable, since a kind this page has no row of yet
  // may still hold items the market has not sent.
  function renderExploreChips(counts, total) {
    const market = catalogShelf();
    const active = state.exploreFilter || "all";
    const chips = [{ id: "all", title: "All", count: total }]
      .concat(EXPLORE_GROUPS.map((group) => ({
        id: group.id,
        title: group.title,
        count: market ? (group.id === active ? total : 0) : counts.get(group.id) || 0,
      })))
      .map((chip) => (market && chip.id === "all" && active !== "all" ? { ...chip, count: 0 } : chip))
      .filter((chip) => market || chip.id !== "other" || chip.count > 0);
    els.mediaChips.innerHTML = chips.map((chip) => `
      <button class="chip" type="button" data-action="explore-filter" data-filter="${escapeAttr(chip.id)}"
              aria-pressed="${chip.id === state.exploreFilter ? "true" : "false"}"
              ${!market && chip.count === 0 && chip.id !== "all" ? "disabled" : ""}>
        ${escapeHtml(chip.title)}${chip.count > 0 ? `<span class="n">${chip.count}</span>` : ""}
      </button>
    `).join("");
    bindAppActions(els.mediaChips);
  }

  // This Home's own listings in the order a person chose. The market's rows
  // are never sorted here: the market already sent them in that order. A
  // price is a uint256, so it is compared as one -- never as a number this
  // app rounded on the way. "Recently listed" is newest here: a listing on
  // this Home is listed when it is published.
  function sortExploreListings(listings) {
    const sorted = [...listings];
    if (state.exploreSort === "price-asc" || state.exploreSort === "price-desc") {
      const direction = state.exploreSort === "price-asc" ? 1n : -1n;
      return sorted.sort((left, right) => {
        // Either price order puts unpriced listings after all known prices, including zero.
        if (left.price === "" || right.price === "") {
          return Number(left.price === "") - Number(right.price === "");
        }
        const difference = (BigInt(left.price) - BigInt(right.price)) * direction;
        return difference === 0n ? 0 : difference < 0n ? -1 : 1;
      });
    }
    return sorted.sort((left, right) => right.publishedAt - left.publishedAt);
  }

  // Keep Home listings in their own section while the catalog is unavailable
  // or still needs approval.
  function exploreSplitListings(listings) {
    if (state.mediaTab !== "explore" || catalogShelf()) {
      return { local: [], market: listings };
    }
    return {
      local: listings.filter((listing) => !listing.catalogOnly),
      market: listings.filter((listing) => listing.catalogOnly),
    };
  }

  function exploreLocalSectionMarkup(localListings) {
    if (!localListings.length) {
      return "";
    }
    return `
      <section class="section explore-local-section">
        <div class="section-head">
          <h2>${state.catalogReady ? "Your items" : "Listings on this Home"} <span class="n">${localListings.length}</span></h2>
        </div>
        <div class="grid videos">
          ${localListings.map(renderMediaCard).join("")}
        </div>
      </section>
    `;
  }

  function renderExploreSections() {
    const marketPending = state.mediaTab === "explore" && !state.catalogReady;
    const rawSource = marketPending
      ? state.mediaListings.filter((listing) => listing.accessState !== "creator")
      : exploreSourceItems();
    const listings = filteredMediaListings(rawSource);
    const notice = shelfNotice() + (marketPending ? marketPendingMarkup(listings.length > 0) : "");
    if (marketPending && !listings.length) {
      renderExploreChips(new Map(), 0);
      els.storeSections.innerHTML = notice;
      bindAppActions(els.storeSections);
      if (state.search && rawSource.length) {
        requestListingMetadata(rawSource);
      }
      return;
    }
    const market = catalogShelf();
    if (market && state.catalogQuery !== catalogItemsUrl(0)) {
      // The rows on hand answer another order or kind; the right ones are
      // on their way.
      renderExploreChips(new Map(), 0);
      els.storeSections.innerHTML = notice + `<section class="section"><div class="grid videos">${skeletonCards("wide", 6)}</div></section>`;
      return;
    }
    // My listings starts with the same Creator tile used after the first listing.
    const firstListing = state.mediaTab === "mine" && !state.search && !rawSource.length;
    if (!listings.length && !firstListing) {
      renderExploreChips(new Map(), 0);
      // An unapproved market directory shows its approval action alone,
      // without an empty-shelf message beneath it.
      if (state.mediaTab === "explore" && state.catalogNeedsApproval) {
        els.storeSections.innerHTML = notice + marketNotice();
        bindAppActions(els.storeSections);
        return;
      }
      if (state.mediaTab === "explore" && !state.catalogReady) {
        els.storeSections.innerHTML = notice + marketNotice() + emptyState(
          "Couldn’t reach the catalog",
          "Check your connection and try again, or paste a listing link to open a shared item directly.",
          icons.media,
        ) + `<div class="store-empty-actions"><button type="button" class="store-pill" data-action="retry-market">Try again</button></div>`;
        bindAppActions(els.storeSections);
        return;
      }
      if (state.search && rawSource.length) {
        requestListingMetadata(rawSource);
      }
      if (state.search && market && state.catalogNextOffset !== null) {
        const loadedCount = state.catalog.length;
        const totalCount = state.catalogTotal !== null ? Math.max(state.catalogTotal, loadedCount) : loadedCount;
        renderExploreChips(new Map(), totalCount);
        els.storeSections.innerHTML = notice + marketNotice() + emptyState(
          state.catalogLoadingMore ? "Searching more items…" : "No matches in loaded items",
          `Checked ${loadedCount} loaded ${loadedCount === 1 ? "item" : "items"}. More are available on the market.`,
          icons.media,
        ) + catalogMoreMarkup();
        bindAppActions(els.storeSections);
        return;
      }
      els.storeSections.innerHTML = notice + marketNotice() + emptyState(
        state.search ? "No results" : "No items in the catalog yet",
        state.search ? "Try a different search." : "Paste a listing link to open a shared item directly, or check back after channels publish.",
        icons.media,
      );
      bindAppActions(els.storeSections);
      return;
    }
    const sorted = market ? listings : sortExploreListings(listings);
    const { local: localShelf, market: marketShelf } = exploreSplitListings(sorted);
    const counts = new Map();
    for (const listing of sorted) {
      const id = exploreGroupId(listing);
      counts.set(id, (counts.get(id) || 0) + 1);
    }
    const allCount = market && state.catalogTotal !== null
      ? Math.max(state.catalogTotal, sorted.length)
      : sorted.length;
    renderExploreChips(counts, allCount);
    const filteredLocalShelf = state.exploreFilter === "all"
      ? localShelf
      : localShelf.filter((listing) => exploreGroupId(listing) === state.exploreFilter);
    // On the market's shelf a kind is the market's answer for that kind,
    // whatever this page would have called each row: the market filtered it.
    const kind = market && state.exploreGroup
      ? EXPLORE_GROUPS.find((group) => group.id === state.exploreGroup)
      : null;
    // This Home's own items the market did not send join their own kind only.
    const groups = kind
      ? [{
        ...kind,
        listings: marketShelf.filter((listing) => !listing.ownShelf || exploreGroupId(listing) === kind.id),
      }].filter((group) => group.listings.length)
      : groupExploreListings(marketShelf)
        .filter((group) => state.exploreFilter === "all" || group.id === state.exploreFilter);
    if (!groups.length && !filteredLocalShelf.length && !firstListing) {
      els.storeSections.innerHTML = notice + marketNotice() + emptyState(
        "Nothing of that kind",
        "This shelf holds nothing in the kind you picked.",
        icons.media,
      ) + (market && state.catalogNextOffset !== null ? catalogMoreMarkup() : "");
      bindAppActions(els.storeSections);
      if (state.search && rawSource.length) {
        requestListingMetadata(rawSource);
      }
      return;
    }
    // Every Explore view (All and filtered categories, including Documents)
    // uses the same responsive PC2 Feed grid: 3 columns on desktop, 1 column
    // on phones so titles and publisher names stay readable.
    const opened = groups.find((group) => group.id === state.exploreGroup);
    const localSection = exploreLocalSectionMarkup(filteredLocalShelf);
    const unifiedSource = opened
      ? opened.listings
      : state.exploreFilter === "all"
      ? marketShelf
      : groups.flatMap((group) => group.listings);
    const ordered = state.mediaTab === "mine"
      ? purchasesFirst(unifiedSource)
      : purchasesFirst(market ? unifiedSource : sortExploreListings(unifiedSource));
    const showAddTile = state.mediaTab === "mine";
    const shownCards = [...filteredLocalShelf, ...ordered];
    const headMarkup = opened
      ? `<div class="section-head">
          <h2>${escapeHtml(opened.title)} <span class="n">${market && state.catalogTotal !== null ? Math.max(state.catalogTotal, opened.listings.length) : opened.listings.length}</span></h2>
          <button type="button" class="store-see-all" data-action="explore-all">&larr; All items</button>
        </div>`
      : "";
    els.storeSections.innerHTML = `${notice}${marketNotice()}${localSection}
      <section class="section pc2-feed-section">
        ${headMarkup}
        <div class="grid videos pc2-feed-grid">
          ${ordered.map(renderMediaCard).join("")}
          ${showAddTile ? addCardTile(opened ? opened.id : state.exploreFilter === "all" ? "other" : state.exploreFilter) : ""}
        </div>
        ${market ? catalogMoreMarkup() : ""}
      </section>
    `;
    shelfFitDrawn = shelfCapacityKey();
    bindAppActions(els.storeSections);
    requestListingMetadata(state.search ? rawSource : shownCards);
  }

  // The foot of a kind the market holds more of: one button for its next
  // page, busy while that page is read.
  function catalogMoreMarkup() {
    if (state.catalogNextOffset === null) {
      return "";
    }
    const busy = state.catalogLoadingMore;
    return `
      <div class="explore-more-foot">
        <button type="button" class="btn" data-action="explore-load-more"${busy ? ' aria-busy="true" disabled' : ""}>
          ${busy ? "Loading…" : "Load more"}
        </button>
      </div>
    `;
  }

  // The end of a section in My listings: where a new item of that kind comes
  // from. Explore is other people's shelf and offers no such thing -- adding
  // to it means buying, not minting.
  //
  // Making one is Creator's job, not this app's, so the tile launches Creator
  // through Home exactly as any other launch does. It is offered only when
  // Creator is actually installed and launchable -- a tile that opens nothing
  // is worse than a tile that is not there, so when it cannot launch it says
  // what is missing instead.
  function addCardTile(groupId) {
    const noun = {
      videos: "a video",
      musics: "audio",
      documents: "a document",
      images: "an image",
      other: "an item",
    }[groupId] || "an item";
    const creator = state.apps.find((app) => app.id === CREATOR_CAPSULE_ID);
    if (!creator || !creator.launchable || !creator.launchTarget) {
      return `
        <div class="add-tile">
          <span class="plus">${spriteIcon("i-plus", "", "width:20px;height:20px;stroke-width:2")}</span>
          <strong>Add ${escapeHtml(noun)}</strong><span>Creator isn’t installed on this Home.</span>
        </div>
      `;
    }
    return `
      <button class="add-tile" type="button" data-action="open-creator">
        <span class="plus">${spriteIcon("i-plus", "", "width:20px;height:20px;stroke-width:2")}</span>
        <strong>Add ${escapeHtml(noun)}</strong><span>Protect and list a new one in Creator</span>
      </button>
    `;
  }

  // Keep catalog status separate from listings already verified by this Home.
  function marketPendingMarkup(hasLocalListings) {
    if (state.catalogFailed && !state.catalogLoading) {
      return `
        <div class="market-unreachable" role="status">
          ${emptyState(
            "Couldn’t reach the market.",
            "Try again to load the public catalog.",
            icons.media,
          )}
        </div>
        <div class="store-empty-actions">
          <button type="button" class="store-pill" data-action="retry-market">Try again</button>
        </div>
      `;
    }
    const loading = '<p class="sr-only" role="status">Loading the market…</p>';
    if (hasLocalListings) {
      return loading;
    }
    return `
      ${loading}
      <section class="section" aria-hidden="true">
        <div class="grid videos">${skeletonCards("video", EXPLORE_ROW_LIMIT)}</div>
      </section>
    `;
  }

  // A market that needs approval answers with nothing, and Explore keeps
  // this Home's own items -- which look exactly like a market with nothing
  // else in it unless it says so.
  function marketNotice() {
    if (state.mediaTab !== "explore" || !state.catalogLoaded) {
      return "";
    }
    if (state.catalogNeedsApproval) {
      return `
        <section class="store-catalog-approval" aria-labelledby="catalog-approval-title">
          <h2 id="catalog-approval-title" class="store-catalog-approval-title">Allow Elacity Marketplace catalog access</h2>
          <p class="store-catalog-approval-copy">
            To see listings from other Homes, review “Marketplace requests the channel list” in Inbox.
          </p>
          <div class="store-empty-actions">
            <button type="button" class="btn btn-primary" data-action="open-inbox" data-inbox-request="catalog">Open Inbox</button>
            <button type="button" class="store-pill" data-action="retry-market">Check again</button>
          </div>
        </section>
      `;
    }
    return "";
  }

  // A card that is on its way, in the shape the real one will take.
  //
  // The design's own skeleton: the shelf keeps its layout while it fills, so
  // nothing jumps once the items arrive.
  function skeletonCards(shape, count) {
    const frame = shape === "page" ? "height:236px" : "aspect-ratio:16/9";
    return Array.from({ length: count }, () => `
      <div class="card skeleton ${shape === "page" ? "doc" : "video"}" aria-hidden="true">
        <div class="thumb" style="${frame}"></div>
        <div class="card-body" style="gap:8px">
          <div class="bar" style="width:80%"></div>
          <div class="bar" style="width:55%"></div>
        </div>
        <div style="padding:8px 16px 16px"><div class="bar" style="width:40%"></div></div>
      </div>
    `).join("");
  }

  // One section per kind, and a section only when it has something in it. An
  // empty "Musics" heading tells a person nothing except that this app knows
  // the word.
  // How many cards of this shape one row of the shelf holds now, or null
  // while the shelf has no width (not laid out yet).
  function shelfCapacity(shape) {
    const width = els.storeSections.clientWidth || 0;
    if (!width) {
      return null;
    }
    const card = SHELF_CARD_WIDTH[shape] || SHELF_CARD_WIDTH.wide;
    return Math.max(1, Math.floor((width + SHELF_GAP) / (card + SHELF_GAP)));
  }

  // The capacities the shelves on screen were drawn for. A resize that
  // changes neither redraws nothing; one that does redraws the shelves, so a
  // wide window fills its row and a narrow one never wraps to a second.
  function shelfCapacityKey() {
    return `${shelfCapacity("wide")}/${shelfCapacity("page")}`;
  }

  // Calls `refit` at most once a frame, and only when `target`'s width
  // changed. Only a change of width is a resize here: a redraw, or a cover
  // arriving, changes the shelf's height, and answering that would let a
  // shelf redraw itself for as long as it is on screen.
  function watchShelfWidth(target, refit) {
    if (typeof ResizeObserver !== "function") {
      return;
    }
    let refitQueued = false;
    let observedWidth = null;
    new ResizeObserver((entries) => {
      const width = Math.round(entries[entries.length - 1].contentRect.width);
      if (width === observedWidth) {
        return;
      }
      observedWidth = width;
      if (refitQueued) {
        return;
      }
      refitQueued = true;
      requestAnimationFrame(() => {
        refitQueued = false;
        refit();
      });
    }).observe(target);
  }

  function refitShelves() {
    const drawn = els.storeSections.querySelector(".grid.shelf");
    if (drawn && shelfFitDrawn !== shelfCapacityKey()) {
      renderSections();
    }
  }

  function groupExploreListings(listings) {
    return EXPLORE_GROUPS
      .map((group) => ({
        id: group.id,
        title: group.title,
        shape: group.shape,
        limit: group.limit || EXPLORE_ROW_LIMIT,
        listings: listings.filter((listing) => exploreGroupId(listing) === group.id),
      }))
      .filter((group) => group.listings.length > 0);
  }

  // The first section that claims this item's MIME. Order decides: "Other"
  // matches everything and is last, so it only ever gets what nothing else
  // wanted.
  function exploreGroupFor(listing) {
    // The market filed this row under a kind; its card follows that kind
    // rather than a guess from a type the market described another way.
    const filed = listing.shelfKind && EXPLORE_GROUPS.find((group) => group.id === listing.shelfKind);
    if (filed) {
      return filed;
    }
    const mime = String(listing.mimeType || "").trim().toLowerCase().split(";")[0].trim();
    const matched = EXPLORE_GROUPS.find((group) => group.matches(mime));
    if (matched && matched.id !== "other") {
      return matched;
    }
    if (listing.contentKind === "media") {
      return EXPLORE_GROUPS.find((group) => group.id === "videos")
        || EXPLORE_GROUPS[EXPLORE_GROUPS.length - 1];
    }
    return EXPLORE_GROUPS[EXPLORE_GROUPS.length - 1];
  }

  function exploreGroupId(listing) {
    return exploreGroupFor(listing).id;
  }

  // "In your library" is a promise that the Library shows the item, so only
  // a copy this Home holds wears it. A catalog item this person may open
  // without a copy here says so instead.
  function ownedLabel(listing) {
    if (listing.catalogOnly && !localCopyFor(listing)) {
      return "You have access";
    }
    return "In your library";
  }

  function channelNameFor(listing) {
    const direct = String(listing?.channelName || "").trim();
    if (direct) {
      return direct;
    }
    const ledger = String(listing?.ledger || "").trim().toLowerCase();
    if (!ledger) {
      return "";
    }
    const shop = state.shops.find((entry) => String(entry.address || "").toLowerCase() === ledger);
    if (shop?.name) {
      return shop.name;
    }
    const catalogRow = state.catalog.find((entry) => String(entry.ledger || "").toLowerCase() === ledger && entry.channelName);
    return catalogRow ? String(catalogRow.channelName).trim() : "";
  }

  // Keep seller addresses in the offer details.
  function sellerByline(listing) {
    const channel = channelNameFor(listing);
    if (channel) {
      return listing.accessState === "creator" ? `${channel} · by you` : channel;
    }
    if (listing.accessState === "creator") {
      return "by you";
    }
    return "";
  }

  // Channel access is published with both quantity and price set to zero.
  function isChannelAccess(listing) {
    return listing.quantity === "0x0" && listing.price === "0x0";
  }

  function isSoldOut(listing) {
    return listing.quantity === "0x0" && !isChannelAccess(listing);
  }

  // A price, short enough for a card and still exactly itself.
  //
  // The design shows "100K units" and "10¹⁷ units", so long values are
  // shortened -- but only when the short form is EXACT. 100000 is exactly
  // 100K; 123456 is not 123.5K, so it stays 123456. A price a person reads is
  // either the price or it is a lie, and the full value is on the element for
  // anything that needs it.
  function compactUnits(decimal) {
    const digits = String(decimal || "0");
    // A clean power of ten says itself best as one, once it is long enough
    // that a suffix would still leave a wall of zeros.
    if (digits.length > 9 && /^10*$/.test(digits)) {
      return `10${superscript(digits.length - 1)}`;
    }
    for (const [suffix, zeros] of [["T", 12], ["B", 9], ["M", 6], ["K", 3]]) {
      if (digits.length > zeros && /^0+$/.test(digits.slice(-zeros))) {
        const head = digits.slice(0, -zeros);
        // A head longer than this is not shorter than the number it replaced.
        if (head.length <= 4) {
          return `${head}${suffix}`;
        }
      }
    }
    return digits;
  }

  function superscript(value) {
    const glyphs = "⁰¹²³⁴⁵⁶⁷⁸⁹";
    return String(value)
      .replace("-", "⁻")
      .replace(/[0-9]/g, (digit) => glyphs[Number(digit)]);
  }

  // One item, as a card.
  //
  // Six states, and each one says which it is rather than leaving a person to
  // work it out from what is missing: someone else's listing to buy, one this
  // Home listed, one it already holds, one with nothing left to sell, a
  // purchase still running, and a card whose metadata has not arrived yet.
  // One item, as a card.
  //
  // This is `media-studio.html`'s `videoCard` and `docCard`, kept in its own
  // class names and structure so the next change can be diffed against the
  // design instead of translated out of it. What differs is data and actions:
  // the values come from Runtime's listing, and every control carries the
  // `data-action` this app already answers.
  function renderMediaCard(listing) {
    const mediaKind = exploreGroupId(listing);
    const isDoc = exploreGroupFor(listing).shape === "page";
    const mint = escapeAttr(listing.mintId);
    const state = cardStateName(listing);
    const meta = listingMetadata.get(itemKey(listing));
    // The published title, else the name the item was listed under, else
    // its file name: a card is never left with no name at all.
    const fileName = (meta && meta.fileName) || "";
    const title = (meta && meta.title) || listing.displayName || fileName || "Untitled";
    const renderMediaCardByline = (metaHtml) => {
      const rawChannel = String(listing.channelName || "").trim()
        || sellerByline(listing).replace(/^by\s+/i, "");
      const initialSource = /^0x[0-9a-f]/i.test(rawChannel)
        ? (title || "E")
        : (rawChannel || title || "E");
      const initial = escapeHtml(initialSource.trim().charAt(0).toUpperCase() || "E");
      return `
        <div class="card-byline">
          <span class="card-avatar" aria-hidden="true">${initial}</span>
          <div class="card-title-group">
            <h3 class="card-title" title="${escapeAttr(title)}">${escapeHtml(title)}</h3>
            <div class="card-meta" title="${escapeAttr(listing.channelName || listing.displayName || "")}">${metaHtml}</div>
          </div>
        </div>
        <div class="card-progress">${buyStateNoteMarkup(listing)}</div>`;
    };
    const cover = meta && meta.coverCid ? escapeAttr(meta.coverCid) : "";
    // The type the item's own document names, when the market gave only a
    // kind (or nothing) for it.
    const marketType = String(listing.mimeType || "");
    const generic = !marketType || marketType.endsWith("/*") || marketType === "application/octet-stream";
    const typed = meta && meta.mimeType && generic ? { ...listing, mimeType: meta.mimeType } : listing;
    const badge = formatBadge(typed, fileName);
    const original = !listing.catalogOnly && !listing.catalogStock && listing.quantity !== "0x0";
    const stock = isChannelAccess(listing) ? "Channel access"
      : `${escapeHtml(uint256Decimal(listing.quantity))} ${original ? "originally listed" : "available"}`;
    const thumb = cover
      ? `<img class="app-icon-img" data-content-cid="${cover}" alt="" data-cover="pending">`
      : "";
    const fallback = isDoc
      ? `<div class="page-fallback app-icon-glyph"${cover ? " hidden" : ""}><b>${escapeHtml(title)}</b><i></i><i></i><i></i><i></i></div>`
      : `<div class="video-fallback app-icon-glyph"${cover ? " hidden" : ""}>${spriteIcon(KIND_PLACEHOLDER_ICON[mediaKind] || "i-box")}</div>`;
    // An image is looked at, not played, so the control over it says so.
    const previewIcon = mediaKind === "images" ? "i-eye" : "i-play";
    // Only a mint this Home holds opens here; a bought market item without
    // one has nothing for the play control to open.
    const play = (state === "owned" || state === "mine") && !listing.catalogOnly
      ? `<button class="play" type="button" data-action="open-media" data-mint="${mint}" aria-label="Open ${escapeAttr(title)}">${spriteIcon(previewIcon, "fill", "width:22px;height:22px")}</button>`
      : "";
    return `
    <article class="card ${isDoc ? "doc" : "video"} store-row-media pc2-card" data-mint="${mint}" data-id="${escapeAttr(itemKey(listing))}" data-state="${escapeAttr(state)}" data-media-kind="${escapeAttr(mediaKind)}">
      <div class="thumb app-icon-raster${cover ? " thumb-pending" : ""}">
        ${thumb}
        ${fallback}
        <span class="tag left">${escapeHtml(badge)}</span>
        ${statusTag(state, listing)}
        ${play}
        ${meta?.preview ? previewButton(listing.metadataCid, title, meta.preview) : ""}
      </div>
      <div class="card-body">
        ${renderMediaCardByline(escapeHtml(mediaCardSubtitle(listing, title)))}
      </div>
      <div class="card-foot">
        <div>${priceBlock(listing, state)}${state === "owned" ? "" : `<div class="stock">${stock}</div>`}</div>
        <div class="card-actions">${cardActions(listing, state, "", true)}</div>
      </div>
    </article>`;
  }

  // The line under the title, which must never repeat it.
  //
  // For an item this Home holds, that line is the file name in mono: it says
  // WHICH copy you are looking at, since two mints of one title are one title
  // and two files, and it differs from the title because the title comes from
  // the published document.
  //
  // The footer already shows the number of copies available.
  function mediaCardSubtitle(listing, title) {
    const fileName = listing.displayName;
    if (fileName && fileName !== title) {
      return listing.codecs ? `${fileName} · ${listing.codecs}` : fileName;
    }
    const seller = sellerByline(listing);
    if (cardStateName(listing) === "owned") {
      return seller || ownedLabel(listing);
    }
    if (seller) {
      return seller;
    }
    return isChannelAccess(listing) ? "Channel access" : "";
  }

  // The design's four card states, named from what Runtime says. A catalog
  // item this person may open looks owned, from the catalog's answer.
  function cardStateName(listing) {
    if (listing.catalogOnly && catalogCardAction(listing) === "open") {
      return "owned";
    }
    if (listing.accessState === "purchased") {
      return "owned";
    }
    if (listing.accessState === "creator") {
      return "mine";
    }
    if (listing.price === "" || listing.accessState === "price_unavailable") {
      return "unavailable";
    }
    if (!listing.catalogOnly && listing.cardAction === "open") return "default";
    return isSoldOut(listing) ? "soldout" : "default";
  }

  function statusTag(state, listing) {
    if (state === "mine") {
      return `<span class="tag right mine">Listed by you</span>`;
    }
    if (state === "owned") {
      return `<span class="tag right owned">${escapeHtml(ownedLabel(listing))}</span>`;
    }
    if (state === "soldout") {
      return `<span class="tag right sold">Sold out</span>`;
    }
    if (listing?.playbackCompatibility === "incompatible_lit") {
      return `<span class="tag right sold">Lit · not playable</span>`;
    }
    if (listing?.playbackCompatibility === "incompatible") {
      return `<span class="tag right sold">Not playable here</span>`;
    }
    if (listing?.playbackCompatibility === "elastos_legacy") {
      return `<span class="tag right">Legacy format</span>`;
    }
    return "";
  }

  function priceBlock(listing, state) {
    if (state === "owned") {
      return `<div class="price owned">✓ ${escapeHtml(ownedLabel(listing))}</div>`;
    }
    if (listing.price === "" || listing.accessState === "price_unavailable") {
      return '<div class="price sold">Price unavailable</div>';
    }
    if (isChannelAccess(listing)) {
      return '<div class="price">Free</div>';
    }
    const money = formatMoney(listing);
    return `<div class="price${state === "soldout" ? " sold" : ""}" title="${escapeAttr(money.title)}">${escapeHtml(money.value)}${money.unit ? ` <small>${escapeHtml(money.unit)}</small>` : ""}</div>`;
  }

  // A price a person can read.
  //
  // The listing carries a uint256 and the address it is priced in; this Home
  // says how many decimals that address has and what it is called. The
  // scaling is integer arithmetic on the digits -- a price is never put
  // through a float, which is why this shifts a decimal point by hand rather
  // than dividing.
  //
  // A token this Home does not know is shown in base units, and its address
  // is named in the title. That is useless to read and honest, which is the
  // right way round: inventing decimals would turn an unknown price into a
  // confident wrong one. The native token (the zero address) is the one
  // exception, because its decimals are the chain's, not a contract's.
  function formatMoney(listing) {
    if (listing.price === "") {
      return { value: "Price unavailable", unit: "", title: "" };
    }
    const full = uint256Decimal(listing.price);
    const payToken = String(listing.payToken || "").toLowerCase();
    // The zero address is the chain's native token: 18 decimals whether or
    // not this Home's table lists it, named by the table when it does.
    const nativeSymbol = listing.chainNamespace === "eip155:20" ? "ELA" : "ETH";
    const token = payTokens.get(payToken)
      || (payToken === NATIVE_PAY_TOKEN ? { symbol: nativeSymbol, decimals: 18 } : null);
    if (!token) {
      return { value: compactUnits(full), unit: "units", title: `${full} base units of ${payToken}` };
    }
    const exact = trimZeros(shiftDecimal(full, token.decimals));
    const shown = readableAmount(exact);
    // Always show the explicit payment token beside the amount so buyers
    // never mistake USDC, USDT, ETH or WETH for fiat currency.
    return { value: shown, unit: token.symbol, title: `${exact} ${token.symbol}` };
  }

  // The pay token's symbol, when this Home's table names it.
  function payTokenSymbol(payToken) {
    return payTokens.get(String(payToken || "").toLowerCase())?.symbol || "";
  }

  // `digits` divided by 10^decimals, exactly, as a decimal string. No
  // division and no Number: the point is moved through the digit string.
  function shiftDecimal(digits, decimals) {
    const value = String(digits || "0");
    if (decimals <= 0) {
      return value;
    }
    if (value.length <= decimals) {
      return `0.${value.padStart(decimals, "0")}`;
    }
    return `${value.slice(0, value.length - decimals)}.${value.slice(value.length - decimals)}`;
  }

  // An amount a card can hold, written the way token prices are written.
  //
  // A token with eighteen decimals makes very small prices very long:
  // 0.0000000000001 ETH is thirteen leading zeros, unreadable and wider than
  // the card. The run of zeros is counted instead of printed -- 0.0₁₃1 --
  // which is what Uniswap, DexScreener and CoinGecko all do, so a person who
  // has seen a token price before already reads it.
  //
  // Nothing is rounded and nothing is dropped: the subscript is a count, not
  // an approximation, and the exact amount stays on the element as well.
  function readableAmount(exact) {
    const value = String(exact || "0");
    if (!value.startsWith("0.")) {
      return value;
    }
    const fraction = value.slice(2);
    const leadingZeros = fraction.length - fraction.replace(/^0+/, "").length;
    // Two zeros are shorter written out than counted.
    if (leadingZeros < 3) {
      return value;
    }
    return `0.0${subscript(leadingZeros)}${fraction.replace(/^0+/, "")}`;
  }

  function subscript(value) {
    const glyphs = "₀₁₂₃₄₅₆₇₈₉";
    return String(value).replace(/[0-9]/g, (digit) => glyphs[Number(digit)]);
  }

  // Trailing zeros after a decimal point say nothing. A whole number keeps no
  // point at all.
  function trimZeros(value) {
    if (!value.includes(".")) {
      return value;
    }
    return value.replace(/0+$/, "").replace(/\.$/, "");
  }

  // The last copy can sell while its purchase is still settling. Keep the
  // controls for that purchase. A decline supersedes an older shelf read.
  function cardActions(listing, state, size = "", overflow = false) {
    // A sold-out card can still open Details to check for new offers.
    if (listing.catalogOnly) {
      const soldOut = state === "soldout";
      return `${catalogCardMenu(listing, size, soldOut)}${catalogActionButton(listing, size, soldOut)}`;
    }
    if (purchaseUnderWay(listing)) return mediaActionButton(listing, size);
    if (state === "soldout") {
      return catalogActionButton(listing, size, true);
    }
    // Share and Download both answer to a mint this Home holds.
    const secondary = state === "mine" || state === "owned"
      ? cardSecondaryActions(listing, state, size, overflow)
      : "";
    return `${secondary}${mediaActionButton(listing, size)}`;
  }

  // The same two things either way: the link a creator passes on, and the
  // rebuild anyone holding a copy may ask for.
  //
  // A document card has less room beside a taller page, so the design folds
  // them behind one control there and shows them plainly on a video. The
  // actions are identical; only how many buttons they occupy differs.
  function cardSecondaryActions(listing, state, size, overflow) {
    const mint = escapeAttr(listing.mintId);
    const downloading = pendingDownloads.has(listing.mintId);
    const share = state === "mine";
    const canList = state === "owned" && Boolean(listing.ledger && listing.tokenId);
    const listAttrs = canList
      ? `data-ledger="${escapeAttr(listing.ledger)}" data-token="${escapeAttr(listing.tokenId)}"`
      : "";
    const buying = canList && catalogListingLoading.has(catalogLedgerKey(listing));
    if (!overflow) {
      return `${share
        ? `<button class="btn btn-icon ${size}" type="button" data-action="share-listing" data-mint="${mint}" aria-label="Share listing">${spriteIcon("i-share", "", "width:17px;height:17px")}</button>`
        : ""}
        <button class="btn btn-icon ${size}" type="button" data-action="download-copy" data-mint="${mint}" aria-label="Download"${downloading ? " disabled aria-busy=\"true\"" : ""}>${spriteIcon("i-download", "", "width:17px;height:17px")}</button>${canList
        ? `<button class="btn btn-icon ${size}" type="button" data-action="list-catalog-item" ${listAttrs} aria-label="List for resale"${buying ? " disabled aria-busy=\"true\"" : ""}>${spriteIcon("i-plus", "", "width:17px;height:17px")}</button>`
        : ""}`;
    }
    const target = `data-mint="${mint}"`;
    return cardMenuMarkup([
      ...(share ? [{ action: "share-listing", label: "Share", icon: "i-share", attrs: target }] : []),
      { action: "download-copy", label: "Download", icon: "i-download", attrs: target, busy: downloading },
      ...(canList ? [{ action: "list-catalog-item", label: "List", icon: "i-plus", attrs: listAttrs, busy: buying }] : []),
    ], { trigger: target, size });
  }

  // A catalog card's "More actions": what this person may do besides its
  // main control. Left out when there is nothing to offer.
  function catalogCardMenu(listing, size, soldOut) {
    const override = cardOverrides.get(listing);
    const item = `data-ledger="${escapeAttr(listing.ledger)}" data-token="${escapeAttr(listing.tokenId)}"`;
    const actions = catalogSecondaryActions({
      soldOut,
      action: effectiveCardAction(listing, override),
      override,
      compatibility: listing.playbackCompatibility,
      hasLocalCopy: Boolean(localCopyFor(listing)),
      downloading: pendingMarketDownloads.has(catalogLedgerKey(listing)),
      buying: catalogListingLoading.has(catalogLedgerKey(listing)),
    }).map((entry) => ({ ...entry, attrs: item }));
    return cardMenuMarkup(actions, { trigger: `data-catalog-key="${escapeAttr(catalogLedgerKey(listing))}"`, size });
  }

  // An icon from the design's own sprite, drawn the way the design draws it.
  function spriteIcon(id, extraClass = "", style = "") {
    return `<svg class="icon ${extraClass}"${style ? ` style="${escapeAttr(style)}"` : ""} aria-hidden="true"><use href="#${escapeAttr(id)}"/></svg>`;
  }

  // A pasted link can open the offer sheet before the shelf has read the
  // item. Both views share the same immutable folder's presentation facts.
  function readListingMetadata(cid) {
    if (previewMetadata.get(cid)) return Promise.resolve(previewMetadata.get(cid));
    if (!pendingMetadataReads.has(cid)) {
      pendingMetadataReads.set(cid, contentReader.json(cid, "metadata.json").then((document) => {
        const description = typeof document?.description === "string"
          ? document.description.trim().slice(0, 320)
          : "";
        const meta = document
          ? { ...metadataFacts(document), preview: publicPreview(document), ...(description ? { description } : {}) }
          : null;
        previewMetadata.set(cid, meta);
        pendingMetadataReads.delete(cid);
        return meta;
      }));
    }
    return pendingMetadataReads.get(cid);
  }

  function previewButton(cid, title, preview) {
    return `<button type="button" class="listing-preview-button" data-action="play-preview"
      data-preview-cid="${escapeAttr(cid)}" data-preview-type="${preview.type}" data-preview-duration="${preview.seconds}"
      data-preview-title="${escapeAttr(title)}" aria-haspopup="dialog"
      aria-label="Preview ${escapeAttr(title)} for ${preview.seconds} seconds">
      ${spriteIcon("i-play", "fill")}Preview · ${preview.seconds}s</button>`;
  }

  async function showOfferPreview(listing) {
    const slot = els.detailContent.querySelector("[data-offer-preview]");
    if (!slot) return;
    const playing = inlinePreview.reattachStage(slot, marketItemKey(listing.item));
    if (playing) els.detailContent.querySelector(".listing-header > .app-icon")?.remove();
    const uri = listing.asset.uri;
    const cid = uri.startsWith("elastos://")
      ? cidOrEmpty(uri.slice("elastos://".length))
      : cidOrEmpty(listing.metadataCid || "");
    const meta = cid ? await readListingMetadata(cid) : null;
    if (!slot.isConnected || currentOfferListing !== listing) return;
    const preview = meta?.preview || null;
    const coverCid = meta?.coverCid || listing.asset.coverCid || "";
    const description = meta?.description || "";
    if (!preview && !coverCid && !description) return;
    const title = listing.asset.title || meta?.title || "Protected item";
    const stageHtml = (coverCid || preview) ? `
      <div class="offer-preview-stage app-icon-raster${coverCid ? " thumb-pending" : ""}">
        ${coverCid ? `<img class="app-icon-img" data-content-cid="${escapeAttr(coverCid)}" alt="${escapeAttr(title)}" data-cover="pending" draggable="false">` : ""}
        <div class="video-fallback app-icon-glyph"${coverCid ? " hidden" : ""}>${spriteIcon(preview?.type === "audio" ? "i-music" : "i-play")}</div>
        ${preview ? previewButton(cid, title, preview) : ""}
      </div>
    ` : "";
    const caption = els.detailContent.querySelector("[data-offer-description]");
    if (caption && description && listing.accessState !== "purchased") {
      caption.textContent = description;
      caption.hidden = false;
    }
    if (playing || !stageHtml) return;
    els.detailContent.querySelector(".listing-header > .app-icon")?.remove();
    slot.innerHTML = `<div class="offer-preview-hero">${stageHtml}</div>`;
    slot.hidden = false;
    bindAppActions(slot);
    if (preview && pendingAutoplayPreviewKey && pendingAutoplayPreviewKey === catalogLedgerKey(listing.item)) {
      pendingAutoplayPreviewKey = "";
      const previewBtn = slot.querySelector('[data-action="play-preview"]');
      const stage = slot.querySelector(".offer-preview-stage");
      if (previewBtn && stage) {
        void inlinePreview.play(previewBtn, stage, marketItemKey(listing.item));
      }
    }
  }

  // Reads each item's published metadata document from this Home's own node,
  // once, and redraws when they arrive.
  //
  // Asked for after the shelf has rendered rather than before: a person should
  // see their items immediately with the file names Runtime already sent, and
  // gain the titles and covers a moment later. A document that never arrives
  // costs a cover, never a row.
  function scheduleMetadataRender() {
    if (metadataRenderScheduled) {
      return;
    }
    metadataRenderScheduled = true;
    queueMicrotask(() => {
      metadataRenderScheduled = false;
      render();
    });
  }

  async function requestListingMetadata(listings) {
    const pending = listings.filter((listing) =>
      listing.metadataCid && itemKey(listing) && !listingMetadataAsked.has(itemKey(listing)));
    if (!pending.length) {
      return;
    }
    for (const listing of pending) {
      listingMetadataAsked.add(itemKey(listing));
    }
    await Promise.all(pending.map(async (listing) => {
      // A document this Home cannot read is a cover it does not show.
      const key = itemKey(listing);
      const meta = await readListingMetadata(listing.metadataCid);
      if (meta && key && (meta.title || meta.coverCid || meta.fileName || meta.mimeType || meta.preview)) {
        listingMetadata.set(key, { key, ...meta });
        scheduleMetadataRender();
      }
    }));
  }

  // The facts this shelf takes from a published metadata document, each
  // bounded and screened. Everything else in that document is ignored here:
  // what an item costs and who may open it are Runtime's answers.
  function metadataFacts(document) {
    const source = document && typeof document === "object" ? document : {};
    const name = typeof source.name === "string" ? source.name.trim() : "";
    // `ipfs://<cid>` is what this Home writes for a cover it published. A
    // document naming anything else -- an http URL, a path, a data URI -- gets
    // no cover rather than a fetch this app was told to make.
    const image = typeof source.image === "string" ? source.image.trim() : "";
    const coverCid = image.startsWith("ipfs://") ? cidOrEmpty(image.slice("ipfs://".length)) : "";
    // The file's own name and type, as the publisher wrote them, for the
    // card's badge and a title of last resort. Only the last path part of a
    // name is kept, and a type that is not a MIME type is dropped.
    const media = source.media && typeof source.media === "object" ? source.media : {};
    const properties = source.properties && typeof source.properties === "object" ? source.properties : {};
    const asset = source.asset && typeof source.asset === "object" ? source.asset : {};
    const originalName = typeof media.originalName === "string" ? media.originalName.trim() : "";
    const fileName = originalName.split(/[\\/]/).pop().slice(0, MAX_LISTING_TITLE_CHARS);
    const mimeType = [media.contentType, media.mimeType, asset.mimeType, properties.mimeType]
      .map((value) => (typeof value === "string" ? value.trim().toLowerCase() : ""))
      .find((value) => /^[a-z0-9][a-z0-9.+-]{0,62}\/[a-z0-9][a-z0-9.+-]{0,126}$/.test(value)) || "";
    return {
      title: name.slice(0, MAX_LISTING_TITLE_CHARS),
      coverCid,
      fileName,
      mimeType,
    };
  }

  // Two facts belong above the shelf, and only when they are true: Runtime
  // sent more items than it will list, and this app refused a row it could not
  // read. A refused row is the app's own limitation, so it says so plainly
  // rather than describing the item.
  function shelfNotice() {
    const notes = [];
    if (state.mediaTruncated) {
      notes.push(`Showing the first ${MAX_RUNTIME_CUSTODY_LISTINGS} items.`);
    }
    if (state.mediaRejected > 0) {
      notes.push(state.mediaRejected === 1
        ? "One item could not be read and is hidden."
        : `${state.mediaRejected} items could not be read and are hidden.`);
    }
    return notes.length ? `<p class="store-inline-note">${escapeHtml(notes.join(" "))}</p>` : "";
  }

  // Explore is the market: everything the index knows, with this Home's own
  // items among them rather than instead of them. My listings is this Home's
  // own, from its own records, and never asks the index anything.
  function exploreSourceItems() {
    if (state.mediaTab === "mine") {
      return state.mediaListings.filter((listing) => listing.accessState === "creator");
    }
    if (!catalogShelf()) {
      return state.mediaListings;
    }
    // Explore is the market's rows, in the market's order (#781): what
    // GraphQL returns is what is shown. An asset this Home holds a listing
    // for keeps its mint, viewer and purchase progress. The package names
    // the original quantity. The catalog reports remaining seller stock.
    const listingByItem = new Map(state.mediaListings
      .filter((listing) => listing.ledger)
      .map((listing) => [cardIdentityKey(listing), listing]));
    const shownFromListing = new Set();
    const shelf = state.catalog.map((row) => {
      const listing = listingByItem.get(cardIdentityKey(row));
      if (!listing) {
        return row;
      }
      shownFromListing.add(listing);
      const cardAction = listing.accessState === "available" ? catalogCardAction(row) : row.cardAction;
      const creator = listing.accessState === "creator";
      const offer = row.offers?.find((entry) => entry.seller === listing.sellerAddress)
        ?? (row.sellerAddress === listing.sellerAddress ? row : null);
      const sameTerms = offer && offer.price === listing.price && offer.payToken === listing.payToken;
      // The creator may have changed the price or currency since publication.
      // Without a current offer from this seller, show the original package.
      const currentTerms = creator
        ? (offer?.quantity && offer.quantity !== "0x0" && offer.price && offer.payToken ? offer : listing)
        : (sameTerms ? offer : null);
      // A different seller or price needs its own offer sheet. Never put
      // those terms on the mint-based confirmation or replace a running buy.
      if (!sameTerms && listing.accessState === "available" && cardAction !== "open"
        && row.quantity !== "0x0" && !purchaseUnderWay(listing)) return row;
      const localMime = String(listing.mimeType || "").trim().toLowerCase();
      const rowMime = String(row.mimeType || "").trim().toLowerCase();
      const mimeType = (!localMime || localMime === "application/octet-stream")
        && rowMime && rowMime !== "application/octet-stream"
        ? row.mimeType
        : listing.mimeType;
      const publishedAt = (listing.publishedAt === null || listing.publishedAt === 0) && row.publishedAt > 0
        ? row.publishedAt
        : listing.publishedAt;
      return {
        ...listing,
        quantity: currentTerms?.quantity ?? "0x0",
        price: currentTerms?.price ?? listing.price,
        payToken: currentTerms?.payToken ?? listing.payToken,
        catalogStock: currentTerms !== listing,
        publishedAt,
        mimeType,
        views: listing.views || row.views || 0,
        cardAction,
        shelfKind: row.shelfKind,
      };
    });
    // What this Home holds that the market's page does not -- an item added
    // by link, one this Home listed, or one the index has not reached --
    // stays in sight after the market's rows, never mixed into their order.
    const own = state.mediaListings
      .filter((listing) => !shownFromListing.has(listing))
      .map((listing) => ({ ...listing, ownShelf: true }));
    return shelf.concat(own);
  }

  function filteredMediaListings(source = exploreSourceItems()) {
    return source.filter((listing) => {
      if (!state.search) {
        return true;
      }
      // What a person can see is what they can search for. The price is
      // matched as it is shown as well as in full, so typing what is on the
      // card finds the card.
      const money = formatMoney(listing);
      const meta = typeof listingMetadata !== "undefined" && typeof itemKey === "function"
        ? listingMetadata.get(itemKey(listing))
        : null;
      const metaTitle = meta?.title || "";
      const metaFileName = meta?.fileName || "";
      const haystack = [
        listing.displayName,
        metaTitle,
        metaFileName,
        listing.channelName || "",
        listing.mimeType,
        listing.codecs || "",
        `quantity ${uint256Decimal(listing.quantity)}`,
        cardStateName(listing) === "owned" ? ownedLabel(listing) : money.value,
        money.title && `price ${money.value} ${money.title}`,
        listing.payToken,
        listing.accessState || "",
      ].join(" ").toLowerCase();
      return haystack.includes(state.search);
    });
  }

  function renderSection(title, apps, { seeAllDestination, showHeading = true } = {}) {
    const seeAll = seeAllDestination && apps.length
      ? `<button type="button" class="store-see-all" data-action="see-all" data-destination="${escapeAttr(seeAllDestination)}">See All</button>`
      : "";
    return `
      <section class="store-section">
        ${showHeading ? `<div class="store-section-head">
          <h2 class="store-section-title">${escapeHtml(title)}</h2>
          ${seeAll}
        </div>` : ""}
        <div class="store-row-grid">
          ${apps.map(renderAppRow).join("")}
        </div>
      </section>
    `;
  }

  function updateInstalledBadge() {
    const count = state.apps.filter((app) => app.installed).length;
    els.installedBadge.textContent = String(count);
    els.installedBadge.classList.toggle("hidden", count === 0);
  }

  function renderAppRow(app) {
    return `
      <article class="store-row" data-action="${app.modelCid ? "model-detail" : "detail"}" data-app="${escapeAttr(app.id)}" tabindex="0">
        ${appIconHtml(app, "store-row-icon")}
        <div class="store-row-text">
          <div class="store-row-title">${escapeHtml(app.name)}</div>
          ${rowSubtitle(app) ? `<div class="store-row-sub">${escapeHtml(rowSubtitle(app))}</div>` : ""}
        </div>
        ${actionButton(app)}
      </article>
    `;
  }

  // A purchase this person started and has not finished: the card says so
  // in its buy note. A purchase they declined is over.
  function purchaseUnderWay(listing) {
    if (listing.accessState !== "available") {
      return false;
    }
    const buyState = pendingMediaBuys.get(listing.mintId);
    return buyState ? buyState.kind !== "declined" : Boolean(listing.purchaseInFlight);
  }

  // A row leads with the purchases under way, so one never waits behind See
  // all; the rest keep the market's order.
  function purchasesFirst(listings) {
    return [...listings.filter(purchaseUnderWay), ...listings.filter((listing) => !purchaseUnderWay(listing))];
  }

  function buyStateNoteMarkup(listing) {
    if (listing.accessState !== "available") return "";
    const buyState = pendingMediaBuys.get(listing.mintId);
    const note = buyState
      ? buyStateNote(buyState)
      : (listing.purchaseInFlight
        ? "A purchase of this is already under way."
        : "");
    return note ? `<span class="store-row-fact store-row-buy-note">${escapeHtml(note)}</span>` : "";
  }

  function mediaSubtitle(listing) {
    return listing.codecs
      ? `${listing.mimeType} • ${listing.codecs}`
      : listing.mimeType;
  }

  function mediaActionButton(listing, size = "") {
    // A catalog item has no mint to buy or resume against: it reaches a
    // purchase through the market path, one offer sheet at a time.
    if (listing.catalogOnly) {
      return catalogActionButton(listing, size);
    }
    const mint = escapeAttr(listing.mintId);
    const buyState = listing.accessState === "available" ? pendingMediaBuys.get(listing.mintId) : null;
    // A purchase Runtime is still holding, from a visit this page does not
    // remember. Pressing Continue resumes that attempt rather than starting a
    // second one, and the terms it was started on are already fixed by the
    // record, so it does not ask for them again.
    if (!buyState && listing.accessState === "available" && listing.purchaseInFlight) {
      return `<button class="btn btn-primary ${size}" type="button" data-action="resume-buy" data-mint="${mint}">Continue</button>`;
    }
    if (buyState && !(buyState.kind === "declined" && listing.cardAction === "open")) {
      if (buyState.kind === "declined") {
        return `<button class="btn btn-primary ${size}" type="button" data-action="buy-media" data-mint="${mint}">Buy again</button>`;
      }
      // A wallet request can outlast polling. Keep both actions available.
      const checkAgain = buyState.paused
        ? `<button class="btn btn-primary ${size}" type="button" data-action="resume-buy" data-mint="${mint}">Check status</button>`
        : "";
      if (buyState.awaitsPerson) {
        return `<button class="btn btn-primary ${size}" type="button" data-action="open-wallet" data-mint="${mint}">Approve in wallet</button>${checkAgain}`;
      }
      if (buyState.feeReplacementEffectId) {
        return `${checkAgain}<button class="btn btn-ghost ${size}" type="button" data-action="replace-buy-hash" data-mint="${mint}">Replacement hash</button>`;
      }
      if (checkAgain) return checkAgain;
      return `<button class="btn btn-ghost ${size}" type="button" data-action="buy-media" data-mint="${mint}" disabled aria-busy="true">${escapeHtml(buyStateLabel(buyState))}</button>`;
    }
    // The one control that acts on the item itself. What surrounds it -- the
    // creator's link, the rebuild of a copy already owned -- is added by
    // `cardActions`, so this stays the answer to one question: what does
    // pressing the main button do for whoever is looking?
    // A listing this Home holds and this person has not bought may still be
    // open to them on the chain (a channel subscription): the catalog row
    // for the same item says so, and the card opens through its own mint,
    // whose viewer checks access when it opens.
    if (listing.accessState === "available" && listing.cardAction === "open") {
      return `<button class="btn btn-primary ${size}" type="button" data-action="open-media" data-mint="${mint}">Open</button>`;
    }
    // What the button does, said plainly. The design calls it "Get"; this
    // says "Buy", because it spends money and the word should say so.
    const action = listing.accessState === "available" ? "buy-media" : "open-media";
    const label = listing.accessState === "available" ? "Buy" : "Open";
    return `<button class="btn btn-primary ${size}" type="button" data-action="${escapeAttr(action)}" data-mint="${mint}">${label}</button>`;
  }

  // A catalog item's main control: the chain's own key, never a mint, and
  // never an account. Its state is the catalog's answer, unless a click on
  // this card learned otherwise; every check runs after the click.
  function catalogActionButton(listing, size, soldOut = false) {
    const key = catalogLedgerKey(listing);
    const override = cardOverrides.get(listing);
    return catalogCardControl(listing, {
      soldOut,
      size,
      override,
      action: effectiveCardAction(listing, override),
      downloading: pendingMarketDownloads.has(key),
      busy: catalogListingLoading.has(key),
    });
  }

  // Open or Buy for a catalog card, as it shows now.
  function catalogCardAction(listing) {
    return effectiveCardAction(listing, cardOverrides.get(listing));
  }

  // A click learned something about this item: its card shows it from now
  // on. A catalog row the index named without a chain is the same card.
  function setCardOverride(item, value) {
    cardOverrides.set(item, value);
    for (const row of state.catalog) {
      if (!row.chainNamespace && catalogLedgerKey(row) === catalogLedgerKey(item)) {
        cardOverrides.set(row, value);
      }
    }
  }

  // Runtime answered that this Home cannot reach the item's pool
  // (`custody_elsewhere`): the listing on screen says so from now on, and so
  // does its card.
  function markListingCustodyUnresolved(listing) {
    listing.custodyRoute = "unresolved";
    if (currentOfferListing && marketItemKey(currentOfferListing.item) === marketItemKey(listing.item)) {
      currentOfferListing.custodyRoute = "unresolved";
    }
    setCardOverride(listing.item, "custody_elsewhere");
  }

  // A press Runtime answered `pending_finality`: the person reads why, and
  // how long it usually takes. The next click asks again.
  function notePendingFinality(error) {
    if (!error || error.code !== PENDING_FINALITY_CODE) {
      return false;
    }
    showToast(error.message);
    return true;
  }

  // `<ledger>|<token_id>`, lowercase, the same identity for a catalog row and
  // for the `item` of a `ListingObject` this page fetched for it -- the only
  // two shapes this key is ever built from.
  function catalogLedgerKey(item) {
    const ledger = String((item && (item.ledger ?? "")) || "").toLowerCase();
    const tokenId = String((item && (item.tokenId ?? item.token_id ?? "")) || "").toLowerCase();
    return `${ledger}|${tokenId}`;
  }

  // What the row says while a purchase settles. Each stage is a different fact
  // about who is waiting for what, and none of them is a failure.
  function buyStateLabel(buyState) {
    if (buyState.checking) return "Checking status…";
    const labels = {
      allowance_approval: "Allowing payment...",
      purchase_approval: "Approving...",
      chain_settlement: "Confirming...",
      access_evidence: "Almost yours...",
      declined: "Declined",
    };
    return labels[buyState.stage] || "Buying...";
  }

  function buyStateNote(buyState) {
    if (buyState.confirmed) return "Purchase confirmed. Check status to refresh access.";
    if (buyState.checkOnly) {
      return "Check payment status before trying again.";
    }
    if (buyState.uncertain) {
      return "Connection lost while checking this purchase. Check status before trying again.";
    }
    if (buyState.kind === "declined") {
      return "You declined this in your wallet.";
    }
    if (buyState.awaitsPerson) {
      if (buyState.stage === "allowance_approval") {
        return buyState.connectorId
          ? `Step 1 of 2: Allow payment in ${buyState.connectorId}.`
          : "Step 1 of 2: Approve spending allowance in Inbox or Wallet.";
      }
      return buyState.connectorId
        ? `Approve this purchase in ${buyState.connectorId}.`
        : "Approve this purchase in Inbox or Wallet.";
    }
    if (buyState.stage === "external_wallet_result") {
      return "Check your external wallet for the result. Runtime keeps this purchase open.";
    }
    if (buyState.stage === "chain_settlement") {
      return "The network is confirming your purchase.";
    }
    if (buyState.stage === "access_evidence") {
      return "Confirming the copy is yours.";
    }
    return "";
  }

  function availabilitySummary(availability, { detailed = false } = {}) {
    if (availability.kind === "verified_fetch") {
      return "Manifest checked";
    }
    if (!detailed) {
      return "Hosting pool availability checked";
    }
    return `${availability.observedReplicas}/${availability.requiredReplicas} custody Homes checked`;
  }

  function abbreviateAddress(value) {
    if (value.length <= 14) {
      return value;
    }
    return `${value.slice(0, 8)}...${value.slice(-6)}`;
  }

  function actionButton(app) {
    if (!app.launchable) {
      return "";
    }
    return `<button class="store-pill" type="button" data-action="open" data-app="${escapeAttr(app.id)}">Open</button>`;
  }

  function appIconHtml(app, extraClass = "") {
    const glyph = icons[app.icon] || icons.package;
    if (!app.iconRoute) {
      return `<span class="app-icon ${escapeAttr(app.gradient)} ${escapeAttr(extraClass)}">${glyph}</span>`;
    }
    return `<span class="app-icon app-icon-raster ${escapeAttr(extraClass)}"><img class="app-icon-img" src="${escapeAttr(app.iconRoute)}" alt="" draggable="false"><span class="app-icon-glyph" hidden>${glyph}</span></span>`;
  }

  function badgesHtml(app) {
    return app.badges.map((badge) => {
      const tip = badgeTooltip(badge);
      return `<span class="badge ${escapeAttr(badge)}"${tip ? ` title="${escapeAttr(tip)}"` : ""}>${escapeHtml(badgeLabel(badge))}</span>`;
    }).join("");
  }

  function badgeTooltip(badge) {
    const tips = {
      wallet: "Supports payments",
      ddrm: "Uses protected content",
      installed: "Installed on this Home",
    };
    return tips[badge] || "";
  }

  function renderDetail({ icon, title, developer, developerTitle = "", version = "", badges, body, footerNote = "", actions = "" }) {
    detailModels?.destroy();
    detailModels = null;
    detailPreviousFocus = document.activeElement;
    detailReturnTarget = captureDetailReturnTarget(detailPreviousFocus);
    els.detailContent.innerHTML = `
      <header class="modal-header">
        ${icon}
        <div class="modal-title-section">
          <div class="modal-title">${escapeHtml(title)}</div>
          ${developer ? `<div class="modal-developer"${developerTitle ? ` title="${escapeAttr(developerTitle)}"` : ""}>${escapeHtml(developer)}</div>` : ""}
          ${version ? `<div class="modal-version">Version ${escapeHtml(version)}</div>` : ""}
          <div class="modal-badges">${badges}</div>
        </div>
        <button class="modal-close" type="button" data-action="close-detail" aria-label="Close">${icons.close}</button>
      </header>
      <div class="modal-body">${body}</div>
      <footer class="modal-footer">
        ${footerNote ? `<div class="modal-footer-price"><span class="trust-chip">${escapeHtml(footerNote)}</span></div>` : ""}
        <div class="modal-footer-actions">
          <button class="modal-btn secondary" type="button" data-action="close-detail">Close</button>
          ${actions}
        </div>
      </footer>
    `;
    bindAppActions(els.detailContent);
  }

  function activateDetail() {
    els.detailModal.classList.add("active");
    // Opens on Close, never on the forward action: a key still held from the
    // row must not launch the app.
    els.detailContent.querySelector("[data-action='close-detail']")?.focus();
  }

  // Every item uses one detail layout: About, Status, Works with (when it has
  // relationships), Available actions and Technical details, with its one
  // forward action next to Close.
  function showAppDetail(appId) {
    const app = state.apps.find((candidate) => candidate.id === appId);
    if (!app) {
      return;
    }
    renderDetail({
      icon: appIconHtml(app, "modal-icon-size"), title: app.name, developer: detailPublisher(app),
      developerTitle: app.developer, version: app.version,
      badges: badgesHtml(app), footerNote: packageLabel(app),
      body: `${aboutSection(app.description)}
        ${app.modelCid
          ? listSection("Status", [], 'data-model-management role="group" aria-label="Model status"')
          : listSection("Status", statusItems(app))}
        ${relationshipSection(app)}
        ${listSection("Available actions", availableActionItems(app))}
        ${technicalDetails(app)}`,
      actions: app.modelCid ? '<span class="model-actions" data-model-actions></span>'
        : app.launchable
          ? `<button class="modal-btn primary" type="button" data-action="open" data-app="${escapeAttr(app.id)}">Open</button>`
          : "",
    });
    if (app.modelCid) {
      // Runtime owns the model's state: the shared controller fills Status and
      // puts Get, Retry, Stop or Open in Assistant next to Close.
      const itemMarker = document.createElement("span");
      itemMarker.className = "permission-icon";
      itemMarker.innerHTML = icons.check;
      detailModels = window.ElastosModelManagement.create({
        root: els.detailContent.querySelector("[data-model-management]"), capsule: "marketplace", token: homeToken,
        buttonClass: "modal-btn secondary", primaryButtonClass: "modal-btn primary", cid: app.modelCid, compact: true, itemMarker,
        onReadyOpen: openReadyModelInAssistant,
        actionsRoot: els.detailContent.querySelector("[data-model-actions]"),
        // The dialog holds the download announcement: it stays in the modal a
        // screen reader reads, and a model detail keeps the app detail's sections.
        announceRoot: els.detailModal,
      });
      detailModels.setVisible(true);
    }
    activateDetail();
  }

  // A shared model shows where prompts go before it opens in Assistant.
  function showSharedModelDetail(offerId) {
    const model = state.sharedModels.find((candidate) => candidate.id === offerId);
    if (!model) {
      return;
    }
    const facts = [{ term: "Model", value: model.facts.requestedModel }, ...model.facts.detailRows];
    renderDetail({
      icon: appIconHtml(MODEL_ICON, "modal-icon-size"), title: model.title, developer: `Shared by ${model.owner}`,
      badges: badgesHtml({ badges: ["model", "shared"] }),
      footerNote: `Access ends ${new Date(model.expiresAt * 1000).toLocaleString()}`,
      body: `${aboutSection(`Shared with this Home by ${model.owner}.`)}
        ${listSection("Status", facts.map((row) => `${row.term}: ${row.value}`))}
        ${listSection("Available actions", ["Open in Assistant"])}
        ${technicalSection(["Shared", "Model", "Remote"], [`Offer ID: ${model.id}`])}`,
      actions: `<button class="modal-btn primary" type="button" data-action="use-shared-model" data-offer="${escapeAttr(model.id)}">Open in Assistant</button>`,
    });
    activateDetail();
  }

  function aboutSection(description) {
    return `<section class="modal-section">
          <div class="modal-section-title">About</div>
          <div class="modal-description">${escapeHtml(description)}</div>
        </section>`;
  }

  function listSection(title, items, listAttributes = "") {
    return `
      <section class="modal-section">
        <div class="modal-section-title">${escapeHtml(title)}</div>
        <ul class="permissions-list"${listAttributes ? ` ${listAttributes}` : ""}>
          ${items.map((item) => `<li><span class="permission-icon">${icons.check}</span><span>${escapeHtml(item)}</span></li>`).join("")}
        </ul>
      </section>
    `;
  }

  function currentBuyListing(mintId, resume = false) {
    const listing = exploreSourceItems().find((entry) => entry.mintId === mintId);
    if (!listing || listing.accessState !== "available" || purchaseUnderWay(listing) !== resume) return null;
    if (!resume && (listing.cardAction === "open" || isSoldOut(listing))) return null;
    return listing;
  }

  // What a purchase costs, who is selling it, and what happens next. The
  // wallet asks for a signature, not for a decision, and it arrives after the
  // availability re-check -- so a person who has not seen the terms by then
  // has already waited minutes to see them.
  function showBuyConfirmation(mintId) {
    const listing = currentBuyListing(mintId);
    if (!listing) {
      return;
    }
    detailPreviousFocus = document.activeElement;
    detailReturnTarget = captureDetailReturnTarget(detailPreviousFocus, { mintId });
    const money = formatMoney(listing);
    const priceLine = money.title || (money.unit ? `${money.value} ${money.unit}` : money.value);
    const payTokenLine = abbreviateAddress(listing.payToken);
    const operative = listing.item?.operative;
    const sellerAddr = listing.sellerAddress;
    const operativeLine = operative && operative.toLowerCase() !== String(sellerAddr || "").toLowerCase()
      ? `<li><span class="permission-icon">${icons.check}</span>Operative ${escapeHtml(abbreviateAddress(operative))}</li>`
      : "";
    const quantityLine = listing.catalogStock
      ? `One copy, of ${uint256Decimal(listing.quantity)} still listed`
      : "One copy. Runtime checks how many are still listed.";
    els.detailContent.innerHTML = `
      <header class="modal-header">
        <div class="modal-title-section">
          <div class="modal-title">${escapeHtml(listing.displayName)}</div>
          <div class="modal-developer">${escapeHtml(mediaSubtitle(listing))}</div>
        </div>
        <button class="modal-close" type="button" data-action="close-detail" aria-label="Close">${icons.close}</button>
      </header>
      <div class="modal-body">
        <section class="modal-section">
          <div class="modal-section-title">What you pay</div>
          <ul class="permissions-list">
            <li><span class="permission-icon">${icons.check}</span>${escapeHtml(priceLine)}</li>
            <li><span class="permission-icon">${icons.check}</span>${escapeHtml(quantityLine)}</li>
            <li><span class="permission-icon">${icons.check}</span>${escapeHtml(availabilitySummary(listing.availability))}</li>
          </ul>
        </section>
        <details class="modal-section store-buy-technical">
          <summary class="modal-section-title">Technical details</summary>
          <ul class="permissions-list">
            <li><span class="permission-icon">${icons.check}</span>Token ID ${escapeHtml(listing.tokenId)}</li>
            <li><span class="permission-icon">${icons.check}</span>Pay token ${escapeHtml(payTokenLine)}</li>
            <li><span class="permission-icon">${icons.check}</span>Seller ${escapeHtml(abbreviateAddress(sellerAddr))}</li>
            ${operativeLine}
            <li><span class="permission-icon">${icons.check}</span>${escapeHtml(availabilitySummary(listing.availability, { detailed: true }))}</li>
          </ul>
        </details>
        <section class="modal-section">
          <div class="modal-section-title">What happens next</div>
          <p class="store-inline-note">Your wallet asks you to approve the payment. Open the item here once the purchase is confirmed.</p>
        </section>
      </div>
      <footer class="modal-footer">
        <div class="modal-footer-price"></div>
        <div class="modal-footer-actions">
          <button class="modal-btn secondary" type="button" data-action="close-detail">Cancel</button>
          <button class="modal-btn primary" type="button" data-action="confirm-buy" data-mint="${escapeAttr(listing.mintId)}">Buy</button>
        </div>
      </footer>
    `;
    bindAppActions(els.detailContent);
    els.detailModal.classList.add("active");
    // Opens on Cancel, never on Buy: an Enter (or a held key's repeat) from
    // the card's own Buy must not confirm a spend.
    els.detailContent.querySelector(".modal-footer [data-action='close-detail']")?.focus();
  }

  // The link a listing lives at, for the person who listed it to pass on.
  // Runtime has answered with it since listings existed and no surface has ever
  // shown it, so the only way anyone could reach an item on another Home was to
  // already know its address.
  //
  // The link is handed over selected rather than copied for them. Reading a
  // capsule's clipboard authority is a boundary this app does not cross, and
  // its own gate holds that line, so the honest control is the text itself,
  // ready for the copy key.
  function showShareListing(mintId) {
    const listing = state.mediaListings.find((entry) => entry.mintId === mintId);
    if (!listing || listing.accessState !== "creator") {
      return;
    }
    // Share replaces the card menu. A single Escape returns to the card.
    detailPreviousFocus = cardMenuTrigger(mintId) || document.activeElement;
    detailReturnTarget = captureDetailReturnTarget(detailPreviousFocus, { mintId });
    closeCardMenus();
    els.detailContent.innerHTML = `
      <header class="modal-header">
        <div class="modal-title-section">
          <div class="modal-title">Share ${escapeHtml(listing.displayName)}</div>
          <div class="modal-developer">Share this link so others can view your listing.</div>
        </div>
        <button class="modal-close" type="button" data-action="close-detail" aria-label="Close">${icons.close}</button>
      </header>
      <div class="modal-body">
        <section class="modal-section">
          <div class="modal-section-title">Listing link</div>
          <input id="share-listing-uri" class="store-import-input" type="text" readonly value="${escapeAttr(listing.listingUri)}">
          <p class="store-inline-note">To copy the selected link, press the copy key. Others can paste it in Media under Explore and choose Open link.</p>
        </section>
      </div>
      <footer class="modal-footer">
        <div class="modal-footer-price"></div>
        <div class="modal-footer-actions">
          <button class="modal-btn primary" type="button" data-action="close-detail">Close</button>
        </div>
      </footer>
    `;
    bindAppActions(els.detailContent);
    els.detailModal.classList.add("active");
    const field = els.detailContent.querySelector("#share-listing-uri");
    field?.focus();
    field?.select();
  }

  // --- Offer sheet: buy a market listing, from a link or from Explore ------
  //
  // Listings replace the Feed. The sidebar stays usable. App details
  // and confirmations keep their dialog behavior.
  function setListingPage(show) {
    if (show && showToast.source === refreshSummary) els.toast.classList.remove("visible");
    els.storeMain.hidden = show;
    els.detailModal.className = show ? "listing-page active" : "modal-overlay";
    els.detailModal.setAttribute("role", show ? "main" : "dialog");
    els.detailModal.setAttribute("aria-label", show ? "Listing" : "App details");
    if (show) els.detailModal.removeAttribute("aria-modal");
    else els.detailModal.setAttribute("aria-modal", "true");
    els.detailContent.className = show ? "listing-content" : "app-detail-modal";
    els.detailModal.scrollTop = 0;
  }

  function offerSheetIcon(listing) {
    if (listing.asset.coverCid) {
      // `gradient-blue` under the cover: when the cover cannot be read, the
    // white glyph that replaces it needs a tile to stand on.
    return `<span class="app-icon app-icon-raster gradient-blue modal-icon-size"><img class="app-icon-img" data-content-cid="${escapeAttr(listing.asset.coverCid)}" alt="" draggable="false"><span class="app-icon-glyph" hidden>${icons.media}</span></span>`;
    }
    return `<span class="app-icon gradient-blue modal-icon-size" aria-hidden="true">${icons.media}</span>`;
  }

  // What the pasted link or the Explore item's `/listing` read answered.
  // `legacy: true` tells the caller to fall back to today's
  // `import_runtime_custody` path unchanged; otherwise a parsed listing, or
  // this throws.
  async function readMarketListing(start, actionId) {
    const answer = await requestMarketListing(start, actionId);
    if (answer && typeof answer === "object" && answer.legacy_listing === true) {
      return { legacy: true };
    }
    const parsed = parseMarketListing(answer);
    if (!parsed.ok) {
      throw Object.assign(new Error("That listing could not be read."), { code: "malformed" });
    }
    if (start.item && catalogLedgerKey(parsed.listing.item) !== catalogLedgerKey(start.item)) {
      throw Object.assign(new Error(marketListingErrorMessage("asset_mismatch")), { code: "asset_mismatch" });
    }
    // Recorded attempts are added separately, even after the last copy sells.
    parsed.listing.offers = parsed.listing.offers.filter((offer) => offer.quantity !== "0x0");
    noteAccessSubject(parsed.listing);
    return { legacy: false, listing: parsed.listing };
  }

  async function requestMarketListing(start, actionId) {
    const response = await fetch("/api/apps/marketplace/listing", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "x-elastos-home-token": homeToken,
        "x-elastos-action-id": actionId || newActionId(),
      },
      body: JSON.stringify({ start }),
      signal: AbortSignal.timeout(35000),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const code = data && typeof data === "object" ? String(data.code || "") : "";
      // Not final yet: said with its estimate, and carried so a card can
      // wait for it. Any other shape under that code is not that answer.
      const readyAt = pendingFinalityFromAnswer(data);
      if (readyAt !== null) {
        throw Object.assign(new Error(finalityCopy(readyAt, Date.now())), { code, readyAt });
      }
      const errorCode = code === PENDING_FINALITY_CODE ? "malformed" : code;
      throw Object.assign(new Error(marketListingErrorMessage(errorCode)), { code: errorCode });
    }
    return data;
  }

  function marketListingErrorMessage(code) {
    const typed = runtimeListingStateCopy(code);
    if (typed) {
      return typed;
    }
    if (code === "asset_mismatch") {
      return "That link doesn’t match this item.";
    }
    if (code === "unbound") {
      return "This isn’t an item this market can sell.";
    }
    if (code === "not_a_listing") {
      return "That link isn’t a listing.";
    }
    if (code === "unavailable") {
      return MARKET_UNREACHABLE_COPY;
    }
    return "This listing could not be opened right now.";
  }

  // A listing read a click made is that click's answer for the card too:
  // an item this person owns or listed shows Open (or says it opens on
  // ela.city, or that its pool is not connected). An item not owned keeps
  // its Buy (D1).
  function noteListingOnCard(listing) {
    const override = overrideFromListing(listing);
    if (override) {
      setCardOverride(listing.item, override);
    } else if (listing.accessState === "available" && !listing.accessUnknown) {
      setCardOverride(listing.item, "no_access");
      const key = cardIdentityKey(listing.item);
      for (const local of state.mediaListings) {
        if (local.ledger && cardIdentityKey(local) === key && local.accessState === "purchased") {
          local.accessState = "available";
        }
      }
    }
  }

  function observeAccessSubject(chainNamespace, subject) {
    if (!chainNamespace) {
      return;
    }
    const next = typeof subject === "string" ? subject.trim().toLowerCase() : "";
    const prev = knownAccessSubjects.get(chainNamespace) || "";
    cardOverrides.syncSubject(chainNamespace, next);
    if (!prev && next) {
      knownAccessSubjects.set(chainNamespace, next);
      for (const [oldKey, pending] of [...pendingOfferBuys.entries()]) {
        if (pending.body?.item?.chain_namespace !== chainNamespace || pending.subject !== "") {
          continue;
        }
        const parsed = JSON.parse(oldKey);
        parsed[3] = next;
        const newKey = JSON.stringify(parsed);
        if (newKey === oldKey || pendingOfferBuys.has(newKey)) {
          continue;
        }
        pending.subject = next;
        pending.key = newKey;
        pendingOfferBuys.delete(oldKey);
        pendingOfferBuys.set(newKey, pending);
      }
      for (const [oldKey, recorded] of [...recordedOfferAttempts.entries()]) {
        const parsed = JSON.parse(oldKey);
        if (parsed[3] !== "" || !String(parsed[0] || "").toLowerCase().startsWith(`${chainNamespace.toLowerCase()}|`)) {
          continue;
        }
        parsed[3] = next;
        const newKey = JSON.stringify(parsed);
        if (newKey === oldKey || recordedOfferAttempts.has(newKey)) {
          continue;
        }
        recordedOfferAttempts.delete(oldKey);
        recordedOfferAttempts.set(newKey, recorded);
      }
      return;
    }
    if (prev && prev !== next) {
      if (next) {
        knownAccessSubjects.set(chainNamespace, next);
      } else {
        knownAccessSubjects.delete(chainNamespace);
      }
      if (typeof state !== "undefined") {
        if (Array.isArray(state.mediaListings)) {
          state.mediaListings = [];
        }
        if (Array.isArray(state.catalog)) {
          const chainKey = chainNamespace.toLowerCase();
          for (const row of state.catalog) {
            const rowChain = String(row?.chainNamespace || "").toLowerCase();
            if (row?.cardAction === "open" && (!rowChain || rowChain === chainKey)) {
              row.cardAction = "buy";
            }
          }
        }
      }
      if (typeof currentOfferListing !== "undefined" && typeof refreshOfferSheetItem === "function"
          && currentOfferListing && String(currentOfferListing.item?.chainNamespace || "").toLowerCase() === chainNamespace.toLowerCase()) {
        void refreshOfferSheetItem(currentOfferListing.item.ledger, currentOfferListing.item.tokenId, { silent: true });
      }
      for (const [other, pending] of [...pendingOfferBuys.entries()]) {
        if (pending.body?.item?.chain_namespace === chainNamespace && pending.subject !== next && !pending.paused) {
          pending.paused = true;
          pendingOfferBuys.set(other, pending);
        }
      }
      if (typeof render === "function") {
        render();
      }
    }
  }

  function noteAccessSubject(listing) {
    if (listing.accessSubject) {
      observeAccessSubject(listing.item.chainNamespace, listing.accessSubject);
    }
  }

  // The account a purchase belongs to: the one the listing names, else the
  // last one this chain answered with.
  function purchaseSubject(listing) {
    return listing.accessSubject || knownAccessSubjects.get(listing.item.chainNamespace) || "";
  }

  // One purchase per account and asset. A sheet opened from the catalog keys
  // the same purchase as the listing read for that account.
  function offerPurchaseKey(listing) {
    return JSON.stringify([marketItemKey(listing.item), listing.item.kid, listing.asset.uri, purchaseSubject(listing)]);
  }

  function openOfferSheet(listing, { returnFocus = null } = {}) {
    // A named purchase can outlive every live offer. Keep Continue for
    // this buyer and asset. A hold with no seller ends on a fresh read.
    const key = offerPurchaseKey(listing);
    const recorded = recordedOfferAttempts.get(key);
    if (recorded && (!recorded.offer || offerSheetOwnershipCopy(listing.accessState))) {
      recordedOfferAttempts.delete(key);
    }
    // A new account or a different asset on this row stops the old poll.
    // Returning to the original listing offers an explicit status check.
    const subject = purchaseSubject(listing);
    for (const [other, pending] of pendingOfferBuys) {
      const item = pending.body.item;
      if (!pending.paused && other !== key && item.chain_namespace === listing.item.chainNamespace
          && (pending.subject !== subject || marketItemKey(item) === marketItemKey(listing.item))) {
        pendingOfferBuys.set(other, { ...pending, paused: true });
      }
    }
    detailPreviousFocus = returnFocus || document.activeElement;
    detailReturnTarget = captureDetailReturnTarget(detailPreviousFocus, {
      ledger: listing.item?.ledger || "",
      token: listing.item?.tokenId || "",
      mintId: listing.mintId || "",
    });
    currentOfferListing = listing;
    renderOfferSheetContent(listing, { opening: true });
    setListingPage(true);
    els.detailContent.querySelector("[data-action='close-detail']")?.focus();
  }

  // The poll state for this item's offer, if a buy is running -- read fresh
  // at render time (like `mediaActionButton` reads `pendingMediaBuys`)
  // rather than threaded in as a render option. This is what lets the sheet
  // show the right row as busy whether this call is a poll tick or a fresh
  // reopen of a sheet whose buy kept running in the background.
  function offerBuyStateFor(listing, seller) {
    const pending = pendingOfferBuys.get(offerPurchaseKey(listing));
    return pending && pending.seller === seller ? pending : null;
  }

  // Which purchase of this item is already under way, if any: one this page
  // is driving, or one Runtime answered `attempt_in_progress` for. Only one
  // purchase of an item runs at a time, so every other seller's Buy waits.
  // `{seller, recorded}`: `seller` is `null` when Runtime named none, and
  // `recorded` is the offer Runtime recorded (what Continue sends).
  function offerItemPurchaseInProgress(listing) {
    const key = offerPurchaseKey(listing);
    const pending = pendingOfferBuys.get(key);
    if (pending) {
      return { seller: pending.seller, recorded: pending.offer || null };
    }
    const recorded = recordedOfferAttempts.get(key);
    if (recorded) {
      return { seller: recorded.offer ? recorded.offer.seller : null, recorded: recorded.offer };
    }
    return null;
  }

  // True only while the sheet on screen is showing this exact item. A
  // background buy's poll tick must never repaint the modal once the person
  // has closed it or moved on to another item's sheet -- gated here instead
  // of trusting whichever `listing` object a loop closed over.
  function offerSheetShowingItem(item) {
    return Boolean(currentOfferListing)
      && els.detailModal.classList.contains("active")
      && marketItemKey(currentOfferListing.item) === marketItemKey(item);
  }

  // Repaints the sheet only if it is still open on this item, and always
  // from `currentOfferListing` -- the listing actually on screen -- rather
  // than a `listing` reference a background loop may be holding onto from
  // before the sheet was closed and reopened.
  function renderOfferSheetIfShowing(item, options = {}) {
    if (offerSheetShowingItem(item)) {
      renderOfferSheetContent(currentOfferListing, options);
    }
  }

  const OFFER_IN_PROGRESS_COPY = "Another purchase of this item is in progress";
  // Runtime could not reach the market or the chain: nothing was bought and
  // pressing again is the whole remedy (R48). Said the same way for a
  // listing read and for a Buy.
  const MARKET_UNREACHABLE_COPY = "The market couldn’t be reached. Try again.";

  // What the sheet says instead of offering to buy something this Home
  // already holds or listed: `access_state` is Runtime's answer, and a Buy
  // on either would only be refused.
  function offerSheetOwnershipCopy(accessState) {
    if (accessState === "purchased") {
      return "You own this";
    }
    if (accessState === "creator") {
      return "You listed this";
    }
    return "";
  }

  function renderOfferSheetContent(listing, options = {}) {
    const focusMark = offerSheetFocusMark();
    const openSellers = new Set([...els.detailContent.querySelectorAll(".offer-row:has(details[open])")]
      .map(row => row.dataset.seller));
    currentOfferListing = listing;
    const changedFor = options.termsChangedFor || "";
    const changedOffer = changedFor ? listing.offers.find((entry) => entry.seller === changedFor) : null;
    // An item this Home bought shows what it is, not who else sells it:
    // offers are for a person who does not own it yet.
    const properties = listing.accessState === "purchased";
    // The properties say where the item opens, so the header does not.
    const catalogRow = state.catalog.find((entry) => catalogLedgerKey(entry) === catalogLedgerKey(listing.item));
    const compatibility = listing.playbackCompatibility || catalogRow?.playbackCompatibility || "unknown";
    const readabilityCopy = properties ? "" : offerSheetReadabilityCopy(listing.asset.readability, compatibility);
    const ownership = offerSheetOwnershipCopy(listing.accessState);
    if (options.opening) {
      // Read fresh balance and permission when reopening the item.
      const termsKey = resaleKey(listing.item.ledger, listing.item.tokenId);
      if (resaleTermsByKey.has(termsKey)) listing.manageResale = true;
      resaleReads.delete(termsKey);
      resaleTermsByKey.delete(termsKey);
      if (!resaleUiByKey.get(termsKey)?.busy) resaleUiByKey.delete(termsKey);
    }
    // Transfer permission survives a sale. Keep its controls independent
    // from ownership without querying resale terms on ordinary Buy clicks.
    const manageResale = ownership || listing.manageResale;
    const inProgress = ownership ? null : offerItemPurchaseInProgress(listing);
    // A purchase Runtime recorded keeps its row even when its seller no
    // longer lists the item (R44): Continue on its recorded terms is the
    // only press that moves it on.
    const offers = offersWithRecordedAttempt(listing.offers, inProgress?.recorded);
    // This Home cannot reach the item's pool. An item it holds cannot be
    // downloaded or opened until the pool is added; one it does not hold can
    // still be bought (D1), and the sheet warns instead.
    const elsewhere = listing.custodyRoute === "unresolved";
    const buyBlockedIncompatible = isMarketplaceOfferBuyBlocked({ compatibility });
    const quoteInvalidated = Boolean(listing.quoteInvalidated);
    const checkAccess = !properties && !ownership && !inProgress
      && listing.accessUnknown && Boolean(listing.accessSubject);
    const checkAvailability = Boolean(listing.checkAvailability && !checkAccess && !ownership && !properties);
    const download = !elsewhere && listing.accessState === "purchased" && listing.asset.readability !== "foreign";
    const downloadState = downloadControl(download && pendingMarketDownloads.has(catalogLedgerKey(listing.item)));
    const notes = [];
    const openWarning = buyOpenWarning(listing);
    if (properties || ownership) {
      if (elsewhere) {
        notes.push(CUSTODY_ELSEWHERE_COPY);
      }
    } else if (openWarning) {
      notes.push(openWarning);
    }
    if (!properties && compatibility === "incompatible_lit") {
      notes.push("Protected with Lit. This item cannot be played or opened in ElastOS yet.");
    } else if (!properties && compatibility === "incompatible") {
      notes.push("This item uses a protection format ElastOS cannot play or open yet.");
    } else if (!properties && compatibility === "elastos_legacy") {
      notes.push("This item uses an older ElastOS protection format and is not eligible for new purchases in ElastOS. Existing owners keep access.");
    }
    if (ownership) {
      notes.push(`${ownership}.`);
    } else if (checkAccess) {
      notes.push("We couldn’t check whether you already own this item.");
    }
    if (downloadState.status) {
      notes.push(downloadState.status);
    }
    // Only offer default-pool connection when Runtime actually reports this
    // item's pool is unreachable (`custody_elsewhere`), never as an upfront gate.
    const needsPoolConnect = false;
    const pending = pendingOfferBuys.get(offerPurchaseKey(listing));
    const pendingNote = pending && (!pending.paused || pending.stage === "external_wallet_result" || pending.uncertain || pending.checkOnly)
      ? buyStateNote(pending)
      : "";
    if (pendingNote) {
      notes.push(pendingNote);
    }
    if (inProgress && !offers.some((entry) => entry.seller === inProgress.seller)) {
      notes.push(`${OFFER_IN_PROGRESS_COPY}.`);
    }
    if (changedOffer) {
      notes.push(changedOffer._gone
        ? "This offer is no longer available."
        : "The seller changed the terms. Review and confirm.");
    }
    const offerChannel = channelNameFor({
      ledger: listing.item.ledger,
      channelName: listing.asset.channelName,
    });
    const offerAvatarInitial = (offerChannel || listing.asset.title || "E").trim().charAt(0).toUpperCase() || "E";
    const opType = Number(listing.opType || catalogRow?.opType) || 0;
    const rightsSummary = offerRightsSummary({
      compatibility,
      readability: listing.asset.readability,
      opType,
      deliveryMode: listing.deliveryMode,
    });
    const itemKey = marketItemKey(listing.item);
    if (inlinePreview.isActive() && !inlinePreview.isActive(itemKey)) {
      inlinePreview.close();
    }
    els.detailContent.innerHTML = `
      <button type="button" class="listing-back" data-action="close-detail"><span aria-hidden="true">←</span> Back</button>
      <div data-offer-preview hidden></div>
      <header class="listing-header">
        ${listing.asset.coverCid ? "" : offerSheetIcon(listing)}
        <div class="modal-title-section">
          <h1 class="modal-title">${escapeHtml(listing.asset.title || "Protected item")}</h1>
          ${offerChannel ? `<div class="offer-sheet-byline"><span class="offer-sheet-avatar" aria-hidden="true">${escapeHtml(offerAvatarInitial)}</span><span>${escapeHtml(offerChannel)}</span></div>` : ""}
          ${readabilityCopy ? `<div class="modal-developer">${escapeHtml(readabilityCopy)}</div>` : ""}
        </div>
      </header>
      <div class="modal-body">
        <p class="offer-sheet-rights">${escapeHtml(rightsSummary)}</p>
        <div class="offer-sheet-status" role="status">${notes
          .map((note) => `<p class="store-inline-note offer-terms-note">${escapeHtml(note)}</p>`)
          .join("")}</div>
        ${properties ? itemPropertiesSection(listing) : `<section class="modal-section">
          ${offers.length > 1 ? '<h2 class="modal-section-title">Offers</h2>' : ""}
          <ul class="offer-list">
            ${offers.length
              ? offers.map((offer, index) => renderOfferRow(offer, {
                sellerLabel: offers.length === 1 ? "Seller" : `Seller ${index + 1}`,
                busy: offerBuyStateFor(listing, offer.seller),
                highlighted: offer.seller === changedFor && !offer._gone,
                readOnly: Boolean(ownership) || checkAccess || (buyBlockedIncompatible && !inProgress),
                quoteInvalidated,
                inProgress,
                buyerBalances: listing.buyerBalances,
              })).join("")
              : `<li class="offer-row offer-row-empty">No live offers.</li>`}
          </ul>
          ${listing.offersTruncated
            ? `<p class="store-inline-note offer-truncated-note">Showing the first ${MAX_MARKET_OFFERS} sellers.</p>`
            : ""}
        </section>`}
        ${manageResale ? renderResalePanelMarkup(listing) : ""}
      </div>
      <footer class="listing-actions">
        <div class="modal-footer-actions">
          ${elsewhere || needsPoolConnect
            ? `<button class="modal-btn ${elsewhere ? "primary" : "secondary"}" type="button" data-action="connect-default-pool" data-ledger="${escapeAttr(listing.item.ledger)}" data-token="${escapeAttr(listing.item.tokenId)}">Connect default hosting pool</button>`
            : ""}
          ${listing.walletMissing
            ? `<button class="modal-btn primary" type="button" data-action="open-wallet">Open Wallet</button>`
            : ""}
          ${checkAccess
            ? `<button class="modal-btn primary" type="button" data-action="check-access" data-ledger="${escapeAttr(listing.item.ledger)}" data-token="${escapeAttr(listing.item.tokenId)}">Check access</button>`
            : ""}
          ${checkAvailability
            ? `<button class="modal-btn primary" type="button" data-action="refresh-availability" data-ledger="${escapeAttr(listing.item.ledger)}" data-token="${escapeAttr(listing.item.tokenId)}">Check availability</button>`
            : ""}
          ${download
            ? `<button class="modal-btn primary" type="button" data-action="open-catalog-item" data-ledger="${escapeAttr(listing.item.ledger)}" data-token="${escapeAttr(listing.item.tokenId)}">Open</button>
               <button class="modal-btn secondary" type="button" data-action="download-market-copy"${downloadState.busy ? ' disabled aria-busy="true" aria-disabled="true"' : ""}>${escapeHtml(downloadState.label)}</button>`
            : ""}
        </div>
      </footer>
      <p class="offer-preview-desc" data-offer-description hidden></p>
    `;
    for (const details of els.detailContent.querySelectorAll(".offer-row-seller")) {
      details.open = openSellers.has(details.closest(".offer-row").dataset.seller);
    }
    bindAppActions(els.detailContent);
    if (manageResale) {
      bindResaleForm(els.detailContent, listing);
      void loadResaleTerms(listing.item.ledger, listing.item.tokenId, listing.asset?.title || "");
    }
    void showOfferPreview(listing);
    restoreOfferSheetFocus(focusMark);
  }

  // Where a bought item opens, in plain words. `unknown` has nothing true to
  // say, so it says nothing.
  function itemPropertiesOpensCopy(readability, compatibility = "unknown") {
    if (isMarketplaceOfferBuyBlocked({ compatibility })) {
      return "Not playable in ElastOS";
    }
    if (readability === "foreign") {
      return "Opens on ela.city";
    }
    if (readability === "verified" || readability === "unverified") {
      return "Opens here";
    }
    return "";
  }

  // What an item is, from its own `ListingObject`, plus who listed it when
  // this page's market row names them. Long values are shortened and keep
  // their full form in the title. Every value is escaped here, once.
  function itemPropertiesSection(listing) {
    const row = state.catalog.find((entry) => catalogLedgerKey(entry) === catalogLedgerKey(listing.item));
    const compatibility = listing.playbackCompatibility || row?.playbackCompatibility || "unknown";
    const rows = [
      ["Title", listing.asset.title || (row && row.displayName) || "Protected item"],
      ["Description", listing.asset.description],
      ["Listed by", row && row.sellerAddress, true],
      ["Network", listing.item.network],
      ["Ledger", listing.item.ledger, true],
      ["Token ID", listing.item.tokenId, true],
      ["Operative", listing.item.operative, true],
      ["KID", listing.item.kid, true],
      ["Media type", listing.asset.mimeType || listing.asset.category],
      ["Opens", itemPropertiesOpensCopy(listing.asset.readability, compatibility)],
    ].filter(([, value]) => typeof value === "string" && value.length > 0);
    const fields = (technical) => rows.filter(([, , id]) => !!id === technical)
      .map(([label, value, shorten]) => `
            <div class="item-property">
              <dt>${escapeHtml(label)}</dt>
              <dd${shorten ? ` class="mono" title="${escapeAttr(value)}"` : ""}>${escapeHtml(shorten ? abbreviateAddress(value) : value)}</dd>
            </div>`).join("");
    return `
        <section class="modal-section item-properties">
          <dl class="item-properties-list">${fields(false)}</dl>
          <details>
            <summary class="modal-section-title">Technical details</summary>
            <dl class="item-properties-list">${fields(true)}</dl>
          </details>
        </section>`;
  }

  // A repaint replaces every control in the sheet, and a poll repaints it
  // every few seconds. Which control had focus is remembered by what it is
  // -- the seller's row, or the action it takes -- so focus comes back to the
  // same control rather than falling to the page behind the sheet.
  function offerSheetFocusMark() {
    const active = document.activeElement;
    if (!active || !els.detailModal.classList.contains("active") || !els.detailContent.contains(active)) {
      return null;
    }
    return {
      seller: active.closest(".offer-row")?.dataset.seller || "",
      sellerDetails: active.matches(".offer-row-seller summary"),
      action: active.dataset.action || "",
    };
  }

  function restoreOfferSheetFocus(mark) {
    if (!mark) {
      return;
    }
    const byData = (selector, name, value) => [...els.detailContent.querySelectorAll(selector)]
      .find((node) => node.dataset[name] === value);
    const row = mark.seller ? byData(".offer-row", "seller", mark.seller) : null;
    const target = (mark.sellerDetails && row?.querySelector("summary"))
      || row?.querySelector("button:not([disabled])")
      || (mark.action ? byData("[data-action]", "action", mark.action) : null)
      || els.detailContent.querySelector("[data-action='close-detail']");
    target?.focus();
  }

  // One offer, as a row: who is selling, at what price and quantity, and
  // what pressing the row does next. `offer` is always the listing's own
  // live entry for this seller -- `applyTermsChanged` keeps it that way, so
  // this never renders (or lets Buy resubmit) terms Runtime already
  // rejected. An offer Runtime marked `_gone` (its `current` was `null`)
  // keeps its row, without a Buy control and without the terms it no longer
  // has, so a person can see what happened rather than watch it vanish.
  //
  // A control that cannot act right now is `aria-disabled`, not `disabled`:
  // it keeps focus through a repaint, and it carries no `data-action`, so
  // pressing it does nothing.
  function renderOfferRow(offer, { sellerLabel, busy, highlighted, readOnly, quoteInvalidated, inProgress, buyerBalances } = {}) {
    // A seller can change the pay token while a purchase settles. Use the
    // recorded terms for both the price and the balance on that row.
    const terms = inProgress?.recorded?.seller === offer.seller ? inProgress.recorded : offer;
    const money = formatMoney(terms);
    const seller = escapeAttr(offer.seller);
    let meta = `${escapeHtml(uint256Decimal(offer.quantity))} available${highlighted ? " · new terms" : ""}`;
    let action = "";
    let rowClass = highlighted ? " offer-row-changed" : "";
    if (offer._gone) {
      meta = "This offer is no longer available";
      rowClass = " offer-row-gone";
    } else if (quoteInvalidated || offer._stale) {
      meta = "Availability changed — check availability before buying again";
      rowClass = " offer-row-gone";
      action = `<button class="modal-btn secondary" type="button" disabled aria-disabled="true" data-seller="${seller}">Buy</button>`;
    } else if (readOnly) {
      action = "";
    } else if (busy?.checking) {
      meta = "Checking status…";
      action = `<button class="modal-btn secondary" type="button" disabled aria-disabled="true" aria-busy="true" data-seller="${seller}">Checking status…</button>`;
    } else if (busy && !busy.paused) {
      action = busy.awaitsPerson
        ? `<button class="modal-btn primary" type="button" data-action="open-wallet" data-seller="${seller}">Approve in wallet</button>`
        : `<button class="modal-btn secondary" type="button" aria-disabled="true" aria-busy="true" data-seller="${seller}">${escapeHtml(buyStateLabel(busy))}</button>`;
    } else if (inProgress && inProgress.seller === offer.seller) {
      // The purchase Runtime recorded for this seller: Continue sends exactly
      // the recorded terms, which is what lets Runtime resume it.
      meta = "Purchase in progress";
      rowClass = " offer-row-in-progress";
      const label = busy?.paused ? "Check status" : "Continue";
      const accessibleLabel = label === "Continue" ? `Continue the purchase from ${sellerLabel}` : `Check status of the purchase from ${sellerLabel}`;
      action = `<button class="modal-btn primary" type="button" data-action="buy-offer" data-seller="${seller}" aria-label="${escapeAttr(accessibleLabel)}">${label}</button>`;
      if (busy?.awaitsPerson) {
        action += `<button class="modal-btn secondary" type="button" data-action="open-wallet" data-seller="${seller}">Approve in wallet</button>`;
      }
    } else if (inProgress) {
      meta = OFFER_IN_PROGRESS_COPY;
      action = `<button class="modal-btn secondary" type="button" aria-disabled="true" data-seller="${seller}" aria-label="${escapeAttr(`Buy from ${sellerLabel}: ${OFFER_IN_PROGRESS_COPY}`)}">Buy</button>`;
    } else {
      action = `<button class="modal-btn primary" type="button" data-action="buy-offer" data-seller="${seller}" aria-label="${escapeAttr(`Buy from ${sellerLabel} for ${money.title}`)}">Buy</button>`;
    }
    // Balance is informational. Runtime decides whether a new payment can start.
    const held = buyerBalances?.[terms.payToken];
    if (held && !offer._gone) {
      const balance = formatMoney({ price: held, payToken: terms.payToken });
      meta += ` · You have ${escapeHtml(balance.value)}${balance.unit ? ` ${escapeHtml(balance.unit)}` : ""}`;
    }
    if (busy?.feeReplacementEffectId && !readOnly && !offer._gone) {
      action += `<button class="modal-btn secondary" type="button" data-action="replace-buy-hash" data-seller="${seller}">Replacement hash</button>`;
    }
    const price = offer._gone
      ? ""
      : `${escapeHtml(money.value)}${money.unit ? ` <small>${escapeHtml(money.unit)}</small>` : ""}`;
    return `
      <li class="offer-row${rowClass}" data-seller="${seller}">
        <div class="offer-row-text">
          <details class="offer-row-seller">
            <summary>${escapeHtml(sellerLabel)}</summary>
            <span class="mono">${escapeHtml(offer.seller)}</span>
          </details>
          <div class="offer-row-meta">${meta}</div>
        </div>
        <div class="offer-row-price" title="${escapeAttr(offer._gone ? "" : money.title)}">${price}</div>
        ${action ? `<div class="offer-row-action">${action}</div>` : ""}
      </li>
    `;
  }

  // Replaces `seller`'s entry in `listing.offers` with the fresh terms
  // Runtime just re-read (or drops it, marked `_gone`, when `current` is
  // `null`), so the listing itself -- the one thing every render and every
  // future Buy reads from -- never again shows or resubmits terms Runtime
  // already refused.
  function applyTermsChanged(listing, seller, current) {
    const index = listing.offers.findIndex((entry) => entry.seller === seller);
    if (index === -1) {
      return;
    }
    listing.offers[index] = current === null || current.quantity === "0x0"
      ? { ...listing.offers[index], _gone: true } : current;
  }

  // `agreed.quantity` is always `"0x1"` in this slice (shared-context.md
  // §5.2) -- never the seller's own available quantity, which is what the
  // offer's `quantity` field actually names.
  function buyOfferRequestBody(listing, offer) {
    return {
      item: marketItemClaim(listing.item),
      asset_uri: listing.asset.uri,
      seller: offer.seller,
      agreed: { price: offer.price, pay_token: offer.payToken, quantity: "0x1" },
    };
  }

  function offerBareOutcomeMessage(kind, payToken) {
    if (kind === "own_offer") {
      return "You can’t buy your own offer.";
    }
    if (kind === "already_owned") {
      return "You already own this.";
    }
    if (kind === "asset_mismatch") {
      return "This listing no longer matches the item.";
    }
    if (kind === "unbound") {
      return marketListingErrorMessage("unbound");
    }
    return buyRefusalCopy({ code: kind }, payTokenSymbol(payToken)) || "The purchase did not finish.";
  }

  // Mirrors `buyMedia`: the same poll budget and stages. Check status
  // resumes the original request after polling pauses. Unlike
  // `buyMedia`, progress is shown in the sheet itself (one row per offer,
  // Task 9), not on a card, and `terms_changed` re-renders the sheet with
  // the fresh terms rather than ever retrying with the old ones. Every
  // repaint goes through `renderOfferSheetIfShowing`, so a poll tick for one
  // item can never overwrite the sheet once it is showing something else.
  // One Confirm is one action id: every poll of it names the same click.
  // Runtime checks item, ownership, price and funds on chain; an answer that
  // says something about the card (owned, pool, Wallet) is kept on it.
  async function checkHeldOfferStatus(listing, offer) {
    const key = offerPurchaseKey(listing);
    const held = pendingOfferBuys.get(key);
    if (!held?.checkOnly || held.checking) {
      return;
    }
    const checking = { ...held, key, checking: true };
    pendingOfferBuys.set(key, checking);
    renderOfferSheetIfShowing(listing.item);
    try {
      const result = await readMarketListing(
        { item: { ledger: listing.item.ledger, token_id: listing.item.tokenId } },
        newActionId(),
      );
      if (result.legacy) {
        throw new Error("That item could not be loaded.");
      }
      pendingOfferBuys.delete(checking.key);
      noteListingOnCard(result.listing);
      if (offerSheetShowingItem(listing.item)) {
        currentOfferListing = result.listing;
        renderOfferSheetContent(result.listing, {});
      }
      // A listing can show an older purchase or the creator's own item.
      // Only a matching receipt can confirm this payment.
      showToast("Listing refreshed. Check Wallet for this payment before trying again.", false);
      if (result.listing.accessState === "purchased" || result.listing.accessState === "creator") {
        await Promise.all([loadMediaData(), state.catalogLoaded ? loadCatalogItems() : Promise.resolve()]);
      }
      render();
    } catch (error) {
      if (pendingOfferBuys.get(checking.key) === checking) {
        pendingOfferBuys.set(checking.key, { ...held, key: checking.key, checking: false });
      }
      showToast(publicError(error?.message, "Check payment status before trying again."), true);
      renderOfferSheetIfShowing(listing.item);
    }
  }

  async function buyOffer(listing, offer) {
    const key = offerPurchaseKey(listing);
    const pending = pendingOfferBuys.get(key);
    if (pending?.checkOnly) {
      return checkHeldOfferStatus(listing, offer);
    }
    if (pending && !pending.paused) return;
    // One purchase of an item at a time: while one runs, or while Runtime
    // holds one recorded for another seller, only that seller's row acts.
    const inProgress = offerItemPurchaseInProgress(listing);
    if (inProgress && (inProgress.recorded === null || inProgress.seller !== offer.seller)) {
      return;
    }
    const compatibility = listing.playbackCompatibility
      || state.catalog.find((entry) => catalogLedgerKey(entry) === catalogLedgerKey(listing.item))?.playbackCompatibility
      || "unknown";
    if (!inProgress && (offer.quantity === "0x0" || isMarketplaceOfferBuyBlocked({ compatibility }))) {
      return;
    }
    // Let Runtime verify the item's custody pool read-only before payment;
    // connect the default pool only if Runtime actually answers custody_elsewhere.
    // A reopened sheet may have fresh terms. Keep the original request.
    const body = pending?.body || buyOfferRequestBody(listing, offer);
    const purchase = { seller: offer.seller, offer, body, subject: purchaseSubject(listing) };
    const actionId = newActionId();
    let active = { ...purchase, key, kind: "wait", stage: pending?.stage || "", awaitsPerson: false, connectorId: "" };
    pendingOfferBuys.set(active.key, active);
    renderOfferSheetIfShowing(listing.item);
    const deadline = Date.now() + BUY_POLL_BUDGET_MS;
    while (pendingOfferBuys.get(active.key) === active) {
      let answer;
      let lostResponse = false;
      try {
        answer = await postObjectProvider("buy_offer", body, actionId);
      } catch (error) {
        answer = error?.answer;
        if (!answer || typeof answer !== "object" || Object.keys(answer).length === 0) {
          lostResponse = true;
        }
      }
      if (pendingOfferBuys.get(active.key) !== active) return;
      const currentKey = active.key;
      const outcome = parseBuyOfferAnswer(answer);
      const inFlightStage = Boolean(active?.stage);
      const uncertainResponse = lostResponse || (inFlightStage && (outcome.kind === "unavailable" || (outcome.kind === "failed" && !outcome.stage)));
      if (
        outcome.kind === "complete"
        && (
          outcome.assetUri !== body.asset_uri
          || outcome.item.chainNamespace !== body.item.chain_namespace
          || outcome.item.network !== body.item.network
          || outcome.item.ledger.toLowerCase() !== body.item.ledger.toLowerCase()
          || outcome.item.tokenId.toLowerCase() !== body.item.token_id.toLowerCase()
          || outcome.item.operative.toLowerCase() !== listing.item.operative.toLowerCase()
        )
      ) {
        pendingOfferBuys.set(currentKey, { ...active, paused: true, checkOnly: true });
        renderOfferSheetIfShowing(listing.item);
        showToast("Check payment status before trying again.", true);
        return;
      }
      if (uncertainResponse) {
        pendingOfferBuys.set(currentKey, { ...active, paused: true, uncertain: true });
        renderOfferSheetIfShowing(listing.item);
        showToast(
          active.stage === "chain_settlement"
            ? "Waiting to confirm on chain. Check Wallet or retry to refresh status."
            : "Connection lost while checking this purchase. Check status before trying again.",
          true,
        );
        return;
      }
      const override = overrideFromBuyOutcome(outcome.kind);
      if (override) {
        // A purchase turns the card Open at once: the index may need time to
        // report the new access (#781 step 5).
        setCardOverride(listing.item, override);
      }
      // A running purchase keeps its recorded terms: a Continue row added
      // for a seller that no longer lists the item must stay on the sheet
      // while that purchase settles, or its progress would have no row.
      if (!uncertainResponse && outcome.kind !== "attempt_in_progress" && outcome.kind !== "wait") {
        recordedOfferAttempts.delete(currentKey);
      }
      if (outcome.kind === "attempt_in_progress") {
        // Another purchase of this item is already under way on terms
        // Runtime recorded earlier. Nothing was started for this press; the
        // sheet now shows which seller that purchase is with, and holds
        // every other seller's Buy until it is done.
        pendingOfferBuys.delete(currentKey);
        recordedOfferAttempts.set(currentKey, { offer: outcome.current });
        renderOfferSheetIfShowing(listing.item);
        // The in-sheet note is rebuilt on every paint; the toast is the
        // persistent status region, so this is what gets announced.
        showToast(`${OFFER_IN_PROGRESS_COPY}.`, false);
        return;
      }
      if (outcome.kind === "complete") {
        pendingOfferBuys.delete(currentKey);
        // The card turned Open above; an item that opens only on ela.city
        // says so instead.
        if (outcome.adoption === "foreign") {
          setCardOverride(listing.item, "foreign");
        }
        if (outcome.adoption === "custody_elsewhere") {
          markListingCustodyUnresolved(listing);
        }
        if (offerSheetShowingItem(listing.item) && currentOfferListing) {
          currentOfferListing.accessState = "purchased";
          currentOfferListing.offers = [];
          if (outcome.adoption === "foreign") {
            currentOfferListing.asset = { ...currentOfferListing.asset, readability: "foreign" };
          }
          if (outcome.adoption === "custody_elsewhere") {
            currentOfferListing.custodyRoute = "unresolved";
          }
          renderOfferSheetIfShowing(listing.item);
        }
        showToast(offerCompletionMessage(outcome.adoption), false);
        await Promise.all([loadMediaData(), state.catalogLoaded ? loadCatalogItems() : Promise.resolve()]);
        render();
        return;
      }
      if (outcome.kind === "terms_changed") {
        pendingOfferBuys.delete(currentKey);
        catalogQuoteInvalidated.add(catalogLedgerKey(listing.item));
        const changedRow = catalogRowFor(listing.item.ledger, listing.item.tokenId);
        if (changedRow && Array.isArray(changedRow.offers)) {
          updateCatalogOffers(changedRow, changedRow.offers.flatMap((entry) =>
            entry.seller === offer.seller ? (outcome.current || []) : entry));
        }
        applyTermsChanged(listing, offer.seller, outcome.current);
        // The sheet may have been closed and reopened while this answer was
        // on its way, onto a fresh listing object: the terms go there too,
        // or the sheet would say "new terms" beside the old price.
        if (offerSheetShowingItem(listing.item) && currentOfferListing !== listing) {
          applyTermsChanged(currentOfferListing, offer.seller, outcome.current);
        }
        renderOfferSheetIfShowing(listing.item, { termsChangedFor: offer.seller });
        showToast(
          outcome.current === null
            ? "This offer is no longer available."
            : "The seller changed the terms. Review and confirm.",
          false,
        );
        return;
      }
      if (outcome.kind === "wallet_default") {
        // Refused before any Wallet request: this Home has no usable Wallet
        // account for the chain (D5, STAB-24). Nothing was paid; the words
        // say what to add, the sheet offers Open Wallet, and the card offers
        // Add a Wallet account.
        pendingOfferBuys.delete(currentKey);
        listing.walletMissing = true;
        if (offerSheetShowingItem(listing.item)) {
          currentOfferListing.walletMissing = true;
        }
        showToast(buyRefusalCopy(answer), true);
        renderOfferSheetIfShowing(listing.item);
        render();
        return;
      }
      if (
        outcome.kind === "own_offer"
        || outcome.kind === "already_owned"
        || outcome.kind === "asset_mismatch"
        || outcome.kind === "unbound"
        || outcome.kind === "transaction_reverted"
        || outcome.kind === "allowance_reverted"
        || outcome.kind === "transaction_cannot_land"
        || outcome.kind === "insufficient_balance"
        || outcome.kind === "insufficient_allowance"
        || outcome.kind === "insufficient_gas"
        || outcome.kind === "unsupported_protection"
        || outcome.kind === "compatibility_unverified"
        || outcome.kind === "custody_elsewhere"
      ) {
        pendingOfferBuys.delete(currentKey);
        if (outcome.kind === "already_owned") {
          listing.accessState = "purchased";
          listing.accessUnknown = false;
          if (offerSheetShowingItem(listing.item) && currentOfferListing !== listing) {
            currentOfferListing.accessState = "purchased";
            currentOfferListing.accessUnknown = false;
          }
        }
        if (outcome.kind === "custody_elsewhere") {
          markListingCustodyUnresolved(listing);
        }
        if (outcome.kind === "transaction_reverted") {
          catalogQuoteInvalidated.add(catalogLedgerKey(listing.item));
          const staleRow = catalogRowFor(listing.item.ledger, listing.item.tokenId);
          if (staleRow) {
            staleRow.offers = [];
          }
          listing.checkAvailability = true;
          listing.quoteInvalidated = true;
          for (const entry of listing.offers || []) {
            if (entry && entry.seller === offer.seller) entry._stale = true;
          }
          if (offerSheetShowingItem(listing.item) && currentOfferListing !== listing) {
            currentOfferListing.checkAvailability = true;
            currentOfferListing.quoteInvalidated = true;
            for (const entry of currentOfferListing.offers || []) {
              if (entry && entry.seller === offer.seller) entry._stale = true;
            }
          }
        }
        showToast(offerBareOutcomeMessage(outcome.kind, offer.payToken), true);
        renderOfferSheetIfShowing(listing.item);
        render();
        return;
      }
      if (outcome.kind === "unavailable") {
        // Keep an already-broadcast/reconciling purchase open so the buyer can
        // refresh its settlement state instead of assuming nothing was paid.
        if (active && (active.stage === "chain_settlement" || active.stage === "external_wallet_result")) {
          pendingOfferBuys.set(currentKey, { ...active, paused: true });
          showToast("Waiting to confirm on chain. Check Wallet or retry to refresh status.", true);
          renderOfferSheetIfShowing(listing.item);
          return;
        }
        // Runtime could not reach the market or the chain (R48). Nothing
        // was bought; the same Buy tries again.
        pendingOfferBuys.delete(currentKey);
        showToast(MARKET_UNREACHABLE_COPY, true);
        renderOfferSheetIfShowing(listing.item);
        return;
      }
      if (outcome.kind === "wait") {
        active = { ...purchase, ...outcome, key: currentKey, subject: active.subject, uncertain: false };
        if (active.stage === "external_wallet_result" || Date.now() > deadline) {
          pendingOfferBuys.set(currentKey, { ...active, paused: true });
          renderOfferSheetIfShowing(listing.item);
          return;
        }
        pendingOfferBuys.set(currentKey, active);
        renderOfferSheetIfShowing(listing.item);
        await new Promise((resolve) => { window.setTimeout(resolve, BUY_POLL_MS); });
        continue;
      }
      // failed -- a real failed purchase, including a declined or expired
      // unsigned approval, which stops polling cleanly.
      pendingOfferBuys.delete(currentKey);
      showToast(
        outcome.stage === "declined"
          ? "You declined this in your wallet."
          : outcome.stage === "expired"
          ? "Approval expired before anything was signed. Try again."
          : buyRefusalCopy(answer) || "The purchase did not finish.",
        true,
      );
      renderOfferSheetIfShowing(listing.item);
      return;
    }
  }

  // The catalog row a card names, by its ledger and token id.
  function catalogRowFor(ledger, tokenId) {
    const key = catalogLedgerKey({ ledger, tokenId });
    return state.catalog.find((row) => catalogLedgerKey(row) === key) || null;
  }

  // This Home's own listing of the same item (chain, ledger, token), if any.
  function localListingFor(item) {
    const key = cardIdentityKey(item);
    return state.mediaListings.find((listing) => listing.ledger && cardIdentityKey(listing) === key) || null;
  }

  // A copy of the item this Home can open: its own creation, an adopted
  // purchase on its shelf, or a copy a download on this page built.
  // `{mintId, contentKind}`, or null.
  function localCopyFor(item) {
    const listing = localListingFor(item);
    if (listing && (listing.accessState === "creator" || listing.accessState === "purchased")) {
      return { mintId: listing.mintId, contentKind: listing.contentKind };
    }
    return downloadedMints.get(cardIdentityKey(item)) || null;
  }

  // A download built this Home's copy: Open uses it from now on, and the
  // card stops offering Download. A row named without a chain is the same.
  function rememberLocalCopy(item, copy) {
    downloadedMints.set(cardIdentityKey(item), copy);
    for (const row of state.catalog) {
      if (!row.chainNamespace && catalogLedgerKey(row) === catalogLedgerKey(item)) {
        downloadedMints.set(cardIdentityKey(row), copy);
      }
    }
  }

  // Explore's Buy (#781 step 3). Every check runs here, after the click, in
  // this order: this Home's own records; the catalog's own offers; one
  // listing read only when the row names no offer, asset or claim. Confirm
  // then asks Runtime, which checks item, ownership, price and funds on
  // chain (`buyOffer`). The chain's own key, never an account (D14).
  async function buyCatalogItem(ledger, tokenId, { forceLive = false, manageResale = false } = {}) {
    const key = catalogLedgerKey({ ledger, tokenId });
    if (catalogListingLoading.has(key)) {
      return;
    }
    const row = catalogRowFor(ledger, tokenId);
    if (row && !forceLive) {
      const local = localListingFor(row);
      if (local && local.accessState === "creator") {
        showToast("This is your item.", false);
        openMedia(local.mintId);
        return;
      }
      const override = cardOverrides.get(row);
      // A local copy can outlive its last sale. Resolve a conflicting Buy
      // with Runtime before either opening the copy or offering a purchase.
      const copy = localCopyFor(row);
      if (override === "already_owned" || (override !== "no_access" && row.cardAction === "open" && copy)) {
        await openCatalogItem(ledger, tokenId);
        return;
      }
      manageResale = manageResale || Boolean(copy);
      if (!copy && !catalogQuoteInvalidated.has(key)) {
        const fromCatalog = offerListingFromCatalogRow(row, listingMetadata.get(itemKey(row)) || {});
        if (fromCatalog) {
          openOfferSheet(fromCatalog);
          return;
        }
      }
    }
    const actionId = newActionId();
    catalogListingLoading.add(key);
    markCatalogListingBusy(ledger, tokenId, true);
    try {
      const result = await readMarketListing({ item: { ledger, token_id: tokenId } }, actionId);
      if (result.legacy) {
        showToast("That item could not be loaded.", true);
        return;
      }
      if (result.listing.accessUnknown) {
        catalogQuoteInvalidated.add(key);
      } else {
        catalogQuoteInvalidated.delete(key);
      }
      if (row) {
        updateCatalogOffers(row, result.listing.offers);
      }
      if (manageResale) result.listing.manageResale = true;
      noteListingOnCard(result.listing);
      // The person moved on while the listing was read -- another sheet or
      // detail is open now. This late answer must not replace it.
      if (els.detailModal.classList.contains("active")) {
        return;
      }
      // An item this person owns or listed opens its sheet, which says so.
      if (!offerSheetOwnershipCopy(result.listing.accessState) && !result.listing.offers.length) {
        result.listing.checkAvailability = true;
        showToast(forceLive ? "No copies are currently listed." : NOT_FOR_SALE_COPY, false);
        openOfferSheet(result.listing);
        return;
      }
      openOfferSheet(result.listing);
    } catch (error) {
      if (!notePendingFinality(error)) {
        // `unbound` is final for this item (gateway_marketplace_listing.rs:
        // the answer "which the page never asks again"). The click's answer
        // stays on the card. A read that failed for any other reason leaves
        // Buy to try again.
        if (error?.code === "unbound") {
          setCardOverride(row || { ledger, tokenId }, "not_for_sale");
        }
        showToast(publicError(error.message, "That item could not be loaded."), true);
      }
    } finally {
      catalogListingLoading.delete(key);
      markCatalogListingBusy(ledger, tokenId, false);
      render();
    }
  }

  // Explore's Open (#781 step 4): this Home's own copy first; otherwise
  // Runtime builds one (`download_owned_copy`), which checks access on chain
  // and never pays, and the copy opens in its viewer.
  async function openCatalogItem(ledger, tokenId, actionId = newActionId()) {
    const row = catalogRowFor(ledger, tokenId);
    const copy = localCopyFor(row || { ledger, tokenId });
    if (copy) {
      openMintInViewer(copy.mintId, copy.contentKind);
      return;
    }
    const item = await catalogItemClaimFor(row, ledger, tokenId, actionId);
    if (item) {
      await downloadMarketCopy(item, { open: true, actionId });
    }
  }

  // The claim a request names: the catalog's own, else one listing read for
  // this item (the market chain was unknown when the catalog was read).
  async function catalogItemClaimFor(row, ledger, tokenId, actionId) {
    if (row && row.item) {
      return row.item;
    }
    const key = catalogLedgerKey({ ledger, tokenId });
    if (typeof currentOfferListing !== "undefined" && currentOfferListing?.item && catalogLedgerKey(currentOfferListing.item) === key) {
      return currentOfferListing.item;
    }
    if (catalogListingLoading.has(key)) {
      return null;
    }
    catalogListingLoading.add(key);
    try {
      const result = await readMarketListing({ item: { ledger, token_id: tokenId } }, actionId);
      if (result.legacy) {
        showToast("That item could not be loaded.", true);
        return null;
      }
      noteListingOnCard(result.listing);
      return result.listing.item;
    } catch (error) {
      if (!notePendingFinality(error)) {
        showToast(publicError(error.message, "That item could not be loaded."), true);
      }
      return null;
    } finally {
      catalogListingLoading.delete(key);
    }
  }

  // Download in a card's "More actions" (#781 step 8): the same request as
  // Open, saved to this Home without opening it.
  async function downloadCatalogItem(ledger, tokenId) {
    const actionId = newActionId();
    const item = await catalogItemClaimFor(catalogRowFor(ledger, tokenId), ledger, tokenId, actionId);
    if (item) {
      await downloadMarketCopy(item, { open: false, actionId });
    }
  }

  // Both Explore controls show when they are reading the listing. The flag is
  // set on whatever card controls are on screen now; `catalogActionButton`
  // reads `catalogListingLoading` so a repaint in between keeps it.
  function markCatalogListingBusy(ledger, tokenId, busy) {
    for (const node of document.querySelectorAll('[data-action="buy-listing"], [data-action="view-offers"]')) {
      if (node.dataset.ledger !== ledger || node.dataset.token !== tokenId) {
        continue;
      }
      if (busy) {
        node.setAttribute("aria-busy", "true");
        node.setAttribute("aria-disabled", "true");
      } else {
        node.removeAttribute("aria-busy");
        node.removeAttribute("aria-disabled");
      }
    }
  }

  function captureDetailReturnTarget(node, fallbackItem = null) {
    const menuTrigger = node?.closest?.(".menu")?.querySelector?.('[data-action="card-menu"]');
    const el = menuTrigger || node;
    const card = el?.closest?.(".pc2-card") || null;
    const ledger = el?.dataset?.ledger || fallbackItem?.ledger || "";
    const token = el?.dataset?.token || fallbackItem?.token || "";
    const mint = el?.dataset?.mint || fallbackItem?.mintId || "";
    const catalogKey = el?.dataset?.catalogKey || (ledger && token ? `${ledger}|${token}` : "");
    const action = el?.dataset?.action || "";
    const cardId = card?.dataset?.id || "";
    if (!ledger && !token && !mint && !catalogKey && !cardId) return null;
    return { action, ledger, token, mint, catalogKey, cardId };
  }

  function resolveDetailReturnFocus(target) {
    if (target && els.storeSections?.querySelectorAll) {
      const enabled = (node) => node && !node.disabled && typeof node.focus === "function"
        && !node.closest?.(".menu-list") && !node.closest?.("[hidden]");
      const candidates = Array.from(els.storeSections.querySelectorAll("button:enabled, a[href]"))
        .filter(enabled);
      if (target.action && target.ledger && target.token) {
        const exact = candidates.find(
          (node) => node.dataset?.action === target.action
            && node.dataset?.ledger === target.ledger
            && node.dataset?.token === target.token,
        );
        if (enabled(exact)) return exact;
      }
      if (target.ledger && target.token) {
        const itemBtn = candidates.find(
          (node) => node.dataset?.ledger === target.ledger
            && node.dataset?.token === target.token
            && node.dataset?.action !== "card-menu",
        );
        if (enabled(itemBtn)) return itemBtn;
      }
      if (target.mint) {
        const mintBtn = candidates.find(
          (node) => node.dataset?.mint === target.mint && node.dataset?.action !== "card-menu",
        );
        if (enabled(mintBtn)) return mintBtn;
      }
      const trigger = cardMenuTrigger(target.mint, target.catalogKey);
      if (enabled(trigger)) return trigger;
      if (target.cardId) {
        const cards = Array.from(els.storeSections.querySelectorAll(".pc2-card"));
        const card = cards.find((node) => node.dataset?.id === target.cardId);
        const btn = card?.querySelector?.("button:enabled, a[href]");
        if (enabled(btn)) return btn;
      }
    }
    return els.mediaTabs?.querySelector?.('[aria-selected="true"]') || els.storeSections || null;
  }

  function closeDetail({ restoreFocus = true } = {}) {
    inlinePreview.close();
    detailModels?.destroy();
    detailModels = null;
    els.detailModal.classList.remove("active");
    if (currentOfferListing) setListingPage(false);
    currentOfferListing = null;
    currentSubscribeShop = null;
    const restore = detailPreviousFocus?.dataset?.action === "card-menu"
      ? cardMenuTrigger(detailPreviousFocus.dataset.mint, detailPreviousFocus.dataset.catalogKey) : detailPreviousFocus;
    const returnTarget = detailReturnTarget;
    detailPreviousFocus = null;
    detailReturnTarget = null;
    if (!restoreFocus) return;
    if (restore && typeof restore.focus === "function" && document.contains(restore)) {
      restore.focus();
      return;
    }
    resolveDetailReturnFocus(returnTarget)?.focus?.({ preventScroll: true });
  }

  async function refreshOfferSheetItem(ledger, tokenId, { triggerAction = "", triggerButton = null, silent = false } = {}) {
    const key = catalogLedgerKey({ ledger, tokenId });
    if (catalogListingLoading.has(key)) {
      return;
    }
    const savedFocusMark = offerSheetFocusMark() || (triggerAction ? { action: triggerAction, seller: "" } : null);
    const row = catalogRowFor(ledger, tokenId);
    const actionId = newActionId();
    catalogListingLoading.add(key);
    markCatalogListingBusy(ledger, tokenId, true);
    if (triggerButton) {
      triggerButton.setAttribute("aria-busy", "true");
      triggerButton.setAttribute("aria-disabled", "true");
    }
    try {
      const result = await readMarketListing({ item: { ledger, token_id: tokenId } }, actionId);
      if (result.legacy) {
        if (!silent) showToast("That item could not be loaded.", true);
        return;
      }
      if (result.listing.accessUnknown) {
        catalogQuoteInvalidated.add(key);
      } else {
        catalogQuoteInvalidated.delete(key);
      }
      if (row) {
        updateCatalogOffers(row, result.listing.offers);
      }
      noteListingOnCard(result.listing);
      if (!offerSheetShowingItem(result.listing.item)) {
        return;
      }
      if (!offerSheetOwnershipCopy(result.listing.accessState) && !result.listing.offers.length) {
        result.listing.checkAvailability = true;
        if (!silent) showToast("No copies are currently listed.", false);
      }
      if (currentOfferListing?.manageResale) result.listing.manageResale = true;
      renderOfferSheetContent(result.listing, {});
      if (!els.detailContent.contains(document.activeElement)) {
        restoreOfferSheetFocus(savedFocusMark || { action: "close-detail", seller: "" });
      }
    } catch (error) {
      if (!notePendingFinality(error)) {
        if (error?.code === "unbound") {
          setCardOverride(row || { ledger, tokenId }, "not_for_sale");
        }
        if (!silent) showToast(publicError(error.message, "That item could not be loaded."), true);
      }
      if (triggerButton?.isConnected) {
        triggerButton.removeAttribute("aria-busy");
        triggerButton.removeAttribute("aria-disabled");
      }
      if (els.detailModal.classList.contains("active") && !els.detailContent.contains(document.activeElement)) {
        restoreOfferSheetFocus(savedFocusMark || { action: "close-detail", seller: "" });
      }
    } finally {
      catalogListingLoading.delete(key);
      markCatalogListingBusy(ledger, tokenId, false);
      render();
    }
  }

  function trapDetailFocus(event) {
    const focusables = [...els.detailContent.querySelectorAll(
      'button:not([disabled]), summary, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
    )].filter((node) => !node.closest("[hidden]") && node.offsetParent !== null && node.checkVisibility());
    if (focusables.length < 2) {
      event.preventDefault();
      focusables[0]?.focus();
      return;
    }
    const index = focusables.indexOf(document.activeElement);
    event.preventDefault();
    if (event.shiftKey) {
      focusables[index <= 0 ? focusables.length - 1 : index - 1].focus();
      return;
    }
    focusables[index >= focusables.length - 1 ? 0 : index + 1].focus();
  }

  function statusItems(app) {
    const items = [
      `Trust: ${trustLabel(app.trustState)}`,
      `Status: ${app.installed ? "Installed on this Home" : "Not installed on this Home"}`,
      app.walletConnector ? "Use: Open through Wallet"
        : `Launch: ${app.launchable ? "Open from Home available" : "Open from Home unavailable"}`,
    ];
    if (app.paymentState === "provider") {
      items.push("Supports payments");
    }
    if (app.drmState === "provider") {
      items.push("Uses protected content");
    }
    return items;
  }

  function availableActionItems(app) {
    if (app.walletConnector) {
      return [`Open the ${app.name} connection window through Wallet.`];
    }
    if (app.availableActions.length) {
      return app.availableActions.map((action) => action);
    }
    return ["No executable actions declared"];
  }

  function relationshipSection(app) {
    const items = [];
    if (app.viewerTitle) items.push(`Opens with ${app.viewerTitle}`);
    if (app.acceptedContent.length) items.push(`Accepts ${app.acceptedContent.join(", ")}`);
    if (app.dependencies.length) items.push(`Needs ${app.dependencies.join(", ")}`);
    return items.length ? listSection("Works with", items) : "";
  }

  function technicalDetails(app) {
    return app.modelCid
      ? technicalSection([app.sourceSummary, roleLabel(app.role), "Model"], [
        packageLabel(app), `Publisher: ${app.developer}`, `Content ID: ${app.modelCid}`, `${app.contentBytes.toLocaleString()} bytes`,
      ])
      : technicalSection([app.sourceSummary, roleLabel(app.role), app.capsuleType || "Unknown"], [
        signatureLabel(app), packageLabel(app), ...(app.developer ? [`Publisher: ${app.developer}`] : []),
      ]);
  }

  function technicalSection([source, role, type], rows) {
    return `
      <details class="modal-section technical-details">
        <summary class="modal-section-title">Technical details</summary>
        <div class="requirements-grid">
          <div class="requirement-item"><div class="requirement-value">${escapeHtml(source)}</div><div class="requirement-label">Source</div></div>
          <div class="requirement-item"><div class="requirement-value">${escapeHtml(role)}</div><div class="requirement-label">Role</div></div>
          <div class="requirement-item"><div class="requirement-value">${escapeHtml(type)}</div><div class="requirement-label">Type</div></div>
        </div>
        <ul class="permissions-list">
          ${rows.map((row) => `<li><span class="permission-icon">${icons.check}</span><span>${escapeHtml(row)}</span></li>`).join("")}
        </ul>
      </details>
    `;
  }

  function packageLabel(app) {
    if (app.modelCid) return "Catalog signature verified";
    return app.developer ? "Release signature verified" : "Publisher verification unavailable";
  }

  function trustLabel(stateValue) {
    const labels = {
      "cid-with-manifest-signature": "Published content and manifest signature declared",
      "local-manifest-signature": "Local manifest signature declared",
      "cid-without-manifest-signature": "Published content declared",
      "local-dev": "Local app",
    };
    return labels[stateValue] || "Not declared";
  }

  function signatureLabel(app) {
    const labels = {
      "manifest-signature-declared": "Manifest signature declared",
      "no-manifest-signature": "Manifest signature not declared",
    };
    return labels[app.signatureState] || "Manifest signature status unavailable";
  }

  function openApp(appId) {
    const app = state.apps.find((candidate) => candidate.id === appId);
    if (!app || !app.launchable || !app.launchTarget) {
      return;
    }
    if (window.top === window || !homeParentOrigin) {
      showToast("Open Marketplace from Home to launch apps.", true);
      return;
    }
    window.top.postMessage({
      type: "home:open-target",
      target: app.walletConnector ? "wallet" : app.launchTarget,
      ...(app.walletConnector ? { query: { connect: app.id } } : {}),
      homeToken,
    }, homeParentOrigin);
  }

  // Open a copy this Home now holds, in the viewer its kind needs: the kind
  // Runtime states for the copy it just built, the same rule a shelf
  // listing's own `content_kind` follows.
  function openMintInViewer(mintId, contentKind) {
    if (state.mediaListings.some((entry) => entry.mintId === mintId)) {
      openMedia(mintId);
      return;
    }
    if (window.top === window || !homeParentOrigin) {
      showToast("Open Apps from Home to open items.", true);
      return;
    }
    window.top.postMessage({
      type: "home:open-target",
      target: viewerForListing({ contentKind }),
      query: { mint_id: mintId },
      homeToken,
    }, homeParentOrigin);
  }

  function openMedia(mintId) {
    if (!RUNTIME_CUSTODY_MINT_ID.test(mintId)) {
      return;
    }
    // The viewer follows the item, not the surface it was opened from. Every
    // item used to go to the player, so a picture arrived at a video frame.
    // A copy a download built is on no shelf: `openMintInViewer` opens it
    // by the kind its download named.
    const listing = state.mediaListings.find((entry) => entry.mintId === mintId);
    if (!listing) {
      return;
    }
    if (window.top === window || !homeParentOrigin) {
      showToast("Open Marketplace from Home to open items.", true);
      return;
    }
    window.top.postMessage({
      type: "home:open-target",
      target: viewerForListing(listing),
      query: { mint_id: mintId },
      homeToken,
    }, homeParentOrigin);
  }

  // A shared asset link reaches Runtime as a `token_uri` start (task-9-brief).
  // `legacy_listing: true` is a listing link Runtime still recognises by the
  // old path, and that path is unchanged: it fetches the package and
  // verifies its metadata, its chain record and its content before the item
  // appears on this Home's own shelf. Anything else is a live
  // `ListingObject`, which opens the offer sheet instead -- nothing here
  // decides that an item is genuine either way.
  async function importListing(value) {
    const start = marketListingStartFromInput(value);
    if (!start) {
      els.importInput.setAttribute("aria-invalid", "true");
      showToast("That does not look like a listing link.", true, els.importInput);
      return;
    }
    if (importInFlight) {
      return;
    }
    importInFlight = true;
    els.importSubmit.disabled = true;
    els.importSubmit.setAttribute("aria-busy", "true");
    try {
      const actionId = newActionId();
      const result = await readMarketListing(start, actionId);
      if (result.legacy) {
        const link = start.token_uri;
        if (!link) {
          showToast("That item could not be loaded.", true);
          return;
        }
        const normalizedUri = legacyListingUriFromLink(link);
        const importAnswer = await postObjectProvider("import_runtime_custody", { listing_uri: normalizedUri }, actionId);
        els.importInput.value = "";
        showToast("Listing added.", false);
        await loadMediaData();
        const importedMintId = String(importAnswer?.mint_id || importAnswer?.content_security?.mint_id || "");
        // Other items may arrive during the refresh. Use the verified mint,
        // or the exact package URI only when the import omitted the mint.
        const matches = state.mediaListings.filter((item) =>
          importedMintId ? item.mintId === importedMintId : item.listingUri === normalizedUri,
        );
        const imported = matches.length === 1 ? matches[0] : null;
        if (imported && (imported.accessState === "available" || imported.accessState === "purchased")
            && imported.ledger && imported.tokenId
            && typeof readMarketListing === "function" && typeof openOfferSheet === "function") {
          try {
            const followUp = await readMarketListing(
              { item: { ledger: imported.ledger, token_id: imported.tokenId } },
              newActionId(),
            );
            if (!followUp.legacy) {
              noteListingOnCard(followUp.listing);
              openOfferSheet(followUp.listing);
            }
          } catch {
            // Keep the verified shelf card when live market offers cannot be read yet.
          }
        }
        return;
      }
      els.importInput.value = "";
      noteListingOnCard(result.listing);
      openOfferSheet(result.listing);
    } catch (error) {
      if ((error?.code === "custody_elsewhere" || error?.answer?.code === "custody_elsewhere")
          && typeof showConnectPoolForImport === "function") {
        showConnectPoolForImport(value);
        return;
      }
      showToast(publicError(error.message, "That listing could not be added."), true);
    } finally {
      importInFlight = false;
      els.importSubmit.disabled = false;
      els.importSubmit.removeAttribute("aria-busy");
      render();
    }
  }

  function showConnectPoolForImport(link) {
    if (currentOfferListing) closeDetail({ restoreFocus: false });
    inlinePreview.close();
    detailModels?.destroy();
    detailModels = null;
    currentOfferListing = null;
    pendingImportLink = String(link || "").trim();
    detailPreviousFocus = document.activeElement;
    detailReturnTarget = captureDetailReturnTarget(detailPreviousFocus);
    els.detailContent.innerHTML = `
      <header class="modal-header">
        <span class="app-icon gradient-blue modal-icon-size" aria-hidden="true">${icons.package}</span>
        <div class="modal-title-section">
          <div class="modal-title">Connect hosting pool</div>
          <div class="modal-developer">Required to read listings from the shared pool</div>
        </div>
        <button class="modal-close" type="button" data-action="close-detail" aria-label="Close">${icons.close}</button>
      </header>
      <div class="modal-body">
        <p class="store-inline-note offer-terms-note">To open this shared listing, this Home needs to connect to its hosting pool first. After you approve with your passkey, Marketplace will open the listing automatically.</p>
      </div>
      <footer class="modal-footer">
        <div class="modal-footer-price"></div>
        <div class="modal-footer-actions">
          <button class="modal-btn primary" type="button" data-action="connect-default-pool" data-retry-import="true">Connect default hosting pool</button>
          <button class="modal-btn secondary" type="button" data-action="close-detail">Close</button>
        </div>
      </footer>
    `;
    bindAppActions(els.detailContent);
    els.detailModal.classList.add("active");
    els.detailContent.querySelector("[data-action='close-detail']")?.focus();
  }

  // `catalogRequest`: the caller is the catalog approval notice. Inbox then
  // opens on the market catalog request. Without a named request Inbox opens
  // on whichever request is first, which can be another app's.
  function openInboxFromMarketplace(requestId = "", { catalogRequest = false } = {}) {
    if (window.top === window || !homeParentOrigin) {
      showToast("Open Marketplace from Home to open Inbox.", true);
      return;
    }
    const cleanId = typeof requestId === "string" ? requestId.trim() : "";
    const query = catalogRequest
      ? { notification_id: MARKET_CATALOG_INBOX_REQUEST }
      : /^[a-zA-Z0-9._-]{1,128}$/.test(cleanId)
      ? { notification_id: `wallet-approval-request:${cleanId}` }
      : undefined;
    window.top.postMessage({
      type: "home:open-target",
      target: "inbox",
      ...(query ? { query } : {}),
      homeToken,
    }, homeParentOrigin);
  }

  // The old import path only ever recognised `elastos://`. Both schemes name
  // the same folder CID (D4), so this keeps sending that path exactly the
  // link shape it has always required, whichever scheme a person pasted.
  function legacyListingUriFromLink(link) {
    return `elastos://${link.replace(/^(?:elastos|ipfs):\/\//, "")}`;
  }

  // Only a typed wait can continue the same payment. If the answer was lost
  // or unreadable, a new buy could start a second attempt. Check custody first.
  async function buyMedia(mintId, resume = false) {
    if (!RUNTIME_CUSTODY_MINT_ID.test(mintId)) {
      showToast("This item cannot be bought.", true);
      return;
    }
    const pending = pendingMediaBuys.get(mintId);
    if (pending && !pending.paused && pending.kind !== "declined") {
      return;
    }
    if (pending?.checkOnly) {
      setBuyState(mintId, { ...pending, checking: true, paused: false });
      const listings = await loadMediaData(mintId);
      const record = listings?.find((entry) => entry.mintId === mintId);
      const owned = record?.accessState === "purchased" && !record.purchaseInFlight;
      // Runtime owns the attempt. Only an explicit idle result restores
      // the normal confirmation path. A status check never submits a buy.
      const available = !pending.confirmed && record?.accessState === "available"
        && typeof record.purchaseInFlight === "boolean";
      if (owned || available) {
        pendingMediaBuys.delete(mintId);
        showToast(owned ? "You have access to this item."
          : record.purchaseInFlight ? "Your purchase is in progress. Select Continue to resume."
          : "No purchase in progress. Check Wallet before trying again.");
        render();
      } else {
        setBuyState(mintId, pending);
        showToast(pending.confirmed ? "Purchase confirmed. Check status to refresh access."
          : "Payment status is still unknown. Check your wallet before you try again.", !pending.confirmed);
      }
      return;
    }
    if (!currentBuyListing(mintId, resume)) {
      showToast("The listing changed. Check the current offer.", true);
      return;
    }
    setBuyState(mintId, { kind: "waiting", stage: "", awaitsPerson: false, connectorId: "" });
    const deadline = Date.now() + BUY_POLL_BUDGET_MS;
    try {
      for (;;) {
        try {
          const answer = await postObjectProvider("buy", { mint_id: mintId });
          if (!isCustodyPurchaseComplete(answer, mintId)) {
            setBuyState(mintId, { kind: "waiting", paused: true, uncertain: true, checkOnly: true });
            showToast("Payment status is unknown. Check status before trying again.", true);
            return;
          }
          showToast("Purchase confirmed.", false);
          const listings = await loadMediaData(mintId);
          if (listings?.some((entry) => entry.mintId === mintId && entry.accessState === "purchased")) {
            pendingMediaBuys.delete(mintId);
          } else {
            setBuyState(mintId, { kind: "waiting", paused: true, confirmed: true, checkOnly: true });
          }
          return;
        } catch (error) {
          const current = pendingMediaBuys.get(mintId) || { kind: "waiting", stage: "", awaitsPerson: false, connectorId: "" };
          const lostResponse = !error?.answer || typeof error.answer !== "object" || Object.keys(error.answer).length === 0;
          const outcome = buyOutcomeFromAnswer(error?.answer);
          const typedRefusal = !lostResponse && (
            Boolean(buyRefusalCopy(error.answer))
            || !["failed", "unavailable", "wait", "complete"].includes(parseBuyOfferAnswer(error.answer).kind)
          );
          if (lostResponse || (Boolean(current.stage) && outcome.kind === "failed" && !outcome.stage && !typedRefusal)) {
            setBuyState(mintId, { kind: "waiting", paused: true, uncertain: true, checkOnly: true });
            showToast("Connection lost while checking this purchase. Check status before trying again.", true);
            return;
          }
          if (outcome.kind === "failed") {
            pendingMediaBuys.delete(mintId);
            showToast(buyRefusalCopy(error.answer) || publicError(error.message, "The purchase did not finish."), true);
            return;
          }
          if (outcome.kind === "declined") {
            // The person answered. Nothing here asks again on their behalf.
            setBuyState(mintId, outcome);
            return;
          }
          if (outcome.stage === "external_wallet_result" || Date.now() > deadline) {
            setBuyState(mintId, { ...outcome, paused: true });
            return;
          }
          setBuyState(mintId, outcome);
          await new Promise((resolve) => { window.setTimeout(resolve, BUY_POLL_MS); });
        }
      }
    } finally {
      render();
    }
  }

  // Ask Runtime to build this copy again. It reads the chain to see the item is
  // theirs, fetches the metadata the token URI points at and the content the
  // listing names, and files the result where the person will find it. Nothing
  // here decides ownership, and nothing here is a second way to get a copy.
  async function downloadOwnedCopy(mintId) {
    if (!RUNTIME_CUSTODY_MINT_ID.test(mintId) || pendingDownloads.has(mintId)) {
      return;
    }
    pendingDownloads.add(mintId);
    render();
    try {
      await postObjectProvider("download_owned_copy", { mint_id: mintId });
      showToast(DOWNLOAD_SAVED_COPY, false);
    } catch (error) {
      showToast(downloadRefusalCopy(error), true);
    } finally {
      pendingDownloads.delete(mintId);
      render();
    }
  }

  // A held market item's copy, asked for by its item. Runtime reruns
  // adoption for a completed purchase, or adopts the item for an account the
  // chain grants it to without one, and then fetches the copy exactly as
  // `downloadOwnedCopy` does for a mint. It never pays, and it is refused
  // for an account the chain grants no access. A download runs for minutes
  // (the grant, the content, the copy): while it does, every control for the
  // item -- the sheet's, reopened or not, and the card's -- says so.
  // `open` is a card's Open: the copy, once built, opens in its viewer.
  // A refusal the card can show (no access, pool, no holder, ela.city) is
  // kept on the card, so its next control is the way forward.
  async function downloadMarketCopy(item, { open = false, actionId = newActionId() } = {}) {
    const key = catalogLedgerKey(item);
    if (pendingMarketDownloads.has(key)) {
      return;
    }
    pendingMarketDownloads.add(key);
    render();
    renderOfferSheetIfShowing(item);
    try {
      const answer = await postObjectProvider("download_owned_copy", { item: marketItemClaim(item) }, actionId);
      const mintId = String(answer?.mint_id || "");
      if (RUNTIME_CUSTODY_MINT_ID.test(mintId)) {
        rememberLocalCopy(item, { mintId, contentKind: answer.content_kind });
      }
      if (open && RUNTIME_CUSTODY_MINT_ID.test(mintId)) {
        openMintInViewer(mintId, answer.content_kind);
      } else {
        showToast(DOWNLOAD_SAVED_COPY, false);
      }
      if (offerSheetShowingItem(item)) {
        closeDetail();
      }
      await Promise.all([loadMediaData(), state.catalogLoaded ? loadCatalogItems() : Promise.resolve()]);
    } catch (error) {
      const code = error?.answer?.code;
      const override = overrideFromOpenRefusal(code);
      if (code === "custody_elsewhere") {
        markListingCustodyUnresolved({ item });
      } else if (override) {
        setCardOverride(item, override);
      }
      if (code === "foreign" && offerSheetShowingItem(item)) {
        // The sheet says where it opens, and offers no Open or Download.
        currentOfferListing.asset.readability = "foreign";
      }
      showToast(downloadRefusalCopy(error), true);
    } finally {
      pendingMarketDownloads.delete(key);
      render();
      renderOfferSheetIfShowing(item);
    }
  }

  function setBuyState(mintId, outcome) {
    pendingMediaBuys.set(mintId, outcome);
    render();
  }

  // The sheet and cards repaint while their buy polls. This one dialog stays
  // mounted so the text and focus survive, and holds the exact effect it opened for.
  function openPurchaseReplacement(target) {
    if (!target.isConnected) return;
    const { mint, seller } = target.dataset;
    const listing = seller ? currentOfferListing : null;
    if (seller && !listing) return;
    const readState = listing
      ? () => offerBuyStateFor(listing, seller)
      : () => pendingMediaBuys.get(mint);
    const effectId = readState()?.feeReplacementEffectId;
    const dialog = els.feeReplacementDialog;
    if (!effectId || !dialog || dialog.open) return;
    const form = dialog.querySelector("form");
    const submit = form.querySelector("button[type=submit]");
    const status = form.querySelector("[role=status]");
    form.reset();
    status.textContent = "";
    submit.disabled = false;
    const close = () => dialog.close();
    form.querySelector("[data-close-replacement]").onclick = close;
    const send = async (event) => {
      event.preventDefault();
      if (submit.disabled) return;
      if (readState()?.feeReplacementEffectId !== effectId) {
        status.textContent = "This purchase is no longer waiting for that transaction.";
        return;
      }
      const replacementHash = form.elements.replacement_hash.value.trim();
      if (!/^0x[0-9a-fA-F]{64}$/.test(replacementHash)) {
        status.textContent = "Enter a transaction hash with 0x followed by 64 hexadecimal characters.";
        return;
      }
      submit.disabled = true;
      status.textContent = "Checking the replacement transaction…";
      try {
        const response = await fetch("/api/apps/protected-content/fee-replacement", {
          method: "POST",
          headers: { "content-type": "application/json", "x-elastos-home-token": homeToken },
          body: JSON.stringify({ effect_id: effectId, replacement_hash: replacementHash }),
        });
        const body = await response.json();
        if (!response.ok || body.status !== "verified") {
          if (form.onsubmit !== send || !dialog.open) return;
          status.textContent = feeReplacementStatusCopy(body);
          submit.disabled = false;
          return;
        }
      } catch {
        if (form.onsubmit !== send || !dialog.open) return;
        status.textContent = feeReplacementStatusCopy(null);
        submit.disabled = false;
        return;
      }
      if (form.onsubmit !== send || !dialog.open) return;
      close();
      const waiting = readState();
      if (waiting?.feeReplacementEffectId === effectId) {
        showToast("Replacement verified. Checking the purchase…", false);
      }
      if (waiting?.feeReplacementEffectId === effectId && waiting.paused) {
        if (listing) void buyOffer(listing, waiting.offer);
        else void buyMedia(mint, true);
      }
    };
    form.onsubmit = send;
    dialog.onclose = () => {
      if (dialog.open) return;
      if (target.isConnected) {
        target.focus();
      } else if (!listing || offerSheetShowingItem(listing.item)) {
        const next = [...document.querySelectorAll("[data-action='replace-buy-hash']")].find(
          (node) => node.dataset.mint === mint && node.dataset.seller === seller,
        );
        (next || (listing ? els.detailContent.querySelector("[data-action='close-detail']") : null))?.focus();
      }
    };
    dialog.showModal();
  }

  // The Subscribe sheet: the channel's plans, each paid through Runtime.
  // Like the offer sheet, it opens on its own Close, never on a payment.
  function openSubscribeSheet(address) {
    const shop = state.shops.find((entry) => entry.address === address);
    if (!shop || shop.state !== "none") {
      return;
    }
    detailPreviousFocus = document.activeElement;
    currentSubscribeShop = shop;
    renderSubscribeSheet(shop);
    els.detailModal.classList.add("active");
    els.detailContent.querySelector("[data-action='close-detail']")?.focus();
  }

  function subscribeView(key) {
    return {
      pending: pendingSubscriptions.get(key) || null,
      recorded: recordedSubscriptions.get(key) || null,
      note: subscribeNotes.get(key) || "",
      walletMissing: subscribeWalletMissing.has(key),
    };
  }

  function renderSubscribeSheet(shop) {
    els.detailContent.innerHTML = subscribeSheetMarkup(shop, subscribeView(shop.address), {
      formatPrice: formatMoney,
      stateLabel: subscribeStateLabel,
      closeIcon: icons.close,
    });
    bindAppActions(els.detailContent);
  }

  // The channel as the page shows it now: a Refresh replaces every channel
  // object, and an answer must land on the card the person sees.
  function liveShop(shop) {
    return state.shops.find((entry) => entry.address === shop.address) || shop;
  }

  function renderSubscribeSheetIfShowing(address) {
    if (currentSubscribeShop?.address === address && els.detailModal.classList.contains("active")) {
      currentSubscribeShop = liveShop(currentSubscribeShop);
      renderSubscribeSheet(currentSubscribeShop);
    }
  }

  function subscribeStateLabel(busy) {
    return busy.stage === "access_evidence" ? "Almost subscribed..." : buyStateLabel(busy);
  }

  // A subscription is final once the chain reports it; the card says so at
  // once, as the index may take time to report it.
  function markShopState(shop, shopState) {
    liveShop(shop).state = shopState;
    subscribeNotes.delete(shop.address);
    subscribeWalletMissing.delete(shop.address);
    if (currentSubscribeShop?.address === shop.address) {
      closeDetail();
    }
    render();
  }

  // Mirrors `buyOffer`: one click is one action id for every poll of it,
  // the same poll budget, and Check status resumes the same request. A
  // running or recorded subscription of the channel holds every other plan.
  async function subscribeToPlan(shop, plan) {
    const key = shop.address;
    const pending = pendingSubscriptions.get(key);
    if (pending && (!pending.paused || pending.planId !== plan.planId)) return;
    const recorded = recordedSubscriptions.get(key);
    if (!pending && recorded && recorded.planId !== plan.planId) return;
    // Continue sends exactly the recorded terms, which is what resumes it.
    const body = pending?.body || subscribePlanRequestBody(key, recorded || plan);
    const actionId = newActionId();
    let active = { planId: plan.planId, body, kind: "wait", stage: "", awaitsPerson: false, connectorId: "" };
    subscribeNotes.delete(key);
    pendingSubscriptions.set(key, active);
    renderSubscribeSheetIfShowing(key);
    const deadline = Date.now() + BUY_POLL_BUDGET_MS;
    while (pendingSubscriptions.get(key) === active) {
      let answer;
      try {
        answer = await postObjectProvider("subscribe_plan", body, actionId);
      } catch (error) {
        answer = error.answer;
      }
      if (pendingSubscriptions.get(key) !== active) return;
      const outcome = parseSubscribePlanAnswer(answer);
      if (outcome.kind === "wait") {
        active = { ...active, ...outcome };
        const paused = active.stage === "external_wallet_result" || Date.now() > deadline;
        pendingSubscriptions.set(key, paused ? { ...active, paused: true } : active);
        renderSubscribeSheetIfShowing(key);
        if (paused) return;
        await new Promise((resolve) => { window.setTimeout(resolve, BUY_POLL_MS); });
        continue;
      }
      pendingSubscriptions.delete(key);
      if (outcome.kind !== "attempt_in_progress") {
        recordedSubscriptions.delete(key);
      }
      subscribeOutcome(shop, plan, outcome, answer);
      return;
    }
  }

  function subscribeOutcome(closureShop, plan, outcome, answer) {
    const shop = liveShop(closureShop);
    const key = shop.address;
    if (outcome.kind === "complete" || outcome.kind === "already_subscribed") {
      showToast(outcome.kind === "complete"
        ? `Subscribed to ${shop.name || "the channel"}.`
        : "You are already subscribed to this channel.", false);
      markShopState(shop, "subscribed");
      return;
    }
    if (outcome.kind === "own_channel") {
      showToast("This is your own channel.", false);
      markShopState(shop, "owned");
      return;
    }
    if (outcome.kind === "terms_changed") {
      const index = shop.plans.findIndex((entry) => entry.planId === plan.planId);
      const changed = index === -1 ? null : planWithCurrentTerms(shop.plans[index], outcome.current);
      if (index !== -1) {
        shop.plans = changed
          ? shop.plans.map((entry, at) => (at === index ? changed : entry))
          : shop.plans.filter((_, at) => at !== index);
      }
      subscribeNotes.set(key, changed
        ? "The channel changed this plan. Review and subscribe."
        : "This plan is no longer offered.");
      showToast(subscribeNotes.get(key), false);
      renderSubscribeSheetIfShowing(key);
      render();
      return;
    }
    if (outcome.kind === "attempt_in_progress") {
      recordedSubscriptions.set(key, outcome.current);
      subscribeNotes.set(key, "A subscription to this channel is already under way. Continue it to finish.");
      showToast(subscribeNotes.get(key), false);
      renderSubscribeSheetIfShowing(key);
      return;
    }
    if (outcome.kind === "wallet_default") {
      subscribeWalletMissing.add(key);
      subscribeNotes.set(key, buyRefusalCopy(answer));
      showToast(buyRefusalCopy(answer), true);
      renderSubscribeSheetIfShowing(key);
      return;
    }
    subscribeWalletMissing.delete(key);
    const message = outcome.kind === "channel_unavailable"
      ? "This channel does not take subscriptions right now."
      : outcome.kind === "unavailable"
        ? MARKET_UNREACHABLE_COPY
        : outcome.stage === "declined"
          ? "You declined this in your wallet."
          : buyRefusalCopy(outcome.kind === "failed" ? answer : { code: outcome.kind }, payTokenSymbol(plan.payToken))
            || "The subscription did not finish.";
    showToast(message, true);
    renderSubscribeSheetIfShowing(key);
  }

  // The channel's own page on ela.city, through Home's link sheet, which
  // shows the address before anything opens.
  function openChannelOnElaCity(address) {
    const url = elaCityChannelUrl(address);
    if (!url) {
      return;
    }
    if (window.top === window || !homeParentOrigin) {
      showToast("Open Marketplace from Home to open web links.", true);
      return;
    }
    window.top.postMessage({ type: "home:open-external", url, homeToken }, homeParentOrigin);
  }

  function openWalletForApproval() {
    if (window.top === window || !homeParentOrigin) {
      showToast("Open Apps from Home to reach your wallet.", true);
      return;
    }
    window.top.postMessage({
      type: "home:open-target",
      target: "wallet",
      homeToken,
    }, homeParentOrigin);
  }

  function requestHomePasskeyStepUp(operation, request) {
    return new Promise((resolve, reject) => {
      if (!homeToken || !homeParentOrigin || !window.top || window.top === window) {
        reject(new Error("Open Marketplace from Home to confirm this action."));
        return;
      }
      const requestId = window.crypto?.randomUUID?.()
        || `passkey-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      const finish = (error, token) => {
        window.removeEventListener("message", receive);
        window.clearTimeout(timer);
        if (error) reject(error);
        else resolve(token);
      };
      const receive = (event) => {
        if (event.origin !== homeParentOrigin || event.source !== window.top) return;
        const result = event.data;
        if (
          result?.type !== "elastos.home.passkey-step-up.result/v1" ||
          result.requestId !== requestId
        ) return;
        const stepUpToken = typeof result.stepUpToken === "string" ? result.stepUpToken.trim() : "";
        const expectedKeys = stepUpToken
          ? ["requestId", "stepUpToken", "type"]
          : ["error", "requestId", "type"];
        const actualKeys = result && typeof result === "object" && !Array.isArray(result)
          ? Object.keys(result).sort()
          : [];
        if (
          actualKeys.length !== expectedKeys.length ||
          !actualKeys.every((key, index) => key === expectedKeys[index])
        ) {
          finish(new Error("Passkey confirmation returned an invalid result."));
          return;
        }
        finish(
          stepUpToken ? null : new Error(result.error || "Passkey confirmation was refused."),
          stepUpToken,
        );
      };
      window.addEventListener("message", receive);
      const timer = window.setTimeout(
        () => finish(new Error("Passkey confirmation timed out.")),
        120000,
      );
      window.top.postMessage({
        type: "elastos.home.passkey-step-up.request/v1",
        homeToken,
        operation,
        request,
        requestId,
      }, homeParentOrigin);
    });
  }

  function clearCustodyOverride(ledger, tokenId) {
    const key = catalogLedgerKey({ ledger, tokenId });
    for (const row of state.catalog) {
      if (catalogLedgerKey(row) === key && cardOverrides.get(row) === "custody_elsewhere") {
        cardOverrides.clear(row);
      }
    }
    if (currentOfferListing && catalogLedgerKey(currentOfferListing.item) === key) {
      cardOverrides.clear(currentOfferListing.item);
      delete currentOfferListing.custodyRoute;
      renderOfferSheetIfShowing(currentOfferListing.item);
    }
  }

  async function connectDefaultHostingPool(
    ledger,
    tokenId,
    { retryImport = false, continueOffer = null } = {},
  ) {
    if (defaultPoolConnectPending) return false;
    defaultPoolConnectPending = true;
    const request = { schema: DEFAULT_POOL_CONNECT_SCHEMA };
    let connected = false;
    try {
      const stepUpToken = await requestHomePasskeyStepUp(DEFAULT_POOL_CONNECT_OPERATION, request);
      const response = await fetch(DEFAULT_POOL_CONNECT_API, {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/json",
          "x-elastos-home-token": homeToken,
        },
        body: JSON.stringify({ ...request, step_up_token: stepUpToken }),
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok || body.configured !== true) {
        if (body.code === "custom_pool_configured") {
          state.defaultPoolStatus = "custom_pool";
        }
        throw new Error(body.detail || body.error || "The default hosting pool could not be connected.");
      }
      connected = true;
      state.defaultPoolStatus = "ready";
      if (ledger && tokenId) {
        clearCustodyOverride(ledger, tokenId);
      }
      render();
      showToast(body.connected === true ? "Default hosting pool connected." : "This Home already uses the default hosting pool.", false);
      if (retryImport && pendingImportLink) {
        const retryLink = pendingImportLink;
        pendingImportLink = "";
        if (els.detailModal.classList.contains("active") && !currentOfferListing) {
          closeDetail();
        }
        await importListing(retryLink);
        return true;
      }
    } catch (error) {
      showToast(String(error?.message || "The default hosting pool could not be connected."), true);
      return false;
    } finally {
      defaultPoolConnectPending = false;
    }
    if (connected && continueOffer) {
      await buyOffer(continueOffer.listing, continueOffer.offer);
      return true;
    }
    if (connected && ledger && tokenId && currentOfferListing && catalogLedgerKey(currentOfferListing.item) === catalogLedgerKey({ ledger, tokenId })) {
      try {
        const refreshed = await readMarketListing({ item: { ledger, token_id: tokenId } }, newActionId());
        if (!refreshed.legacy && refreshed.listing && offerSheetShowingItem(refreshed.listing.item)) {
          const savedMark = offerSheetFocusMark();
          noteListingOnCard(refreshed.listing);
          renderOfferSheetContent(refreshed.listing, {});
          if (!els.detailContent.contains(document.activeElement)) {
            restoreOfferSheetFocus(savedMark || { action: "close-detail", seller: "" });
          }
        }
      } catch {
        // Leave toast visible; clicking the item again retries with the connected pool.
      }
    }
    return connected;
  }

  function bindAppActions(root) {
    bindRasterIconFallbacks(root);
    root.querySelectorAll(".pc2-card .card-body").forEach((body) => {
      if (body.dataset.cardBodyBound === "true") {
        return;
      }
      body.dataset.cardBodyBound = "true";
      body.addEventListener("click", (event) => {
        if (event.target.closest(".menu, button, a, input, select")) {
          return;
        }
        const primary = body.closest(".pc2-card")?.querySelector(
          '.card-actions > button[data-action]:not([disabled])',
        );
        primary?.click();
      });
    });
    root.querySelectorAll("[data-action]").forEach((node) => {
      if (node.dataset.bound === "true") {
        return;
      }
      node.dataset.bound = "true";
      node.addEventListener("click", (event) => {
        const target = event.currentTarget;
        const action = target.dataset.action;
        const appId = target.dataset.app;
        if (action !== "detail") {
          event.stopPropagation();
        }
        if (action === "detail" || action === "model-detail") {
          if (target instanceof HTMLElement) {
            target.focus();
          }
          showAppDetail(appId);
        }
        if (action === "shared-detail") {
          if (target instanceof HTMLElement) {
            target.focus();
          }
          showSharedModelDetail(target.dataset.offer);
        }
        if (action === "open") {
          closeDetail();
          openApp(appId);
        }
        if (action === "retry") {
          state.appLoading = true;
          state.appLoadError = null;
          renderSurfaceState();
          loadCatalogData()
            .then(render)
            .catch((error) => {
              showToast(publicError(error.message, "Couldn’t load apps."), true);
            });
        }
        if (action === "retry-media") {
          state.mediaLoading = true;
          state.mediaLoadError = null;
          renderSurfaceState();
          loadMediaData()
            .then(render)
            .catch((error) => {
              showToast(publicError(error.message, "Couldn’t load your items."), true);
            });
        }
        if (action === "refresh-media") {
          refreshMediaSurface(target);
        }
        if (action === "play-preview") {
          const inlineStage = els.detailModal.contains(target) ? target.closest(".offer-preview-stage") : null;
          if (inlineStage) {
            void inlinePreview.play(target, inlineStage, currentOfferListing ? marketItemKey(currentOfferListing.item) : "");
          } else {
            const card = target.closest(".pc2-card");
            const actionEl = card?.querySelector("[data-ledger][data-token]");
            const ledger = actionEl?.dataset.ledger || "";
            const tokenId = actionEl?.dataset.token || "";
            if (ledger && tokenId) {
              pendingAutoplayPreviewKey = catalogLedgerKey({ ledger, tokenId });
              buyCatalogItem(ledger, tokenId, { forceLive: true });
            } else {
              void previewDialog.play(target);
            }
          }
        }
        if (action === "retry-market") {
          if (state.catalogLoading) {
            return;
          }
          const reading = loadCatalogItems();
          renderSections();
          reading.then(() => {
            render();
            // The button that was pressed is gone; focus goes to the one that
            // replaced it, or to the tab this surface belongs to.
            const next = els.storeSections.querySelector("[data-action='retry-market']")
              || els.mediaTabs.querySelector("[data-media-tab='explore']");
            next?.focus();
          });
        }
        if (action === "card-menu") {
          // One menu open at a time, and the control says which state it is
          // in so a screen reader is told the same thing the arrow shows.
          const open = target.getAttribute("aria-expanded") === "true";
          closeCardMenus();
          if (!open) openCardMenu(target);
        }
        if (action === "open-creator") {
          openApp(CREATOR_CAPSULE_ID);
        }
        if (action === "shops-filter") {
          applyShopsFilter(target.dataset.shopsFilter, {
            clearSearch: target.dataset.clearSearch === "true",
          });
        }
        if (action === "open-inbox") {
          openInboxFromMarketplace(target.dataset.requestId || "", {
            catalogRequest: target.dataset.inboxRequest === "catalog",
          });
        }
        if (action === "explore-filter") {
          state.exploreFilter = String(target.dataset.filter || "all");
          // On the market's shelf a kind is asked of the market, and shown
          // whole, with its next page a button away.
          state.exploreGroup = catalogShelf() && state.exploreFilter !== "all" ? state.exploreFilter : "";
          if (catalogShelf()) {
            loadCatalogItems().then(render);
          }
          renderSections();
        }
        if (action === "explore-all") {
          state.exploreGroup = "";
          if (catalogShelf()) {
            state.exploreFilter = "all";
            loadCatalogItems().then(render);
          }
          renderSections();
        }
        if (action === "explore-load-more") {
          loadMoreCatalog();
        }
        if (action === "retry-shops") {
          loadShopsData().then(render).catch((error) => {
            showToast(publicError(error.message, "Couldn’t load channels."), true);
          });
        }
        if (action === "approve-shops") {
          if (state.shopsAwaitingApproval) {
            loadShopsData().then(render).catch((error) => {
              showToast(publicError(error.message, "Couldn’t load channels."), true);
            });
            return;
          }
          state.shopsAwaitingApproval = true;
          openInboxFromMarketplace();
          renderSections();
        }
        if (action === "see-all") {
          selectDestination(target.dataset.destination);
        }
        if (action === "buy-media") {
          showBuyConfirmation(target.dataset.mint);
        }
        if (action === "confirm-buy") {
          const mintId = target.dataset.mint;
          closeDetail();
          buyMedia(mintId);
        }
        if (action === "open-wallet") {
          openWalletForApproval();
        }
        if (action === "refresh-earnings" || action === "check-earnings-status") {
          void loadEarningsData().then(render);
        }
        if (action === "withdraw-earnings") {
          void submitEarningsWithdraw(target);
        }
        if (action === "check-resale-status" && currentOfferListing) {
          void loadResaleTerms(currentOfferListing.item.ledger, currentOfferListing.item.tokenId, currentOfferListing.asset?.title || "", { force: true });
        }
        if (action === "edit-resale-listing" && currentOfferListing) {
          const ui = resaleUiState(resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId));
          ui.editing = true;
          ui.error = "";
          renderOfferSheetContent(currentOfferListing);
        }
        if (action === "cancel-resale-edit" && currentOfferListing) {
          const ui = resaleUiState(resaleKey(currentOfferListing.item.ledger, currentOfferListing.item.tokenId));
          ui.editing = false;
          ui.error = "";
          renderOfferSheetContent(currentOfferListing);
        }
        if (action === "resume-resale-list" && currentOfferListing) {
          void submitResaleList(currentOfferListing, { resumePending: true });
        }
        if (action === "cancel-resale-listing" || action === "resume-resale-cancel") {
          if (currentOfferListing) {
            void submitResaleCancel(currentOfferListing);
          }
        }
        if (action === "revoke-resale-permission" || action === "resume-resale-revoke") {
          if (currentOfferListing) {
            void submitResaleRevoke(currentOfferListing);
          }
        }
        if (action === "connect-default-pool") {
          void connectDefaultHostingPool(target.dataset.ledger, target.dataset.token, {
            retryImport: target.dataset.retryImport === "true",
          });
        }
        if (action === "share-listing") {
          showShareListing(target.dataset.mint);
        }
        if (action === "resume-buy") {
          buyMedia(target.dataset.mint, true);
        }
        if (action === "replace-buy-hash") {
          openPurchaseReplacement(target);
        }
        if (action === "download-copy") {
          downloadOwnedCopy(target.dataset.mint);
        }
        if (action === "download-market-copy") {
          // The sheet names the item it is showing.
          if (els.detailContent.contains(target) && currentOfferListing) {
            downloadMarketCopy(currentOfferListing.item);
          }
        }
        if (action === "download-catalog-copy") {
          leaveCardMenu(target);
          downloadCatalogItem(target.dataset.ledger, target.dataset.token);
        }
        if (action === "open-media") {
          openMedia(target.dataset.mint);
        }
        if (action === "buy-listing" || action === "view-offers" || action === "list-catalog-item") {
          leaveCardMenu(target);
          if (els.detailContent.contains(target)) closeDetail();
          buyCatalogItem(target.dataset.ledger, target.dataset.token, {
            forceLive: action !== "buy-listing",
            manageResale: action === "list-catalog-item",
          });
        }
        if (action === "check-access" || action === "refresh-availability") {
          leaveCardMenu(target);
          if (els.detailContent.contains(target)) {
            void refreshOfferSheetItem(target.dataset.ledger, target.dataset.token, {
              triggerAction: action,
              triggerButton: target,
            });
            return;
          }
          buyCatalogItem(target.dataset.ledger, target.dataset.token, { forceLive: true });
        }
        if (action === "open-catalog-item") {
          leaveCardMenu(target);
          openCatalogItem(target.dataset.ledger, target.dataset.token);
        }
        if (action === "subscribe-channel") {
          openSubscribeSheet(target.dataset.shop);
        }
        if (action === "subscribe-plan" && currentSubscribeShop) {
          const plan = sheetPlans(currentSubscribeShop, subscribeView(currentSubscribeShop.address))
            .find((entry) => String(entry.planId) === target.dataset.plan);
          if (plan) {
            subscribeToPlan(currentSubscribeShop, plan);
          }
        }
        if (action === "open-channel-web") {
          openChannelOnElaCity(target.dataset.shop);
        }
        if (action === "open-channel") {
          state.selectedShop = String(target.dataset.shop || "");
          refreshCatalogForView();
          renderSections();
        }
        if (action === "all-channels") {
          state.selectedShop = "";
          renderSections();
        }
        if (action === "buy-offer" && currentOfferListing) {
          const seller = target.dataset.seller;
          // A purchase Runtime recorded for this seller continues on the
          // recorded terms; anything else buys the row's live offer.
          const inProgress = offerItemPurchaseInProgress(currentOfferListing);
          const offer = inProgress?.recorded && inProgress.seller === seller
            ? inProgress.recorded
            : currentOfferListing.offers.find((entry) => entry.seller === seller && !entry._gone);
          if (offer) {
            buyOffer(currentOfferListing, offer);
          }
        }
        if (action === "close-detail") {
          closeDetail();
        }
        if (action === "use-shared-model" && REMOTE_MODEL_ID.test(target.dataset.offer || "")
            && state.sharedModels.some(model => model.id === target.dataset.offer)) {
          closeDetail();
          window.top.postMessage({ type: "home:open-target", target: "assistant", query: { offer_id: target.dataset.offer }, homeToken }, homeParentOrigin);
        }
      });
      node.addEventListener("keydown", (event) => {
        if (event.target === node && (event.key === "Enter" || event.key === " ")
            && ["detail", "model-detail", "shared-detail"].includes(node.dataset.action)) {
          event.preventDefault();
          if (node.dataset.action === "shared-detail") showSharedModelDetail(node.dataset.offer);
          else showAppDetail(node.dataset.app);
        }
      });
    });
  }

  // A menu stays open only while it is being used. Anywhere else, Escape and
  // the next click close it -- including a click on the control that opened
  // it, which is what makes it a toggle.
  // A card's menu button, named by its mint or, on a catalog card, by its
  // `catalogLedgerKey`, so focus can return to it after a repaint.
  function cardMenuTrigger(mintId, catalogKey = "") {
    return Array.from(els.storeSections.querySelectorAll('[data-action="card-menu"]'))
      .find(button => (mintId && button.dataset.mint === mintId)
        || (catalogKey && button.dataset.catalogKey === catalogKey));
  }

  function openCardMenu(trigger) {
    const menu = trigger.parentElement.querySelector(".menu-list");
    menu.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
  }

  // An entry chosen in a card's menu closes it and returns focus to its
  // button, so a sheet the entry opens hands focus back there on Close.
  // A card's own main control is outside any menu and is left alone.
  function leaveCardMenu(target) {
    const trigger = target.closest?.(".menu")?.querySelector('[data-action="card-menu"]');
    if (!trigger) {
      return;
    }
    closeCardMenus();
    trigger.focus({ preventScroll: true });
  }

  function closeCardMenus() {
    document.querySelectorAll(".menu-list:not([hidden])").forEach((menu) => {
      menu.hidden = true;
    });
    document.querySelectorAll('[data-action="card-menu"][aria-expanded="true"]').forEach((control) => {
      control.setAttribute("aria-expanded", "false");
    });
  }

  function bindRasterIconFallbacks(root) {
    root.querySelectorAll(".app-icon-raster").forEach((container) => {
      if (container.dataset.iconFallbackBound === "true") {
        return;
      }
      container.dataset.iconFallbackBound = "true";
      const image = container.querySelector(".app-icon-img");
      const glyph = container.querySelector(".app-icon-glyph");
      if (!image || !glyph) {
        return;
      }
      // A cover in flight leaves the frame shimmering rather than blank: the
      // fetch goes to this Home's node and then, for anything it does not
      // already hold, out to the network, which is not instant.
      const settle = () => {
        image.removeAttribute("data-cover");
        container.classList.remove("thumb-pending");
      };
      // A cover read from the content store has no source until it arrives.
      if (image.complete && !image.dataset.contentCid) {
        settle();
      } else {
        image.addEventListener("load", settle, { once: true });
      }
      image.addEventListener("error", () => {
        settle();
        // An inline style rather than the `hidden` attribute alone. A
        // stylesheet that gives the image its own `display` outranks the
        // browser's `[hidden]` rule, which is how a dead image once stayed on
        // screen beside the glyph that replaced it -- and the design's own
        // stylesheet does exactly that, for both shapes.
        image.hidden = true;
        image.style.display = "none";
        glyph.hidden = false;
        container.classList.remove("app-icon-raster");
      });
    });
    hydrateContentImages(root, contentReader);
  }

  function emptyState(title, description, icon) {
    return `
      <div class="empty-state">
        <div class="empty-icon">${icon}</div>
        <div class="empty-title">${escapeHtml(title)}</div>
        ${description ? `<div class="empty-description">${escapeHtml(description)}</div>` : ""}
      </div>
    `;
  }

  function catalogErrorMessage(response, payload) {
    if (response.status === 404) {
      return "Apps and services are unavailable. Update ElastOS and try again.";
    }
    return publicError(payload.error || payload.message, "Apps and services could not be loaded.");
  }

  async function fetchWithTimeout(url, init = {}, timeoutMs = 15_000) {
    if (init && init.signal) {
      return fetch(url, init);
    }
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller
      ? setTimeout(() => controller.abort(), timeoutMs)
      : 0;
    try {
      return await fetch(
        url,
        controller ? { ...init, signal: controller.signal } : init,
      );
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
    }
  }

  // Diagnostic correlation only: one id per click, sent on every request the
  // click makes, so its log lines can be read together. Home-token and
  // Runtime checks own authority.
  function newActionId() {
    return typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `action-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
  }

  async function postObjectProvider(operation, payload, actionId) {
    const timeoutMs = operation === "list_runtime_custody" ? 15_000 : 0;
    const requestInit = {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-elastos-home-token": homeToken,
        ...(actionId ? { "x-elastos-action-id": actionId } : {}),
      },
      body: JSON.stringify(payload),
    };
    const response = timeoutMs > 0 && typeof fetchWithTimeout === "function"
      ? await fetchWithTimeout(`/api/provider/object/${operation}`, requestInit, timeoutMs)
      : await fetch(`/api/provider/object/${operation}`, requestInit);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw providerFailure(response, data);
    }
    if (data && typeof data === "object" && data.status === "error") {
      throw providerFailure(response, data.error || data);
    }
    if (operation === "buy" || operation === "list_runtime_custody") {
      return data?.status === "ok" && Object.keys(data).length === 2 ? data.data : null;
    }
    return data && typeof data === "object" && "data" in data ? data.data : data;
  }

  // The sentence is for a person; the answer beside it is for this app. A
  // refusal that carries its state as data is how the app decides what to
  // offer, instead of matching words written to be read.
  function providerFailure(response, answer) {
    const failure = new Error(providerErrorMessage(response, answer));
    failure.answer = answer && typeof answer === "object" ? answer : {};
    return failure;
  }

  function providerErrorMessage(response, payload) {
    if (response.status === 404) {
      return "Protected items are unavailable. Update ElastOS and try again.";
    }
    return publicError(payload.error || payload.message, "Your items could not be loaded.");
  }

  function publicDescription(capsule) {
    const description = String(capsule.description || "").trim();
    const role = String(capsule.role || "app").toLowerCase();
    const title = publicTitle(capsule);
    if (description && !/\b(runtime|capsules?|providers?|projection|schema|derived facts?|boundary|capability surface|affordances?|host-loaded|structured home intents?)\b/i.test(description)) {
      return description;
    }
    if (role === "viewer") return `${title} opens compatible files and content.`;
    if (role === "content") return `${title} content.`;
    return `${title} app.`;
  }

  function publicTitle(capsule) {
    const role = String(capsule?.role || "app").toLowerCase();
    let title = String(capsule?.title || titleCase(capsule?.name || "App")).trim();
    title = title
      .replace(/\bDid\b/g, "DID")
      .replace(/\bIpfs\b/g, "IPFS")
      .replace(/\bGba\b/g, "GBA");
    if (role === "provider") {
      title = title.replace(/\s+(Provider|Adapter)$/i, "").trim();
    }
    return title || (role === "provider" ? "Service" : "App");
  }

  function publicError(value, fallback) {
    const message = String(value || "").trim();
    if (!message || /\b(schema|projection|provider|adapter|capability|affordance|runtime|runtime-owned|launch token|hostcall|request failed|failed to fetch|unauthorized|forbidden|[45]\d\d)\b|engine_[a-z_]+|\bcustody\b|\bpool\b|eligible storage|decrypt server/i.test(message)) {
      return fallback;
    }
    return message;
  }

  function badgeLabel(badge) {
    const labels = {
      app: "App",
      viewer: "Viewer",
      content: "Content",
      ddrm: "dDRM",
      wallet: "Wallet",
      installed: "Installed",
    };
    return labels[badge] || titleCase(badge);
  }

  function roleLabel(role) {
    const labels = { app: "App", viewer: "Viewer", content: "Content" };
    return labels[String(role || "").toLowerCase()] || "App";
  }

  function showToast(message, isError = false, source = null) {
    showToast.source = source;
    els.toast.textContent = message;
    els.toast.classList.toggle("error", isError);
    els.toast.classList.add("visible");
    window.clearTimeout(showToast.timer);
    showToast.timer = window.setTimeout(() => {
      els.toast.classList.remove("visible");
    }, 3200);
  }

  function titleCase(value) {
    return String(value || "")
      .split(/[-_\s]+/)
      .filter(Boolean)
      .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
      .join(" ");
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
})();
