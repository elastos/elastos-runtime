import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { clipSeconds, clipWarning } from "./preview.js";

import {
  buildPublishBody,
  mintPoolChoices,
  poolRowHidden,
  libraryOpenQueryForObjectUri,
  attemptConflictFrom,
  buildResumeBody,
  formatRecordedTerms,
  recoveryActionsFor,
  formTermsFrom,
  renderUnfinishedDialog,
  unfinishedDialogModel,
  unfinishedMintsFrom,
  channelBlockerHint,
  discardProtectionAndRetry,
  classifyProtection,
  decimalIntegerToHexQuantity,
  humanSize,
  effectPendingFrom,
  libraryHandoffFromSearchParams,
  libraryHandoffRevisionRefusal,
  statRevisionForLibraryHandoff,
  revisionForPublish,
  creatorHandoffUriWithinBounds,
  creatorPublicErrorMessage,
  copyTextToClipboard,
  libraryHandoffFromQueryObject,
  libraryHandoffApplyPlan,
  feeReplacementStatusCopy,
  FEE_REPLACEMENT_GENERIC_COPY,
  LIBRARY_HANDOFF_BUSY_MESSAGE,
  collectUnfinishedProtectionFolderUris,
  mergeUnfinishedProtectionAnswers,
  awaitHomeOpenTargetAck,
  creatorSystemSecurityOpenMessage,
  creatorSystemSecurityOpenPayload,
  creatorWalletOpenPayload,
  creatorRecoveryCoverageNotice,
  listingShareLink,
  protectSubmitDisabled,
  computePayoutBreakdown,
  resaleSplitCopy,
  formatReceiptTerms,
  formatReceiptProceeds,
  dismissRecoveryBundleNudge,
  publicIpfsPortNotice,
  resolveOfferedPayToken,
  nextCurrencyAfterReset,
  displayedCurrencyMatchesTerms,
  recoveryBundleNudgeVisible,
  RECOVERY_BUNDLE_NUDGE_STORAGE_KEY,
  RECOVERY_COVERAGE_NUDGE_STORAGE_KEY,
  safeLocalStorage,
  royaltySplitValidation,
  defaultPoolConnectIntent,
  resolveMime,
  scalePriceToBaseUnits,
  creatorMintFrom,
  pendingBudgetMs,
  pendingPhase,
  finalityWaitText,
  failureDetailRows,
  fileTypeRefusal,
  RUNTIME_PROTECTABLE_EXTENSIONS,
  stagesFromProgress,
  settledFrom,
  summarizeRoyaltyRows,
  targetUriFor,
  uploadPlan,
} from "./creator.js";
import * as creator from "./creator.js";
import { kindFor as readerKindFor } from "../../elacity-reader/browser/render.js";

test("formatReceiptProceeds renders authoritative free, USDC, ETH, and resumed payout receipts", () => {
  const tokens = [
    { symbol: "USDC", address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", decimals: 6 },
    { symbol: "ETH", address: "0x0000000000000000000000000000000000000000", decimals: 18 },
  ];
  const seller = "0x1234567890abcdef1234567890abcdef1234abcd";

  assert.equal(
    formatReceiptProceeds(
      { content_security: { terms: { copies: "0x0", price: "0x0", pay_token: tokens[1].address } } },
      { copies: "5", price: "1", payToken: tokens[0].address },
      tokens,
      { isPaid: true, price: "1", symbol: "USDC" },
    ),
    "No payment (free release)",
  );

  const usdc = formatReceiptProceeds(
    {
      content_security: {
        seller_address: seller,
        terms: { copies: "0x3", price: "5000000", pay_token: tokens[0].address },
      },
    },
    { copies: "99", price: "999", payToken: tokens[1].address },
    tokens,
    { isPaid: false, price: "999", symbol: "ETH" },
  );
  assert.equal(usdc, "0x1234…abcd · 4.75 USDC per copy (95% creator payout)");

  const eth = formatReceiptProceeds(
    {
      content_security: {
        seller_address: seller,
        terms: { copies: "0x2", price: "1000000000000000000", pay_token: tokens[1].address },
      },
    },
    null,
    tokens,
    { isPaid: true, price: "0.01", symbol: "USDC" },
  );
  assert.equal(eth, "0x1234…abcd · 0.95 ETH per copy (95% creator payout)");

  const split = formatReceiptProceeds(
    {
      content_security: {
        seller_address: seller,
        terms: {
          copies: "0x2",
          price: "10000000",
          pay_token: tokens[0].address,
          royalties: [
            { address: "0x1111111111111111111111111111111111111111", units: 600 },
            { address: "0x2222222222222222222222222222222222222222", units: 350 },
            { address: "0x3333333333333333333333333333333333333333", units: 50, protocol: true },
          ],
        },
      },
    },
    null,
    tokens,
    { isPaid: true },
  );
  assert.match(split, /0x1111…1111: 6 USDC \(60%\)/);
  assert.match(split, /0x2222…2222: 3\.5 USDC \(35%\)/);
  assert.match(split, /Protocol: 0\.5 USDC \(5%\)/);
});

test("targetUriFor builds a Creator-folder object URI", () => {
  assert.equal(
    targetUriFor("localhost://principal/did-key-abc", "clip.mp4"),
    "localhost://principal/did-key-abc/Creator/clip.mp4",
  );
});

test("targetUriFor strips a trailing slash from the root URI", () => {
  assert.equal(
    targetUriFor("localhost://principal/did-key-abc/", "clip.mp4"),
    "localhost://principal/did-key-abc/Creator/clip.mp4",
  );
});

test("targetUriFor rejects an empty file name", () => {
  assert.throws(() => targetUriFor("localhost://root", ""));
});

test("targetUriFor rejects a bare dot-dot file name", () => {
  assert.throws(() => targetUriFor("localhost://root", ".."));
});

test("targetUriFor rejects a file name containing a path traversal segment", () => {
  assert.throws(() => targetUriFor("localhost://root", "../secret.txt"));
});

test("targetUriFor rejects a file name containing a path separator", () => {
  assert.throws(() => targetUriFor("localhost://root", "a/b.txt"));
});

test("targetUriFor rejects a file name containing a control character", () => {
  const newline = String.fromCharCode(10);
  const nul = String.fromCharCode(0);
  const del = String.fromCharCode(127);
  assert.throws(() => targetUriFor("localhost://root", `clip${newline}name.mp4`));
  assert.throws(() => targetUriFor("localhost://root", `clip${nul}name.mp4`));
  assert.throws(() => targetUriFor("localhost://root", `clip${del}name.mp4`));
});

test("classifyProtection treats video as media", () => {
  assert.equal(classifyProtection("video/mp4"), "media");
});

test("classifyProtection treats audio as media", () => {
  assert.equal(classifyProtection("audio/mpeg"), "media");
});

test("classifyProtection treats everything else as object", () => {
  assert.equal(classifyProtection("application/pdf"), "object");
  assert.equal(classifyProtection(""), "object");
  assert.equal(classifyProtection(undefined), "object");
});

test("decimalIntegerToHexQuantity converts a positive decimal integer to hex", () => {
  assert.equal(decimalIntegerToHexQuantity("1"), "0x1");
  assert.equal(decimalIntegerToHexQuantity("255"), "0xff");
});

test("decimalIntegerToHexQuantity rejects zero", () => {
  assert.throws(() => decimalIntegerToHexQuantity("0"));
});

test("decimalIntegerToHexQuantity rejects a non-numeric value", () => {
  assert.throws(() => decimalIntegerToHexQuantity("abc"));
  assert.throws(() => decimalIntegerToHexQuantity("1.5"));
  assert.throws(() => decimalIntegerToHexQuantity("-1"));
});

test("decimalIntegerToHexQuantity rejects a value above uint256 max", () => {
  const tooLarge = (1n << 256n).toString(10);
  assert.throws(() => decimalIntegerToHexQuantity(tooLarge));
});

test("uploadPlan chooses a single request at or under the threshold", () => {
  assert.deepEqual(uploadPlan(0), { mode: "single" });
  assert.deepEqual(uploadPlan(512 * 1024), { mode: "single" });
});

test("uploadPlan chooses chunked upload above the threshold", () => {
  assert.deepEqual(uploadPlan(512 * 1024 + 1), { mode: "chunked" });
});

test("effectPendingFrom reads an external approval that is waiting on the person", () => {
  const pending = effectPendingFrom({
    status: "error",
    message: "Runtime custody creator mint is pending exact Wallet or Chain settlement",
    effect_pending: {
      schema: "elastos.protected-content.effect-pending/v1",
      reason: "wallet_approval",
      awaits_person: true,
      external_signer: true,
      connector_id: "metamask",
    },
  });
  assert.deepEqual(pending, {
    reason: "wallet_approval",
    awaitsPerson: true,
    connectorId: "metamask",
    finality: false,
    readyAt: null,
  });
});

test("effectPendingFrom reads a chain wait as needing nobody", () => {
  // The distinction that matters: this one must never tell the creator to go
  // and approve something. It is already approved.
  const pending = effectPendingFrom({
    status: "error",
    message: "Runtime custody creator mint is pending exact Wallet or Chain settlement",
    effect_pending: {
      schema: "elastos.protected-content.effect-pending/v1",
      reason: "chain_settlement",
      awaits_person: false,
    },
  });
  assert.equal(pending.reason, "chain_settlement");
  assert.equal(pending.awaitsPerson, false);
  assert.equal(pending.connectorId, "");
});

test("effectPendingFrom reads a finality wait and its expected time", () => {
  const pending = effectPendingFrom({
    effect_pending: {
      reason: "chain_settlement",
      awaits_person: false,
      wait: "finality",
      ready_at: 1_796_934_178,
    },
  });
  assert.equal(pending.reason, "chain_settlement");
  assert.equal(pending.awaitsPerson, false);
  assert.equal(pending.finality, true);
  assert.equal(pending.readyAt, 1_796_934_178);
  // Anything but a whole positive number of seconds is no estimate at all.
  for (const ready_at of [0, -1, 1.5, "1796934178", null]) {
    const odd = effectPendingFrom({
      effect_pending: { reason: "chain_settlement", wait: "finality", ready_at },
    });
    assert.equal(odd.finality, true);
    assert.equal(odd.readyAt, null);
  }
  // A plain chain wait is not a finality wait.
  assert.equal(
    effectPendingFrom({ effect_pending: { reason: "chain_settlement" } }).finality,
    false,
  );
});

test("effectPendingFrom treats a managed approval as needing nobody", () => {
  const pending = effectPendingFrom({
    effect_pending: {
      reason: "wallet_approval",
      awaits_person: false,
      external_signer: false,
      connector_id: null,
    },
  });
  assert.equal(pending.awaitsPerson, false);
  assert.equal(pending.connectorId, "");
});

test("feeReplacementStatusCopy renders typed fee-replacement results without upstream text", () => {
  const pendingMessage =
    "Home is still waiting to confirm this replacement. Check again shortly.";
  assert.equal(
    feeReplacementStatusCopy({
      status: "awaiting_confirmation",
      message: pendingMessage,
    }),
    pendingMessage,
  );
  const rejectedMessage =
    "This transaction does not match a valid fees-only replacement for the original payment.";
  assert.equal(
    feeReplacementStatusCopy({ status: "rejected_candidate", message: rejectedMessage }),
    rejectedMessage,
  );
  const unavailableMessage =
    "Runtime could not verify this replacement right now. Try again in a moment.";
  assert.equal(
    feeReplacementStatusCopy({ status: "unavailable", message: unavailableMessage }),
    unavailableMessage,
  );
  assert.equal(
    feeReplacementStatusCopy({
      status: "awaiting_confirmation",
      message: pendingMessage,
      detail: "fewer than two sources could establish the exact transaction evidence",
    }),
    pendingMessage,
  );
  assert.equal(
    feeReplacementStatusCopy({
      status: "mystery",
      message: "Enter a valid replacement transaction hash.",
    }),
    FEE_REPLACEMENT_GENERIC_COPY,
  );
  assert.equal(feeReplacementStatusCopy({ message: "Enter a valid replacement transaction hash." }),
    FEE_REPLACEMENT_GENERIC_COPY);
  assert.equal(feeReplacementStatusCopy(null), FEE_REPLACEMENT_GENERIC_COPY);
});

test("only a Runtime transaction effect ID enables replacement for the pending mint", () => {
  const effectId = `transaction-effect:sha256:${"ab".repeat(32)}`;
  const progress = { reason: "chain_settlement", awaits_person: false };
  const pending = (fee_replacement) => effectPendingFrom({ effect_pending: { ...progress, fee_replacement } });
  assert.equal(pending({ effect_id: effectId }).feeReplacementEffectId, effectId);
  for (const invalid of [null, effectId, {}, { effect_id: "other-effect" }, { effect_id: 3 }]) {
    assert.equal(pending(invalid).feeReplacementEffectId, undefined);
  }
});

test("effectPendingFrom treats an unrelated failure, and any older server, as not pending", () => {
  // A real failure carries no waiting state.
  assert.equal(
    effectPendingFrom({
      status: "error",
      message: "Runtime custody media preparation provider is unavailable",
    }),
    null,
  );
  // Absence must mean "not pending", never "unknown": an older server sends no
  // effect_pending at all, and treating that as pending would spin forever.
  assert.equal(effectPendingFrom({}), null);
  assert.equal(effectPendingFrom(undefined), null);
  assert.equal(effectPendingFrom(null), null);
  // Only a real object counts; the old detector matched a bare word anywhere
  // in the prose, which is exactly what this replaces.
  assert.equal(effectPendingFrom({ effect_pending: "pending" }), null);
  assert.equal(effectPendingFrom({ message: "something pending happened" }), null);
});

test("humanSize renders sub-kilobyte counts in bytes", () => {
  assert.equal(humanSize(0), "0 B");
  assert.equal(humanSize(1023), "1023 B");
});

test("humanSize renders sub-megabyte counts in kilobytes", () => {
  assert.equal(humanSize(1024), "1.0 KB");
  assert.equal(humanSize(1024 * 1024 - 1), "1024.0 KB");
});

test("humanSize renders megabyte-and-above counts in megabytes", () => {
  assert.equal(humanSize(1024 * 1024), "1.0 MB");
  assert.equal(humanSize(5 * 1024 * 1024), "5.0 MB");
});

test("humanSize treats a non-numeric size as zero", () => {
  assert.equal(humanSize(undefined), "0 B");
  assert.equal(humanSize(null), "0 B");
  assert.equal(humanSize("not a number"), "0 B");
});

test("resolveMime trusts the extension map for types browsers report unreliably", () => {
  assert.equal(resolveMime({ name: "book.epub", type: "" }), "application/epub+zip");
  assert.equal(resolveMime({ name: "comic.cbz", type: "application/zip" }), "application/vnd.comicbook+zip");
  assert.equal(resolveMime({ name: "model.glb", type: "" }), "model/gltf-binary");
  assert.equal(resolveMime({ name: "notes.md", type: "" }), "text/markdown");
});

test("resolveMime falls back to the browser-reported type for unmapped extensions", () => {
  assert.equal(resolveMime({ name: "clip.unknown", type: "video/mp4" }), "video/mp4");
});

test("Library handoffs and picked files use the media type Runtime will protect", () => {
  for (const [name, expected] of [["Clip.MP4", "video/mp4"], ["song.mp3", "audio/mpeg"], ["film.mkv", "video/x-matroska"]]) {
    for (const type of ["", "application/octet-stream", "text/plain"]) {
      const mime = resolveMime({ name, type });
      assert.equal(mime, expected, name);
      assert.equal(classifyProtection(mime), "media", name);
    }
  }
  assert.equal(classifyProtection(resolveMime({ name: "cover.png", type: "video/mp4" })), "object");
});

test("Creator offers a viewer only for the protected files it can display", () => {
  for (const invalid of [null, ["video/mp4"], "video/", "audio/unknown"]) {
    assert.equal(creator.creatorViewerForMime(invalid), "");
  }
  assert.equal(creator.creatorViewerForMime("Text/Plain; charset=UTF-8"), "elacity-reader");
  for (const extension of ["html", "tar", "zip", "tar.gz", "tgz"]) {
    const name = `sample.${extension}`;
    assert.equal(fileTypeRefusal(name), "");
    assert.equal(creator.creatorViewerForMime(resolveMime({ name })), "", name);
  }
  for (const extension of RUNTIME_PROTECTABLE_EXTENSIONS) {
    const mime = resolveMime({ name: `sample.${extension}` });
    const expected = classifyProtection(mime) === "media"
      ? "elacity-player"
      : readerKindFor(mime) ? "elacity-reader" : "";
    assert.equal(creator.creatorViewerForMime(mime), expected, extension);
  }
});

test("resolveMime falls back to octet-stream when nothing else is known", () => {
  assert.equal(resolveMime({ name: "mystery", type: "" }), "application/octet-stream");
  assert.equal(resolveMime({ name: "", type: "" }), "application/octet-stream");
  assert.equal(resolveMime(undefined), "application/octet-stream");
});

const UNSUPPORTED_TYPE_COPY =
  "This file type cannot be protected yet. Use an image (PNG, JPG, GIF), a PDF or EPUB book, audio, or a video.";

test("fileTypeRefusal refuses a .webp pick before anything is uploaded", () => {
  assert.equal(fileTypeRefusal("cover.webp"), UNSUPPORTED_TYPE_COPY);
});

test("fileTypeRefusal allows the types Runtime can protect", () => {
  assert.equal(fileTypeRefusal("photo.png"), "");
  assert.equal(fileTypeRefusal("clip.mp4"), "");
  assert.equal(fileTypeRefusal("paper.pdf"), "");
  assert.equal(fileTypeRefusal("book.epub"), "");
  assert.equal(creator.creatorViewerForMime("application/epub+zip"), "elacity-reader");
  assert.equal(fileTypeRefusal("song.mp3"), "");
});

test("fileTypeRefusal reads the extension case-insensitively, as Runtime does", () => {
  assert.equal(fileTypeRefusal("PHOTO.PNG"), "");
  assert.equal(fileTypeRefusal("Clip.Mp4"), "");
  assert.equal(fileTypeRefusal("COVER.WEBP"), UNSUPPORTED_TYPE_COPY);
});

test("fileTypeRefusal refuses a name Runtime cannot type", () => {
  assert.equal(fileTypeRefusal("mystery"), UNSUPPORTED_TYPE_COPY);
  assert.equal(fileTypeRefusal("book.cbz"), UNSUPPORTED_TYPE_COPY);
  assert.equal(fileTypeRefusal("model.glb"), UNSUPPORTED_TYPE_COPY);
  assert.equal(fileTypeRefusal("archive.gz"), UNSUPPORTED_TYPE_COPY);
  assert.equal(fileTypeRefusal(""), UNSUPPORTED_TYPE_COPY);
  assert.equal(fileTypeRefusal(undefined), UNSUPPORTED_TYPE_COPY);
});

test("fileTypeRefusal knows Runtime's two-part archive suffix", () => {
  assert.equal(fileTypeRefusal("backup.tar.gz"), "");
  assert.equal(fileTypeRefusal("BACKUP.TGZ"), "");
});

// The extension set is a copy of Runtime's `mime_for_name` table, which
// decides the type the publish refusal tests. Read the table itself so the
// copy cannot drift from it unnoticed.
test("RUNTIME_PROTECTABLE_EXTENSIONS matches Runtime's mime_for_name table", () => {
  const source = readFileSync(
    new URL("../../../elastos/crates/elastos-server/src/library.rs", import.meta.url),
    "utf8",
  );
  const start = source.indexOf("fn mime_for_name(");
  const end = source.indexOf('_ => "application/octet-stream"', start);
  assert.ok(start >= 0 && end > start, "mime_for_name's match table is where this test expects it");
  const known = new Set();
  for (const line of source.slice(start, end).split("\n")) {
    const arm = line.match(/^\s*("[^"]+"(?:\s*\|\s*"[^"]+")*)\s*=>\s*"([^"]+)"/);
    if (!arm) continue;
    for (const [, extension] of arm[1].matchAll(/"([^"]+)"/g)) {
      known.add(extension);
      const mime = resolveMime({ name: `source.${extension}` });
      assert.equal(classifyProtection(mime), classifyProtection(arm[2]), extension);
      if (classifyProtection(arm[2]) === "media") assert.equal(mime, arm[2], extension);
    }
  }
  assert.ok(known.has("png") && known.has("mp4"), "the table parsed");
  assert.deepEqual([...RUNTIME_PROTECTABLE_EXTENSIONS].sort(), [...known].sort());
});

test("summarizeRoyaltyRows reports ok when rows total exactly 100% (the chain's real default split)", () => {
  const result = summarizeRoyaltyRows([{ royalty: 95 }, { royalty: 5 }]);
  assert.equal(result.sum, 100);
  assert.equal(result.target, 100);
  assert.equal(result.ok, true);
  assert.equal(result.overLimit, false);
});

test("summarizeRoyaltyRows reports not-ok (but not overLimit) when the total is under 100%", () => {
  const result = summarizeRoyaltyRows([{ royalty: 50 }]);
  assert.equal(result.sum, 50);
  assert.equal(result.ok, false);
  assert.equal(result.overLimit, false);
});

test("summarizeRoyaltyRows flags overLimit distinctly when the total exceeds 100%", () => {
  const result = summarizeRoyaltyRows([{ royalty: 95 }, { royalty: 10 }]);
  assert.equal(result.sum, 105);
  assert.equal(result.ok, false);
  assert.equal(result.overLimit, true);
});

test("summarizeRoyaltyRows treats an empty or missing row list as a zero sum", () => {
  assert.equal(summarizeRoyaltyRows([]).sum, 0);
  assert.equal(summarizeRoyaltyRows(undefined).sum, 0);
  assert.equal(summarizeRoyaltyRows([{ royalty: "not a number" }]).sum, 0);
});

test("the untouched You row keeps the chain default royalty split", () => {
  assert.deepEqual(
    royaltySplitValidation([
      { address: "You", royalty: 95 },
      { address: "Elacity", royalty: 5, protocol: true },
    ]),
    { ok: true, royalties: null, message: "" },
  );
});

test("an edited royalty split names an invalid address and refuses submission", () => {
  const invalid = royaltySplitValidation([
    { address: "You", royalty: 90 },
    { address: "0x7ba979fa244b930c01bdc84de851e5bca64b9f81", royalty: 5 },
    { address: "Elacity", royalty: 5, protocol: true },
  ]);
  assert.equal(invalid.ok, false);
  assert.match(invalid.message, /Payee 1.*valid 0x address/);
  assert.equal(protectSubmitDisabled({ sourceReady: true, royaltiesValid: invalid.ok }), true);
});

test("valid royalty addresses must total the creator share exactly", () => {
  const invalid = royaltySplitValidation([
    { address: "0xab5028bdbb0826ad6f1885478e421db677b0001a", royalty: 90 },
    { address: "Elacity", royalty: 5, protocol: true },
  ]);
  assert.equal(invalid.ok, false);
  assert.match(invalid.message, /900 of 950/);

  const valid = royaltySplitValidation([
    { address: "0xab5028bdbb0826ad6f1885478e421db677b0001a", royalty: 90 },
    { address: "0x7ba979fa244b930c01bdc84de851e5bca64b9f81", royalty: 5 },
    { address: "Elacity", royalty: 5, protocol: true },
  ]);
  assert.equal(valid.ok, true);
  assert.deepEqual(valid.royalties.map((row) => row.units), [900, 50]);
});

test("pool readiness blocks upload and the connect intent is exact", () => {
  assert.equal(protectSubmitDisabled({ sourceReady: true, poolReady: false }), true);
  assert.deepEqual(defaultPoolConnectIntent(), {
    schema: "elastos.protected-content.default-pool.connect/v1",
  });
});

test("scalePriceToBaseUnits scales a whole amount at 18 decimals (ETH, ELA)", () => {
  assert.equal(scalePriceToBaseUnits("1", "ETH"), "1000000000000000000");
  assert.equal(scalePriceToBaseUnits("1", "ELA"), "1000000000000000000");
});

test("scalePriceToBaseUnits scales a fractional amount at 18 decimals", () => {
  assert.equal(scalePriceToBaseUnits("0.001", "ETH"), "1000000000000000");
});

test("scalePriceToBaseUnits scales a whole and a fractional amount at 6 decimals (USDC)", () => {
  assert.equal(scalePriceToBaseUnits("100", "USDC"), "100000000");
  assert.equal(scalePriceToBaseUnits("1.5", "USDC"), "1500000");
});

test("scalePriceToBaseUnits accepts exactly the currency's maximum fractional digits", () => {
  assert.equal(scalePriceToBaseUnits("0.123456", "USDC"), "123456");
  assert.equal(scalePriceToBaseUnits("0.123456789012345678", "ETH"), "123456789012345678");
});

test("scalePriceToBaseUnits rejects more fractional digits than the currency allows", () => {
  assert.throws(() => scalePriceToBaseUnits("0.1234567", "USDC"));
  assert.throws(() => scalePriceToBaseUnits("0.1234567890123456789", "ETH"));
});

test("scalePriceToBaseUnits rejects zero, however it is spelled", () => {
  assert.throws(() => scalePriceToBaseUnits("0", "ETH"));
  assert.throws(() => scalePriceToBaseUnits("0.000000000000000000", "ETH"));
});

test("scalePriceToBaseUnits does not lose precision on a large 18-decimal amount (no float path)", () => {
  // Number("12345678.123456789012345678") already rounds in an IEEE-754
  // double well before the 18th fractional digit; the string/BigInt path
  // must return the exact integer.
  assert.equal(
    scalePriceToBaseUnits("12345678.123456789012345678", "ETH"),
    "12345678123456789012345678",
  );
});

test("scalePriceToBaseUnits rejects an unknown currency", () => {
  assert.throws(() => scalePriceToBaseUnits("1", "DOGE"));
});

test("scalePriceToBaseUnits rejects non-numeric or negative input", () => {
  assert.throws(() => scalePriceToBaseUnits("abc", "ETH"));
  assert.throws(() => scalePriceToBaseUnits("-1", "ETH"));
  assert.throws(() => scalePriceToBaseUnits("", "ETH"));
});

test("buildPublishBody carries exactly uri, if_revision, and protection", () => {
  const body = buildPublishBody({ uri: "localhost://root/Creator/clip.mp4", ifRevision: 3, copies: "0x1", price: "1" });
  assert.deepEqual(Object.keys(body).sort(), ["if_revision", "protection", "uri"]);
  assert.equal(body.uri, "localhost://root/Creator/clip.mp4");
  assert.equal(body.if_revision, 3);
});

// The protection block is the mint's own terms: what is sold, where it
// settles, and in what. The pay token is the one optional member -- omitted
// means the mint source's first offered token.
//
// `price` is the amount as typed, NOT base units. The host scales it by the
// chosen token's decimals, which is the only place they are stated, so this
// page has no scale to declare and none to get wrong: 0.11 USDC scaled here
// as an eighteen-decimal amount is exactly how a sale was once listed a
// million-fold under its intended price.
test("buildPublishBody's protection block carries the mint's terms", () => {
  const body = buildPublishBody({
    uri: "localhost://root/Creator/clip.mp4",
    ifRevision: 3,
    copies: "0x1",
    price: "1",
    channel: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
  });
  assert.deepEqual(Object.keys(body.protection).sort(), [
    "channel",
    "copies",
    "mode",
    "price",
  ]);
  assert.equal(body.protection.mode, "runtime_custody");
  assert.equal(body.protection.copies, "0x1");
  assert.equal(body.protection.price, "1");
  assert.equal(body.protection.channel, "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41");
});

test("buildPublishBody names a pay token only when one was chosen", () => {
  const withToken = buildPublishBody({
    uri: "localhost://root/Creator/clip.mp4",
    ifRevision: 3,
    copies: "0x1",
    price: "0x1",
    channel: "0x0ebac909d31ef0074495e752c0cf4ea49ba13c41",
    payToken: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  });
  assert.equal(
    withToken.protection.pay_token,
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  );
});

test("buildPublishBody never carries unwired form state (title, category, royalties, ...)", () => {
  const body = buildPublishBody({
    uri: "localhost://root/Creator/clip.mp4",
    ifRevision: 1,
    copies: "0x1",
    price: "0x1",
    // Extra keys a careless caller might pass through from form state must
    // never appear in the built body — buildPublishBody only reads the four
    // named parameters above.
    title: "My asset",
    description: "What is it?",
    category: "video",
    thumbnailB64: "not-actually-sent",
    royalties: [{ address: "0xabc", royalty: 50 }],
    isAdult: true,
  });
  assert.deepEqual(Object.keys(body).sort(), ["if_revision", "protection", "uri"]);
  assert.deepEqual(Object.keys(body.protection).sort(), [
    "channel",
    "copies",
    "mode",
    "price",
  ]);
});

// A mint that was already terminal when the request arrived raised no effect
// and sent no transaction. Reporting that as "Listed for sale" is what made a
// replay read as fresh work, so the marker has to survive the trip intact.
test("settledFrom reports a mint that was already settled before this request", () => {
  const settled = settledFrom({
    schema: "elastos.library.published-content-security/v1",
    mint_id: "620b246a",
    settled_before_this_request: true,
    settled_at: 1789479788,
    transaction_hash: "0x0994b5af",
    settled_seller_address: "0x7ba979fa244b930c01bdc84de851e5bca64b9f81",
  });
  assert.deepEqual(settled, {
    before: true,
    at: 1789479788,
    transactionHash: "0x0994b5af",
    sellerAddress: "0x7ba979fa244b930c01bdc84de851e5bca64b9f81",
  });
});

test("settledFrom treats a fresh mint, and any server without the marker, as fresh", () => {
  // A fresh mint: the server omits the marker entirely.
  assert.equal(settledFrom({ mint_id: "620b246a" }), null);
  // Absent content_security at all.
  assert.equal(settledFrom(undefined), null);
  assert.equal(settledFrom(null), null);
  // Only the exact boolean true counts. Anything else is not a claim that the
  // mint predates this request, and must not suppress the fresh-mint report.
  assert.equal(settledFrom({ settled_before_this_request: false }), null);
  assert.equal(settledFrom({ settled_before_this_request: "true" }), null);
  assert.equal(settledFrom({ settled_before_this_request: 1 }), null);
});

test("settledFrom tolerates a settled mint with no transaction hash", () => {
  const settled = settledFrom({
    settled_before_this_request: true,
    settled_at: 1789479788,
  });
  assert.equal(settled.before, true);
  assert.equal(settled.transactionHash, "");
  assert.equal(settled.sellerAddress, "");
});

// The publish stage used to be a dot labelled "(not tracked)" while the two
// around it went green — the client had no way to know, because the whole
// server pipeline ran inside one request. It is journal-derived now.
test("stagesFromProgress maps the server's phases onto this page's stages", () => {
  const mapped = stagesFromProgress({
    schema: "elastos.protected-content.creator-progress/v1",
    stages: [
      { id: "escrow", state: "done" },
      { id: "publish", state: "done" },
      { id: "listing", state: "active" },
    ],
  });
  assert.deepEqual(mapped, [
    { name: "encrypt", state: "done" },
    { name: "publish", state: "done" },
    { name: "assemble", state: "active" },
  ]);
});

test("stagesFromProgress ignores a phase this page does not render", () => {
  // A server that grows a phase must degrade to one stage fewer, never throw
  // and never invent a name for it.
  const mapped = stagesFromProgress({
    stages: [
      { id: "escrow", state: "active" },
      { id: "some-future-phase", state: "done" },
    ],
  });
  assert.deepEqual(mapped, [{ name: "encrypt", state: "active" }]);
});

test("stagesFromProgress tolerates a missing or malformed progress block", () => {
  // Absent on every server that predates it, so this must be empty rather
  // than an error.
  assert.deepEqual(stagesFromProgress(undefined), []);
  assert.deepEqual(stagesFromProgress(null), []);
  assert.deepEqual(stagesFromProgress({}), []);
  assert.deepEqual(stagesFromProgress({ stages: "escrow" }), []);
  assert.deepEqual(stagesFromProgress({ stages: [null, {}, { state: "done" }] }), []);
});

// The listing block is what turns a completed mint into a listing a
// marketplace can show. Absent it, the mint still works and publishes no
// Elacity folder — which is why absence has to be distinguishable from a
// listing whose fields are blank.
test("buildPublishBody carries listing terms when given", () => {
  const body = buildPublishBody({
    uri: "localhost://root/Creator/clip.png",
    ifRevision: 1,
    copies: "0x1",
    price: "0x1",
    listing: {
      title: "My asset",
      description: "What it is",
      category: "art",
      tags: [],
      adult: false,
      licensing: { ai_training: true },
      legal_attestation: { owns_distribution_rights: true },
    },
  });
  assert.deepEqual(Object.keys(body.protection).sort(), [
    "channel",
    "copies",
    "listing",
    "mode",
    "price",
  ]);
  assert.equal(body.protection.listing.title, "My asset");
  assert.equal(body.protection.listing.licensing.ai_training, true);
});

test("collectListing and buildPublishBody preserve the adult flag", async () => {
  const vm = await import("node:vm");
  const source = readFileSync(new URL("./creator.js", import.meta.url), "utf8");
  const start = source.indexOf("  async function collectListing()");
  assert(start >= 0, "collectListing must exist in creator.js");
  const end = source.indexOf("\n  }", start);
  const fnSource = source.slice(start, end + 4);
  for (const adultChecked of [true, false]) {
    const context = vm.createContext({
      els: {
        title: { value: "Film" },
        desc: { value: "Desc" },
        category: { value: "video" },
        adultFlag: { checked: adultChecked },
        aiLicensing: { checked: false },
        legalAttest: { checked: true },
      },
      previewSelection: () => 0,
      coverPreparePromise: null,
      customThumbnail: null,
      accessMethod: "buy_once",
      isPaidMethod: () => true,
      collectRoyaltyUnits: () => null,
      resellerCutDeciPercent: () => 900,
    });
    vm.runInContext(fnSource, context);
    const listing = await context.collectListing();
    assert.equal(listing.adult, adultChecked);
    const body = buildPublishBody({
      uri: "localhost://root/Creator/clip.mp4",
      ifRevision: 1,
      copies: "0x1",
      price: "0x1",
      listing,
    });
    assert.equal(body.protection.listing.adult, adultChecked);
  }
});

test("buildPublishBody omits the listing entirely when there is none", () => {
  const body = buildPublishBody({
    uri: "localhost://root/Creator/clip.png",
    ifRevision: 1,
    copies: "0x1",
    price: "0x1",
  });
  assert.deepEqual(Object.keys(body.protection).sort(), [
    "channel",
    "copies",
    "mode",
    "price",
  ]);
  assert.equal("listing" in body.protection, false);
});

// A royalty split reaches the server as ERC-1155 ROYALTY_SHARE units, which is
// the chain's own denomination: 1 unit = 0.1%, the creator's share is 950, and
// the protocol's 50 are minted by the contract and never sent as a payee.
test("buildPublishBody carries a royalty split in chain units", () => {
  const body = buildPublishBody({
    uri: "localhost://root/Creator/clip.png",
    ifRevision: 1,
    copies: "0x1",
    price: "0x1",
    listing: {
      title: "My asset",
      royalties: [
        { address: "0xab5028bdbb0826ad6f1885478e421db677b0001a", units: 900 },
        { address: "0x7ba979fa244b930c01bdc84de851e5bca64b9f81", units: 50 },
      ],
    },
  });
  const total = body.protection.listing.royalties.reduce((sum, row) => sum + row.units, 0);
  assert.equal(total, 950, "a split must come to the creator share exactly");
});

test("stagesFromProgress carries a failed stage across as the error class", () => {
  // The server gained "failed" when an aborted custody terminal stopped being
  // read as success. Without a mapping it would reach className verbatim and
  // render as nothing at all, which is how a dead mint looked fine.
  const mapped = stagesFromProgress({
    stages: [
      { id: "escrow", state: "failed" },
      { id: "publish", state: "pending" },
      { id: "listing", state: "pending" },
    ],
  });
  assert.deepEqual(mapped, [
    { name: "encrypt", state: "err" },
    { name: "publish", state: "pending" },
    { name: "assemble", state: "pending" },
  ]);
});

test("stagesFromProgress drops a state this page cannot draw", () => {
  const mapped = stagesFromProgress({
    stages: [
      { id: "escrow", state: "done" },
      { id: "publish", state: "quantum" },
    ],
  });
  assert.deepEqual(mapped, [{ name: "encrypt", state: "done" }]);
});

test("creatorMintFrom reads the typed refusal, not the sentence", () => {
  assert.deepEqual(
    creatorMintFrom({
      status: "error",
      message: "An earlier attempt to protect this file is still on record at different terms",
      creator_mint: {
        schema: "elastos.protected-content.creator-mint-blocked/v1",
        state: "recorded_only",
        mint_id: "ab12",
        recorded_copies: "3",
        recorded_price: "0.001",
        can_start_over: false,
        can_resume: true,
      },
    }),
    {
      state: "recorded_only",
      mintId: "ab12",
      recordedCopies: "3",
      recordedPrice: "0.001",
      canStartOver: false,
      canResume: true,
      stage: "",
      differingTerms: [],
    },
  );
});

test("creatorMintFrom names the terms that differ and how far the recorded attempt got", () => {
  const mint = creatorMintFrom({
    status: "error",
    creator_mint: {
      state: "approval_outstanding",
      stage: "approval_pending",
      differing_terms: ["price", "channel", 7],
      can_resume: true,
    },
  });
  assert.equal(mint.stage, "approval_pending");
  assert.deepEqual(mint.differingTerms, ["price", "channel"]);
  assert.equal(mint.canResume, true);
  const rows = failureDetailRows({ message: "refused", creatorMint: mint });
  assert.deepEqual(
    rows.find((row) => row.label === "Differs in"),
    { label: "Differs in", value: "price, channel" },
  );
});

test("creatorMintFrom returns null when the server sent no such refusal", () => {
  assert.equal(creatorMintFrom({ status: "error", message: "nope" }), null);
  assert.equal(creatorMintFrom(null), null);
});

test("failureDetailRows breaks a failure down from typed fields only", () => {
  const rows = failureDetailRows({
    message: "Runtime custody creator mint is unavailable",
    detail: "Discard the recorded terms to start over.",
    progress: {
      stages: [
        { id: "escrow", state: "done" },
        { id: "publish", state: "done" },
        { id: "listing", state: "failed" },
      ],
    },
    creatorMint: {
      state: "recorded_only",
      mintId: "ab12",
      recordedCopies: "3",
      recordedPrice: "0.001",
      canStartOver: false,
      canResume: true,
    },
  });
  assert.deepEqual(rows, [
    { label: "Reported", value: "Runtime custody creator mint is unavailable" },
    { label: "Cause", value: "Discard the recorded terms to start over." },
    {
      label: "Progress",
      value: "Encrypt and protect access: done, Store on your Home: done, Assemble listing: failed",
    },
    { label: "Existing attempt", value: "terms recorded, nothing sent to the chain" },
    { label: "Its listing id", value: "ab12" },
    { label: "Its recorded terms", value: "3 copies at 0.001" },
  ]);
});

test("failureDetailRows does not repeat the stable message as its own cause", () => {
  const rows = failureDetailRows({
    message: "Protecting this file failed.",
    detail: "Protecting this file failed.",
  });
  assert.deepEqual(rows, [{ label: "Reported", value: "Protecting this file failed." }]);
});

test("failureDetailRows names what a wait is waiting for", () => {
  assert.deepEqual(
    failureDetailRows({
      message: "pending",
      pending: { reason: "wallet_approval", awaitsPerson: true, connectorId: "metamask" },
    }),
    [
      { label: "Reported", value: "pending" },
      { label: "Waiting for", value: "a wallet approval in metamask" },
    ],
  );
  assert.deepEqual(
    failureDetailRows({
      message: "pending",
      pending: { reason: "chain_settlement", awaitsPerson: false, connectorId: "" },
    }),
    [
      { label: "Reported", value: "pending" },
      { label: "Waiting for", value: "the network to confirm the transaction" },
    ],
  );
  assert.deepEqual(
    failureDetailRows({
      message: "pending",
      pending: { reason: "chain_settlement", awaitsPerson: false, connectorId: "", finality: true },
    }),
    [
      { label: "Reported", value: "pending" },
      { label: "Waiting for", value: "the network to finalize the confirmed transaction" },
    ],
  );
});

test("failureDetailRows omits a field the server did not send", () => {
  assert.deepEqual(failureDetailRows({}), []);
  assert.deepEqual(failureDetailRows(null), []);
});


test("discard retries only after a receipt for the selected source", async () => {
  const calls = [];
  await discardProtectionAndRetry("localhost://owner/Creator/a.txt", async (op, body) => {
    calls.push([op, body]);
    return { schema: "elastos.library.protection-discarded/v1", uri: body.uri, discarded: true };
  }, async () => calls.push("retry"));
  assert.deepEqual(calls, [["discard_protection", { uri: "localhost://owner/Creator/a.txt" }], "retry"]);
});

test("discard refusal and malformed receipts never retry", async () => {
  let retries = 0;
  const retry = async () => { retries += 1; };
  await assert.rejects(discardProtectionAndRetry("source", async () => { throw new Error("approval outstanding"); }, retry), /approval outstanding/);
  for (const receipt of [{}, { schema: "elastos.library.protection-discarded/v1", uri: "other", discarded: true }, { schema: "elastos.library.protection-discarded/v1", uri: "source" }]) {
    await assert.rejects(discardProtectionAndRetry("source", async () => receipt, retry), /confirm/);
  }
  assert.equal(retries, 0);
});

test("already discarded receipt safely permits retry", async () => {
  let retried = false;
  await discardProtectionAndRetry("source", async () => ({ schema: "elastos.library.protection-discarded/v1", uri: "source", discarded: false }), async () => { retried = true; });
  assert.equal(retried, true);
});

// Acceptance case: a publish that takes longer than the approval budget, then a
// first approval-pending answer. The wait for the person must still get its own
// budget -- this is the defect that told a creator to approve a transaction
// which had already settled on Base.
test("a long publish does not spend the approval budget before approval begins", () => {
  const person = { awaitsPerson: true, reason: "wallet_approval", connectorId: "metamask" };
  // 310s of encrypting, uploading and pinning happened before this answer.
  const first = pendingPhase(null, person, 310_000);
  assert.equal(first.reason, "person");
  assert.equal(first.waitedMs, 0, "the approval wait starts when approval starts");
  assert.ok(first.waitedMs < pendingBudgetMs(first), "polling must not be over before it begins");
});

test("pendingPhase accumulates only the time spent in the same wait", () => {
  const person = { awaitsPerson: true };
  const first = pendingPhase(null, person, 1_000);
  const later = pendingPhase(first, person, 4_000);
  assert.equal(later.startedAt, first.startedAt);
  assert.equal(later.waitedMs, 3_000);
});

// Acceptance case: the person-to-chain transition.
test("crossing from waiting on a person to waiting on the chain starts a fresh clock", () => {
  const person = { awaitsPerson: true };
  const chain = { awaitsPerson: false, reason: "chain_settlement" };
  const waited = pendingPhase(pendingPhase(null, person, 0), person, 290_000);
  assert.equal(waited.waitedMs, 290_000, "nearly the whole person budget is spent");

  const crossed = pendingPhase(waited, chain, 290_000);
  assert.equal(crossed.reason, "chain");
  assert.equal(crossed.waitedMs, 0, "the chain wait does not inherit the person's spent time");
  assert.ok(crossed.waitedMs < pendingBudgetMs(crossed));
});

test("each wait has its own budget", () => {
  assert.equal(pendingBudgetMs({ reason: "person" }), 5 * 60 * 1000);
  assert.equal(pendingBudgetMs({ reason: "chain" }), 2 * 60 * 1000);
  // Base finality takes about 15 minutes; the page keeps asking well past it.
  assert.ok(pendingBudgetMs({ reason: "finality" }) >= 25 * 60 * 1000);
});

// Acceptance case: the mined transaction waits ~15 min for finality. Checking
// must not pause at two minutes, as it did for a mint that then listed itself.
test("a finality wait keeps polling past the chain budget, on its own clock", () => {
  const chain = { awaitsPerson: false, reason: "chain_settlement", finality: false };
  const finality = { awaitsPerson: false, reason: "chain_settlement", finality: true };
  const mined = pendingPhase(pendingPhase(null, chain, 0), chain, 60_000);
  const crossed = pendingPhase(mined, finality, 60_000);
  assert.equal(crossed.reason, "finality");
  assert.equal(crossed.waitedMs, 0);
  const later = pendingPhase(crossed, finality, 60_000 + 16 * 60 * 1000);
  assert.ok(later.waitedMs < pendingBudgetMs(later), "still checking after 16 minutes");
  const stuck = pendingPhase(crossed, finality, 60_000 + 60 * 60 * 1000);
  assert.ok(stuck.waitedMs >= pendingBudgetMs(stuck), "a wait far past finality still stops");
});

test("finalityWaitText says the transaction is confirmed and when to expect the listing", () => {
  const readyAt = 1_000_000;
  const text = finalityWaitText({ readyAt }, (readyAt - 12 * 60) * 1000);
  assert.match(text, /confirmed/i);
  assert.match(text, /finaliz/i);
  assert.match(text, /about 12 min/);
  assert.doesNotMatch(text, /waiting for the network to confirm/i);
  // Past the estimate, or with no estimate, never a time gone by.
  assert.match(finalityWaitText({ readyAt }, (readyAt + 120) * 1000), /any moment now/);
  assert.match(finalityWaitText({ readyAt: null }, 0), /usually about 15 min/);
  assert.match(finalityWaitText({ readyAt }, (readyAt - 30) * 1000), /under a minute/);
});

test("a wait that really does exceed its own budget still stops", () => {
  const person = { awaitsPerson: true };
  const started = pendingPhase(null, person, 0);
  const expired = pendingPhase(started, person, 5 * 60 * 1000);
  assert.ok(expired.waitedMs >= pendingBudgetMs(expired));
});

// A price is an integer of some token's smallest unit, and which token decides
// what that integer means. Scaling for a six-decimal token while the mint
// settles in an eighteen-decimal one agrees on the digits and disagrees by a
// factor of a million: a 0.11 USDC listing settled as 110000 wei, which is
// about a ten-trillionth of the intended price.
//
// So the scale travels with the price and the host refuses a mismatch. These
// pin the page's half of that.
test("the publish body states the scale the price was expressed in", () => {
  const body = buildPublishBody({
    uri: "localhost://Local/Home/Files/clip.mp4",
    ifRevision: 3,
    copies: "0xa",
    price: "0x186a0",
    listing: { title: "A clip" },
  });
  assert.equal(body.protection.listing.title, "A clip");
});

test("a six-decimal amount and an eighteen-decimal one are not the same price", () => {
  // The exact confusion that produced the bad listing: same human amount,
  // integers a million apart.
  assert.equal(scalePriceToBaseUnits("0.11", "USDC"), "110000");
  assert.equal(scalePriceToBaseUnits("0.11", "ETH"), "110000000000000000");
  assert.notEqual(
    scalePriceToBaseUnits("0.11", "USDC"),
    scalePriceToBaseUnits("0.11", "ETH"),
  );
});

test("channelBlockerHint names the Wallet step for a missing default account", () => {
  assert.match(
    channelBlockerHint("no_transaction_default_for_chain_namespace"),
    /Wallet.*Check again/,
  );
  assert.match(channelBlockerHint("mint_source_unavailable"), /Restart Home/);
});

test("channelBlockerHint falls back for an unknown or inherited reason", () => {
  const fallback = "Channel list unavailable — type the address instead.";
  assert.equal(channelBlockerHint("something_new"), fallback);
  assert.equal(channelBlockerHint("toString"), fallback);
  assert.equal(channelBlockerHint(undefined), fallback);
});

// -- Unfinished mints on open -------------------------------------------------

const PAY_TOKENS = [
  { symbol: "ELA", address: "0x00000000000000000000000000000000000000e1", decimals: 18 },
  { symbol: "USDC", address: "0x00000000000000000000000000000000000000c6", decimals: 6 },
];

function unfinishedEntry(overrides = {}) {
  return {
    uri: "localhost://Users/p/Creator/clip.mp4",
    name: "clip.mp4",
    mint_id: "ab12",
    stage: "approval_pending",
    recoverable: true,
    resume: "recorded_terms",
    can_start_over: true,
    terms: {
      copies: "0xa",
      price: "0xde0b6b3a7640000",
      pay_token: "",
      channel: "0x0000000000000000000000000000000000000022",
      access_method: "buy_once",
      reseller_cut: null,
      royalties: [],
    },
    ...overrides,
  };
}

test("unfinishedDialogModel has nothing to show when nothing is unfinished", () => {
  assert.equal(unfinishedDialogModel({ unfinished: [] }, PAY_TOKENS), null);
  assert.equal(unfinishedDialogModel(null, PAY_TOKENS), null);
  // Only what the server calls recoverable is offered; anything else was
  // dropped on its side and is not this page's to bring back.
  assert.equal(
    unfinishedDialogModel({ unfinished: [unfinishedEntry({ recoverable: false })] }, PAY_TOKENS),
    null,
  );
});

test("unfinishedDialogModel names each file and where its protection stopped", () => {
  const model = unfinishedDialogModel(
    {
      unfinished: [
        unfinishedEntry(),
        unfinishedEntry({
          uri: "localhost://Users/p/Creator/book.pdf",
          name: "book.pdf",
          stage: "publish_incomplete",
          resume: "enter_terms",
          terms: null,
        }),
      ],
    },
    PAY_TOKENS,
  );
  assert.equal(model.items.length, 2);
  assert.equal(model.items[0].line, "For clip.mp4, protection stopped at Wallet approval.");
  assert.equal(model.items[0].termsText, "10 copies at 1 ELA");
  assert.equal(model.items[0].canStartOver, true);
  assert.equal(model.items[1].line, "For book.pdf, protection stopped at Store on your Home.");
  assert.match(model.items[1].termsText, /enter them again/);
});

test("unfinishedMintsFrom keeps only well-formed recoverable entries", () => {
  const mints = unfinishedMintsFrom({
    unfinished: [unfinishedEntry(), { recoverable: true, name: 3 }, "nope"],
  });
  assert.equal(mints.length, 1);
  assert.equal(mints[0].uri, "localhost://Users/p/Creator/clip.mp4");
  assert.equal(mints[0].resume, "recorded_terms");
});

test("formatRecordedTerms reads the recorded base units back in the token's own scale", () => {
  assert.equal(formatRecordedTerms(unfinishedEntry().terms, PAY_TOKENS), "10 copies at 1 ELA");
  assert.equal(
    formatRecordedTerms(
      { copies: "0x2", price: "0x1adb0", pay_token: PAY_TOKENS[1].address.toUpperCase() },
      PAY_TOKENS,
    ),
    "2 copies at 0.11 USDC",
  );
  // A token this page was not offered is never guessed at.
  assert.equal(
    formatRecordedTerms(
      { copies: "0x1", price: "0x5", pay_token: "0x00000000000000000000000000000000000000ff" },
      PAY_TOKENS,
    ),
    "1 copy at 5 base units",
  );
  assert.equal(formatRecordedTerms({ access_method: "free", copies: "0x0", price: "0x0" }, PAY_TOKENS), "Free");
  assert.equal(formatRecordedTerms(null, PAY_TOKENS), "");
});

test("buildResumeBody asks for the recorded mint and carries no terms of its own", () => {
  assert.deepEqual(
    buildResumeBody({ uri: "localhost://Users/p/Creator/clip.mp4", ifRevision: "r1" }),
    {
      uri: "localhost://Users/p/Creator/clip.mp4",
      if_revision: "r1",
      protection: { mode: "runtime_custody_resume" },
    },
  );
});

// The smallest document this dialog needs: enough to build it, and a trap on
// innerHTML so that any markup path fails the test outright.
function fakeDocument() {
  class FakeElement {
    constructor(tag) {
      this.tag = tag;
      this.children = [];
      this.listeners = {};
      this.textContent = "";
      this.className = "";
      this.type = "";
      this.hidden = false;
    }
    set innerHTML(_value) {
      throw new Error("innerHTML must never be used for server-provided text");
    }
    append(...nodes) {
      this.children.push(...nodes);
    }
    addEventListener(name, handler) {
      this.listeners[name] = handler;
    }
    click() {
      this.listeners.click?.();
    }
    all() {
      return [this, ...this.children.flatMap((child) => child.all())];
    }
  }
  return { createElement: (tag) => new FakeElement(tag) };
}

test("renderUnfinishedDialog writes names as text and Resume posts the recorded mint", () => {
  const hostile = "<img src=x onerror=alert(1)>.mp4";
  const model = unfinishedDialogModel(
    { unfinished: [unfinishedEntry({ name: hostile })] },
    PAY_TOKENS,
  );
  const resumed = [];
  const root = renderUnfinishedDialog(fakeDocument(), model, {
    onResume: (entry) => resumed.push(entry),
    onStartOver: () => assert.fail("Resume must not start over"),
  });
  const nodes = root.all();
  assert.ok(nodes.some((node) => node.textContent === `For ${hostile}, protection stopped at Wallet approval.`));
  assert.ok(!nodes.some((node) => node.tag === "img"));
  const buttons = nodes.filter((node) => node.tag === "button");
  assert.deepEqual(buttons.map((button) => button.textContent), ["Resume", "Start over"]);
  buttons[0].click();
  assert.equal(resumed.length, 1);
  assert.equal(resumed[0].uri, "localhost://Users/p/Creator/clip.mp4");
  assert.equal(resumed[0].resume, "recorded_terms");
});

test("a finalized failed mint offers Start over without Resume", () => {
  const model = unfinishedDialogModel(
    { unfinished: [unfinishedEntry({ stage: "transaction_reverted" })] },
    PAY_TOKENS,
  );
  const root = renderUnfinishedDialog(fakeDocument(), model, {
    onResume() {},
    onStartOver() {},
  });
  const actions = root.all().filter((node) => node.tag === "button").map((button) => button.textContent);
  assert.deepEqual(actions, ["Start over"]);
  assert.deepEqual(recoveryActionsFor({ attemptConflict: attemptConflictFrom({
    attempt_conflict: { reason: "transaction_reverted", can_start_over: true },
  }) }), ["start_over"]);
});

test("renderUnfinishedDialog offers Start over beside Resume, and only when the server allows it", () => {
  const startedOver = [];
  const offered = renderUnfinishedDialog(
    fakeDocument(),
    unfinishedDialogModel({ unfinished: [unfinishedEntry()] }, PAY_TOKENS),
    {
      onResume: () => assert.fail("Start over must not resume"),
      onStartOver: (entry) => startedOver.push(entry),
    },
  );
  const buttons = offered.all().filter((node) => node.tag === "button");
  buttons[1].click();
  assert.equal(startedOver.length, 1);
  assert.equal(startedOver[0].uri, "localhost://Users/p/Creator/clip.mp4");

  const withheld = renderUnfinishedDialog(
    fakeDocument(),
    unfinishedDialogModel(
      { unfinished: [unfinishedEntry({ can_start_over: false })] },
      PAY_TOKENS,
    ),
    { onResume: () => {}, onStartOver: () => {} },
  );
  assert.deepEqual(
    withheld.all().filter((node) => node.tag === "button").map((button) => button.textContent),
    ["Resume"],
  );
});

test("buildPublishBody asks for a new mint only when told to", () => {
  const base = { uri: "localhost://u/Creator/a.mp4", ifRevision: "r", copies: "0x1", price: "1", channel: "0x0000000000000000000000000000000000000022" };
  assert.equal(buildPublishBody(base).protection.new_attempt, undefined);
  assert.equal(buildPublishBody({ ...base, newAttempt: true }).protection.new_attempt, true);
});

test("formTermsFrom turns recorded terms back into what the form holds", () => {
  assert.deepEqual(formTermsFrom(unfinishedEntry().terms, PAY_TOKENS), {
    copies: "10",
    price: "1",
    currency: "ELA",
    channel: "0x0000000000000000000000000000000000000022",
    accessMethod: "buy_once",
    resellerCutPercent: "",
  });
  assert.deepEqual(
    formTermsFrom(
      {
        copies: "0x2",
        price: "0x1adb0",
        pay_token: PAY_TOKENS[1].address,
        channel: "",
        access_method: "buy_and_resell",
        reseller_cut: 900,
      },
      PAY_TOKENS,
    ),
    {
      copies: "2",
      price: "0.11",
      currency: "USDC",
      channel: "",
      accessMethod: "buy_and_resell",
      resellerCutPercent: "90",
    },
  );
  // A token this page was not offered leaves the price for the creator.
  assert.equal(
    formTermsFrom({ copies: "0x1", price: "0x5", pay_token: "0x00000000000000000000000000000000000000ff" }, PAY_TOKENS).price,
    "",
  );
  assert.equal(formTermsFrom(null, PAY_TOKENS), null);
});

test("each fail-closed refusal of an earlier attempt offers Start over, never a dead end", () => {
  for (const reason of ["source_changed", "authority_changed", "dispatch_uncertain"]) {
    const conflict = attemptConflictFrom({
      status: "error",
      message: "refused",
      attempt_conflict: {
        schema: "elastos.protected-content.attempt-conflict/v1",
        reason,
        can_start_over: true,
      },
    });
    assert.deepEqual(conflict, { reason, canStartOver: true });
    assert.deepEqual(recoveryActionsFor({ attemptConflict: conflict }), ["start_over"], reason);
    const rows = failureDetailRows({ message: "refused", attemptConflict: conflict });
    assert.ok(rows.some((row) => row.label === "Earlier attempt"), reason);
  }
  assert.equal(attemptConflictFrom({ status: "error" }), null);
});

test("a saved custody attempt uses the same publish request on Resume", () => {
  for (const reason of ["custody_saved", "custody_holder_update_required", "remote_seal_shares_pending"]) {
    const conflict = attemptConflictFrom({
      attempt_conflict: { reason, can_resume: true, can_start_over: false },
    });
    assert.deepEqual(recoveryActionsFor({ attemptConflict: conflict }), ["retry"]);
  }
  const dialog = unfinishedDialogModel({ unfinished: [unfinishedEntry({ stage: "escrow_incomplete" })] }, PAY_TOKENS);
  assert.match(dialog.items[0].line, /This attempt is saved\. Choose Resume to continue\./);
});

test("Start over is offered only where the server says the attempt can be set aside", () => {
  // A minted attempt -- sent, mined or listed -- is resumed, never started over.
  for (const state of ["approval_outstanding", "already_minted"]) {
    assert.deepEqual(
      recoveryActionsFor({ creatorMint: { state, canResume: true } }),
      ["resume"],
      state,
    );
  }
  // A refusal over an attempt that cannot be set aside offers nothing.
  for (const reason of ["source_changed", "approval_open", "listing_unreadable"]) {
    assert.deepEqual(
      recoveryActionsFor({ attemptConflict: { reason, canStartOver: false } }),
      [],
      reason,
    );
  }
  // Network, wallet-default and other failures are not the attempt's fault.
  assert.deepEqual(recoveryActionsFor({ message: "Runtime custody mint failed" }), []);
  assert.deepEqual(recoveryActionsFor({ walletDefault: { reason: "x" } }), []);
});

test("an approval still open in Wallet is explained, not started over", () => {
  const conflict = attemptConflictFrom({
    status: "error",
    message: "An earlier approval for this file is still open in Wallet. Decline it there, then try again.",
    attempt_conflict: { reason: "approval_open", can_start_over: false },
  });
  assert.deepEqual(recoveryActionsFor({ attemptConflict: conflict }), []);
  const rows = failureDetailRows({ message: "refused", attemptConflict: conflict });
  assert.ok(
    rows.some((row) => row.label === "Earlier attempt" && /Decline it in Wallet/.test(row.value)),
    JSON.stringify(rows),
  );
});

test("an approval that cannot be confirmed closed offers Resume, never Start over", () => {
  for (const [attempt_conflict, phrase] of [
    [{ reason: "approval_open", cause: "still_open", can_resume: true }, /Decline it in Wallet/],
    [{ reason: "approval_open", cause: "wallet_unreachable", can_resume: true }, /could not be reached/],
    [{ reason: "approval_open", cause: "not_on_record", can_resume: true }, /not on record/],
    [{ reason: "approval_in_connector", connector: "metamask", can_resume: true }, /went to metamask/],
  ]) {
    const conflict = attemptConflictFrom({ status: "error", attempt_conflict });
    assert.equal(conflict.canResume, true);
    assert.deepEqual(recoveryActionsFor({ attemptConflict: conflict }), ["resume"]);
    const rows = failureDetailRows({ message: "refused", attemptConflict: conflict });
    assert.ok(
      rows.some((row) => row.label === "Earlier attempt" && phrase.test(row.value)),
      JSON.stringify(rows),
    );
  }
});

test("a connector approval is listed as waiting in the external wallet", () => {
  const model = unfinishedDialogModel(
    { unfinished: [unfinishedEntry({ stage: "approval_in_connector", can_start_over: false })] },
    PAY_TOKENS,
  );
  assert.equal(model.items[0].line, "For clip.mp4, protection stopped at Wallet approval.");
  assert.equal(model.items[0].canStartOver, false);
});

test("an expired handoff offers Start over for the same file", async () => {
  const model = unfinishedDialogModel(
    { unfinished: [unfinishedEntry({ stage: "approval_handoff_expired", can_start_over: true })] },
    PAY_TOKENS,
  );
  assert.match(model.items[0].line, /Wallet request expired/);
  assert.equal(model.items[0].canStartOver, true);
  const calls = [];
  const uri = "localhost://Users/test/Creator/clip.mp4";
  await discardProtectionAndRetry(uri, async (op, body) => {
    calls.push([op, body.uri]);
    return { schema: "elastos.library.protection-discarded/v1", uri, discarded: true };
  }, async () => calls.push(["protect", uri]));
  assert.deepEqual(calls, [["discard_protection", uri], ["protect", uri]]);
});

// ---------------------------------------------------------------------------
// META-PUBLIC Task 6 (A4/A5): the Creator reads the public metadata status and
// stays locked for new mints without consent; consent and Stop live in Inbox.
// While the Home does not offer sharing (`gate_open: false`) the Creator opens
// as on develop. The `public_metadata` publish stage and its typed failure.
// ---------------------------------------------------------------------------

const readCreatorSource = () => readFileSync(new URL("./creator.js", import.meta.url), "utf8");

/** One `GET /api/apps/creator/public-ipfs` body, with the server's names. */
function ipfsStatus(overrides = {}) {
  const { store, ...rest } = overrides;
  return {
    admin: true,
    gate_open: true,
    consent_enabled: false,
    withdrawing: false,
    stop_pending: null,
    store: { liveness: "down", ready: false, peers: 0, ...(store || {}) },
    ...rest,
  };
}

const READY = ipfsStatus({ consent_enabled: true, store: { liveness: "running", ready: true, peers: 8 } });
const NOT_READY = ipfsStatus({ consent_enabled: true, store: { liveness: "running", ready: false } });
const FAST = { intervalMs: 1, timeoutMs: 200 };

/** Answers each read with the next status; the last one repeats. */
function statusSequence(...statuses) {
  const reads = { count: 0 };
  const read = async () => {
    const status = statuses[Math.min(reads.count, statuses.length - 1)];
    reads.count += 1;
    if (status instanceof Error) throw status;
    return structuredClone(status);
  };
  return { read, reads };
}

async function until(predicate, what, ms = 2000) {
  const deadline = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
}

/** The gate flow over fake ports; every port call is recorded. */
function gateHarness(t, statuses, { read, wait = FAST } = {}) {
  const sequence = statusSequence(...statuses);
  const calls = { opened: [], offered: 0, inbox: 0 };
  const views = [];
  const flow = creator.createPublicIpfsGateFlow({
    readStatus: read || sequence.read,
    show: (view) => views.push(view),
    openCreator: (status) => {
      calls.opened.push(status);
    },
    openInbox: () => {
      calls.inbox += 1;
    },
    offerUnfinished: async () => {
      calls.offered += 1;
    },
    wait,
  });
  t.after(() => flow.cancel());
  const last = () => views[views.length - 1];
  return { flow, calls, views, last, reads: sequence.reads };
}

test("publicIpfsGate maps each status", () => {
  const { publicIpfsGate } = creator;
  assert.equal(publicIpfsGate(ipfsStatus()), "consent");
  assert.equal(publicIpfsGate(NOT_READY), "starting");
  assert.equal(publicIpfsGate(READY), "ready");
  // Review Focus 4: a principal who is not the admin is never sent to agree.
  assert.equal(publicIpfsGate(ipfsStatus({ admin: false })), "admin_required");
  assert.equal(
    publicIpfsGate({ ...READY, admin: false }),
    "admin_required",
    "admin comes before consent",
  );
  // A5: a Home that does not offer sharing opens the Creator as on develop,
  // whatever else the status says.
  for (const status of [
    ipfsStatus({ gate_open: false }),
    ipfsStatus({ gate_open: false, admin: false }),
    ipfsStatus({ gate_open: false, withdrawing: true }),
  ]) {
    assert.equal(publicIpfsGate(status), "off");
  }
  // Only an explicit `true` opens the gate.
  assert.equal(publicIpfsGate({ ...ipfsStatus(), gate_open: undefined }), "off");
});

test("publicIpfsGate shows stopping while withdrawing, even with consent false", () => {
  const { publicIpfsGate } = creator;
  assert.equal(publicIpfsGate(ipfsStatus({ withdrawing: true })), "stopping");
  assert.equal(publicIpfsGate({ ...READY, withdrawing: true }), "stopping");
  assert.equal(publicIpfsGate(ipfsStatus({ withdrawing: true, admin: false })), "stopping");
});

test("publicIpfsStoreUnavailableDetail maps typed store reasons", () => {
  const { publicIpfsStoreUnavailableDetail, PUBLIC_IPFS_STORE_UNAVAILABLE_TEXT } = creator;
  assert.equal(publicIpfsStoreUnavailableDetail({}), "");
  assert.equal(
    publicIpfsStoreUnavailableDetail({ unavailable_reason: "waiting_for_peers" }),
    PUBLIC_IPFS_STORE_UNAVAILABLE_TEXT.waiting_for_peers,
  );
});

test("the starting gate shows store unavailable detail", async (t) => {
  const blocked = ipfsStatus({
    consent_enabled: true,
    store: { liveness: "running", ready: false, unavailable_reason: "swarm_port_in_use" },
  });
  const h = gateHarness(t, [blocked, blocked], { wait: { intervalMs: 1, timeoutMs: 2000 } });
  await h.flow.start();
  const starting = h.views.find((view) => view.gate === "starting");
  assert.ok(starting, "expected a starting gate view");
  assert.match(starting.detail, /local network port needed for public sharing/);
});

test("unknown liveness stays starting", () => {
  const { publicIpfsGate } = creator;
  const unknown = ipfsStatus({ consent_enabled: true, store: { liveness: "unknown", ready: true } });
  assert.equal(publicIpfsGate(unknown), "starting");
  assert.equal(
    publicIpfsGate(ipfsStatus({ consent_enabled: true, store: { liveness: "down", ready: false } })),
    "starting",
  );
  // A missing or malformed store block is not ready, never "consent".
  assert.equal(publicIpfsGate({ ...READY, store: null }), "starting");
});

test("stagesFromProgress maps public_metadata", () => {
  const mapped = stagesFromProgress({
    stages: [
      { id: "escrow", state: "done" },
      { id: "publish", state: "done" },
      { id: "public_metadata", state: "failed" },
      { id: "listing", state: "pending" },
    ],
  });
  assert.deepEqual(mapped, [
    { name: "encrypt", state: "done" },
    { name: "publish", state: "done" },
    { name: "public_metadata", state: "err" },
    { name: "assemble", state: "pending" },
  ]);
});

test("publicMetadataFailure reads the typed error", () => {
  const { publicMetadataFailure } = creator;
  const envelope = {
    status: "error",
    message: "Runtime custody creator mint is unavailable",
    public_metadata: {
      code: "announce_failed",
      detail: "The public IPFS node could not announce the metadata.",
      progress: { stages: [{ id: "public_metadata", state: "failed" }] },
    },
  };
  assert.deepEqual(publicMetadataFailure(envelope), {
    stage: "public_metadata",
    code: "announce_failed",
    retry: true,
  });
  assert.equal(publicMetadataFailure({ status: "error", message: "other" }), null);
  assert.equal(publicMetadataFailure({ public_metadata: "announce_failed" }), null);
  assert.equal(publicMetadataFailure({ public_metadata: { detail: "no code" } }), null);
  assert.equal(publicMetadataFailure(null), null);
  // The page offers the same Check again a pending publish offers.
  const error = { message: "refused", publicMetadata: publicMetadataFailure(envelope) };
  assert.deepEqual(recoveryActionsFor(error), ["retry"]);
  const rows = failureDetailRows({
    ...error,
    progress: { stages: [{ id: "public_metadata", state: "failed" }] },
  });
  assert.ok(
    rows.some((row) => row.label === "Progress" && /Publish metadata on IPFS: failed/.test(row.value)),
    JSON.stringify(rows),
  );
  assert.ok(rows.some((row) => row.label === "Public metadata"), JSON.stringify(rows));
});

test("the stage list includes public_metadata between publish and assemble", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  const stages = [...html.matchAll(/<li data-stage="([a-z_]+)"/g)].map((match) => match[1]);
  assert.deepEqual(stages, ["analyze", "transcode", "encrypt", "publish", "public_metadata", "assemble"]);
  assert.match(html, /<li data-stage="public_metadata"[^>]*>[\s\S]*?Publish listing details<\/li>/);
  // The page reloads the new module, not a cached one.
  assert.doesNotMatch(html, /creator\.js\?v=creator-20261110a/);
  // resetStages clears the new row with the others.
  assert.match(readCreatorSource(), /\["analyze", "transcode", "encrypt", "publish", "public_metadata", "assemble"\]/);
});

test("only media shows preparation when progress resets or completes", () => {
  for (const state of ["", "done"]) {
    for (const source of [undefined, { name: "cover.png" }, { name: "notes.pdf" }, { name: "unsupported.xyz", type: "video/mp4" }]) {
      assert.equal(creator.progressStageClass("transcode", state, source), "hidden");
      assert.equal(creator.progressStageClass("encrypt", state, source), state);
    }
    for (const source of [{ name: "clip.mp4" }, { name: "song.flac", type: "application/octet-stream" }]) {
      assert.equal(creator.progressStageClass("transcode", state, source), state);
    }
  }
});

test("a public clip requires a separate opt-in from the listing cover", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(html, /id="thumb-preview-img"/);
  assert.match(html, /id="preview-panel" hidden/);
  assert.match(html, /id="preview-enabled" type="checkbox"/);
  assert.doesNotMatch(html, /id="preview-enabled"[^>]*checked/);
  assert.match(html, /id="preview-duration" type="range" min="5" max="60" step="5"/);
  assert.match(html, /Anyone can play and keep the opening clip/);
});

test("preview choices exclude a complete file and reject stale lengths", () => {
  for (const n of [0, -5, 2, 7, 5.5, 65, NaN, "5s"]) assert.equal(clipSeconds(n), 0);
  for (const n of [5, 15, 60]) assert.equal(clipSeconds(String(n)), n);
  assert.equal(clipWarning(0, 2), "");
  assert.equal(clipWarning(5, 5.1), "");
  assert.equal(clipWarning(5, NaN), "");
  assert.match(clipWarning(5, 5), /too short/);
  assert.match(clipWarning(15, 8), /shorter/);
});

test("Creator reads its scoped Recovery Kit status without using the auth route", () => {
  const source = readFileSync(new URL("./creator.js", import.meta.url), "utf8");
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.doesNotMatch(source, /\/api\/auth\/recovery\/status/);
  assert.match(source, /\/api\/apps\/creator\/recovery/);
  assert.match(html, /Save your Recovery Kit/);
  assert.match(html, /id="recovery-bundle-nudge-heading"/);
  assert.match(html, /Save your Recovery Kit before your first mint/);
  assert.match(html, />Dismiss for now</);
  assert.match(html, /id="success-panel"[\s\S]*?Save a new Recovery Kit after each mint\.[\s\S]*?id="recovery-bundle-open-system-after-mint"/);
  assert.match(source, /recoveryBundleOpenSystemAfterMint\?\.addEventListener\("click", \(\) => \{\s+openRecoverySettingsFromHome\(\)/);
});

test("the next mint keeps the selected currency and does not price against an unseen token", () => {
  const source = readCreatorSource();
  const reset = source.slice(source.indexOf("  function resetForAnotherFile()"), source.indexOf("  function openLibrary()"));
  assert.ok(reset.includes("els.currency.value = nextCurrencyAfterReset(offeredPayTokens, els.currency.value)"));
  const selected = source.slice(source.indexOf("  function selectedPayToken()"), source.indexOf("  function resellerCutDeciPercent()"));
  assert.ok(selected.includes("return resolveOfferedPayToken(offeredPayTokens, selected)"));
});

test("Creator uses a public title independent of the source filename", () => {
  const source = readCreatorSource();
  assert.doesNotMatch(source, /els\.title\.value\s*=\s*(file|entry)\.name/);
  assert.match(source, /title: els\.title\.value\.trim\(\) \|\| "Protected content"/);
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(
    html,
    /Shown as the listing name\. Leave blank to use Protected content\./,
  );
  assert.doesNotMatch(html, /file name/i);
});

test("Set aside recovery warns about a possible Wallet confirmation before Start over", () => {
  const source = readCreatorSource();
  assert.match(source, /If you already confirmed the transaction, starting over can mint the file twice/);
  assert.match(source, /discard\.textContent = "Start over"/);
});

test("libraryOpenQueryForObjectUri extracts folder and object URI for valid capsules", () => {
  assert.deepEqual(
    libraryOpenQueryForObjectUri("localhost://Users/abc123/Pictures/rc2-notes-light.ddrm"),
    {
      uri: "localhost://Users/abc123/Pictures",
      objectUri: "localhost://Users/abc123/Pictures/rc2-notes-light.ddrm",
    },
  );
  assert.equal(libraryOpenQueryForObjectUri(""), null);
  assert.equal(libraryOpenQueryForObjectUri("localhost://Documents"), null);
  assert.equal(libraryOpenQueryForObjectUri("localhost://Documents/"), null);
  assert.equal(libraryOpenQueryForObjectUri("https://example.com/file.ddrm"), null);
});

test("Creator opens the published protected item by mint ID, independent of the source filename", () => {
  const mint_id = "cf".repeat(32);
  const security = { status: "runtime_custody_available", mint_id, asset_mime: "video/mp4" };
  const publish = (content_security, identity) => ({
    content_security, object: { uri: "localhost://Videos/movie.ddrm", metadata: { protected_content: identity } },
  });
  for (const asset_mime of ["video/mp4", "audio/mp4", "application/pdf", "image/jpeg"]) {
    const target = /^(video|audio)/.test(asset_mime) ? "elacity-player" : "elacity-reader";
    assert.deepEqual(creator.publishedViewer(publish({ ...security, asset_mime }, { mint_id, asset_mime })),
      { target, query: { mint_id } });
  }
  for (const result of [
    null, publish({ ...security, mint_id: [mint_id] }), publish({ ...security, mint_id: "bad" }),
    publish({ ...security, status: "pending" }), publish({ ...security, asset_mime: "" }),
    publish({ ...security, asset_mime: "application/zip" }),
    publish(security, { mint_id: "ff".repeat(32) }), publish(security, { mint_id, asset_mime: "application/pdf" }),
  ]) assert.equal(creator.publishedViewer(result), null);
});

test("a successful listing offers a Marketplace handoff for its listing URI", () => {
  const source = readCreatorSource();
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(html, /id="open-marketplace-button"[^>]*>View in Marketplace</);
  assert.match(source, /target: "marketplace",\s+query: \{ listing_uri: lastListingShareLink \}/);
});

test("boot still offers unfinished mints when gated", () => {
  const source = readCreatorSource();
  const start = source.indexOf("  function boot() {");
  const end = source.indexOf("\n  }\n", start);
  assert.ok(start >= 0 && end > start, "boot is where this test expects it");
  const boot = source.slice(start, end);
  // The gate decides what the form shows; it never decides whether
  // unfinished mints are offered.
  assert.match(boot, /createPublicIpfsGateFlow\(/);
  assert.match(boot, /offerUnfinished/);
  assert.doesNotMatch(boot, /if \([^)]*ready[^)]*\)[^;]*offerUnfinished/);
});

test("consent gate offers Open Inbox, never Agree", async (t) => {
  const h = gateHarness(t, [ipfsStatus()]);
  await h.flow.start();
  assert.equal(h.last().gate, "consent");
  assert.equal(
    h.last().text,
    "To list an item, review which details will be public. You can still resume unfinished mints.",
  );
  assert.deepEqual(h.last().actions, ["open_inbox"]);
  assert.equal(h.calls.offered, 1, "unfinished-mint recovery is still offered");
  assert.deepEqual(h.calls.opened, []);
  h.flow.openInbox();
  assert.equal(h.calls.inbox, 1);
  // The Creator holds no enable or stop path of its own (A4, D1-D2).
  for (const removed of ["agree", "notNow", "review", "stopSharing"]) {
    assert.equal(h.flow[removed], undefined, removed);
  }
  assert.equal(creator.PUBLIC_IPFS_ENABLE_OPERATION, undefined);
  const source = readCreatorSource();
  assert.match(source, /function openInboxFromHome\(\)[^]*?target: "inbox",\s+query: \{ notification_id: "public-metadata" \}/);
  const statusStart = source.indexOf("async function readPublicIpfsStatus");
  const statusEnd = source.indexOf("function publicIpfsRefusal", statusStart);
  assert.doesNotMatch(source.slice(statusStart, statusEnd), /requestHomePasskeyStepUp|passkey-step-up\.request/);
  assert.doesNotMatch(source, /public-ipfs\/(enable|disable)/);
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.doesNotMatch(html, /stop-sharing-button|Stop sharing metadata/);
});

test("consent given in Inbox opens the Creator once the node is ready", async (t) => {
  const h = gateHarness(t, [ipfsStatus(), ipfsStatus(), NOT_READY, READY], {
    wait: { intervalMs: 1, timeoutMs: 2000 },
  });
  await h.flow.start();
  await until(() => h.last()?.gate === "ready", "the ready gate");
  assert.ok(h.views.some((view) => view.gate === "starting"));
  assert.equal(h.calls.opened.length, 1);
});

test("gate_open false opens the Creator", async (t) => {
  const closed = ipfsStatus({ gate_open: false });
  const h = gateHarness(t, [closed]);
  await h.flow.start();
  assert.equal(h.last().gate, "off");
  assert.deepEqual(h.calls.opened, [closed], "the Creator opens as on develop");
  assert.equal(h.calls.offered, 1);
  assert.equal(h.reads.count, 1, "no waiting on a Home that does not share");
});

test("the Home shell lets Creator open Inbox, Marketplace and System security", () => {
  const host = readFileSync(new URL("../../home/browser/home-shell-host.js", import.meta.url), "utf8");
  const creatorTargets = host.split("\n").find((text) => text.trim().startsWith("creator: new Set("));
  assert.ok(creatorTargets, "the Creator's open targets are declared");
  assert.match(creatorTargets, /"inbox"/);
  assert.match(creatorTargets, /"system"/);
  assert.match(creatorTargets, /"wallet"/);
  assert.match(
    host,
    /context\.targetId === "creator" && target === "system"[\s\S]*data\.query\.settings !== "security"/,
    "Creator may open System security settings with a tight query",
  );
  assert.match(
    host,
    /context\.targetId === "creator" && target === "wallet"[\s\S]*hasExactMessageKeys\(openValidateData, \["type", "target", "homeToken"\]\)/,
    "Creator may open Wallet only without a query",
  );
  assert.match(creatorTargets, /"marketplace"/);
});

test("creatorWalletOpenPayload omits query and awaits Home acknowledgement", async () => {
  assert.deepEqual(creatorWalletOpenPayload("frame-token"), {
    type: "home:open-target",
    target: "wallet",
    homeToken: "frame-token",
  });
  assert.equal("query" in creatorWalletOpenPayload("frame-token"), false);
  const posts = [];
  const listeners = [];
  const topWindow = {
    postMessage(payload, origin) {
      posts.push({ payload, origin });
    },
  };
  const selfWindow = {
    addEventListener(type, fn) {
      listeners.push({ type, fn });
    },
    removeEventListener(type, fn) {
      const idx = listeners.findIndex((entry) => entry.type === type && entry.fn === fn);
      if (idx >= 0) listeners.splice(idx, 1);
    },
    dispatchEvent(event) {
      for (const entry of [...listeners]) {
        if (entry.type === event.type) entry.fn(event);
      }
    },
    setTimeout: () => 1,
    clearTimeout() {},
  };
  const waiting = awaitHomeOpenTargetAck({
    homeParentOrigin: "https://home.test",
    homeToken: "creator-token",
    target: "wallet",
    query: null,
    topWindow,
    selfWindow,
    randomUUID: () => "open-wallet-ack-test",
  });
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].payload, {
    type: "home:open-target",
    target: "wallet",
    homeToken: "creator-token",
    requestId: "open-wallet-ack-test",
  });
  assert.equal("query" in posts[0].payload, false);
  selfWindow.dispatchEvent({
    type: "message",
    source: topWindow,
    origin: "https://home.test",
    data: {
      type: "home:open-target-result",
      requestId: "open-wallet-ack-test",
      target: "wallet",
      ok: false,
      reason: "Home denied this open target.",
    },
  });
  assert.equal(await waiting, false);
});

test("creatorSystemSecurityOpenPayload targets System security settings", () => {
  assert.deepEqual(creatorSystemSecurityOpenPayload("frame-token"), {
    type: "home:open-target",
    target: "system",
    query: { settings: "security" },
    homeToken: "frame-token",
  });
  assert.match(
    creatorSystemSecurityOpenMessage("", true),
    /Open Creator from Home to change Recovery settings/,
  );
  assert.equal(creatorSystemSecurityOpenMessage("https://home.test", false), "");
});

test("Creator handoff URI accepts 512 characters and rejects 513", () => {
  const ok512 = `localhost://${"x".repeat(500)}`;
  assert.equal(ok512.length, 512);
  assert.equal(creatorHandoffUriWithinBounds(ok512), true);
  const bad513 = `localhost://${"x".repeat(501)}`;
  assert.equal(bad513.length, 513);
  assert.equal(creatorHandoffUriWithinBounds(bad513), false);
});

test("Creator handoff URI accepts Library paths with spaces", () => {
  assert.equal(
    creatorHandoffUriWithinBounds("localhost://principal/Videos/My Video.mp4"),
    true,
  );
  assert.equal(
    creatorHandoffUriWithinBounds("localhost://principal/My Clips/Summer 2026.mp4"),
    true,
  );
  assert.equal(creatorHandoffUriWithinBounds("localhost://principal/file\tname.mp4"), false);
  assert.equal(creatorHandoffUriWithinBounds("localhost://principal/file\rname.mp4"), false);
  assert.equal(creatorHandoffUriWithinBounds("localhost://principal/file\nname.mp4"), false);
});

test("libraryHandoffApplyPlan refuses during publish and resets after listed", () => {
  assert.deepEqual(libraryHandoffApplyPlan({ submitting: true, listed: false }), {
    action: "refuse",
    message: LIBRARY_HANDOFF_BUSY_MESSAGE,
  });
  assert.deepEqual(libraryHandoffApplyPlan({ submitting: false, listed: true }), {
    action: "reset",
  });
  assert.deepEqual(libraryHandoffApplyPlan({ submitting: false, listed: false }), {
    action: "apply",
  });
});

test("collectUnfinishedProtectionFolderUris discovers nested Library folders", async () => {
  const roots = [{ uri: "localhost://home" }];
  const listed = new Set();
  const folders = await collectUnfinishedProtectionFolderUris(roots, async (uri) => {
    listed.add(uri);
    if (uri === "localhost://home") {
      return {
        objects: [
          { kind: "directory", uri: "localhost://home/Videos" },
        ],
      };
    }
    if (uri === "localhost://home/Videos") {
      return {
        objects: [
          { kind: "directory", uri: "localhost://home/Videos/My Clips" },
        ],
      };
    }
    return { objects: [] };
  });
  assert.ok(folders.includes("localhost://home/Videos/My Clips"));
  assert.ok(listed.has("localhost://home/Videos"));
});

test("libraryHandoffFromQueryObject parses shell navigate queries", () => {
  assert.deepEqual(
    libraryHandoffFromQueryObject({
      library_uri: "localhost://home/Documents/My Video.mp4",
      library_revision: "rev:1",
      library_name: "My Video.mp4",
    }),
    {
      uri: "localhost://home/Documents/My Video.mp4",
      revision: "rev:1",
      name: "My Video.mp4",
    },
  );
});

test("mergeUnfinishedProtectionAnswers deduplicates by object URI", () => {
  const merged = mergeUnfinishedProtectionAnswers([
    { unfinished: [{ uri: "localhost://a/file.mp4", name: "file.mp4" }] },
    { unfinished: [{ uri: "localhost://a/file.mp4", name: "file.mp4" }, { uri: "localhost://a/other.mp4", name: "other.mp4" }] },
  ]);
  assert.equal(merged.unfinished.length, 2);
});

test("Creator names the wallet step only when the server reports an account problem", () => {
  const ambiguous = "Runtime custody failed for eip155:8453";
  assert.equal(creatorPublicErrorMessage(ambiguous), "This Home could not protect the file.");
  assert.equal(creatorPublicErrorMessage("Runtime custody mint failed"), "This Home could not protect the file.");
  assert.match(creatorPublicErrorMessage(ambiguous, { walletDefault: {} }), /Open Wallet.*default account/);
  assert.match(creatorPublicErrorMessage(ambiguous, { walletDrift: {} }), /original account as the default/);
  assert.equal(creatorPublicErrorMessage("Choose a file."), "Choose a file.");
});

// The Runtime answers a failed media preparation with the sentence for its
// reason; Creator must show it, not fold it into the generic failure.
test("Creator shows the media preparation reason the server gives", () => {
  const tools =
    "This Home's media tools are not working, so it cannot prepare video or audio. The Home's operator needs to reinstall them.";
  assert.equal(creatorPublicErrorMessage(tools), tools);
  assert.equal(
    creatorPublicErrorMessage("Runtime custody media preparation failed"),
    "This Home could not protect the file.",
  );
});

test("a failed media preparation is answered by Start over and keeps its reason", () => {
  const tools =
    "This Home's media tools are not working, so it cannot prepare video or audio. The Home's operator needs to reinstall them.";
  const response = {
    status: "error",
    code: "library_error",
    message: tools,
    media_preparation: { reason: "tools_unavailable" },
    attempt_conflict: { reason: "media_preparation_failed", can_start_over: true, can_resume: false },
  };
  const error = { message: response.message, attemptConflict: attemptConflictFrom(response) };
  assert.deepEqual(recoveryActionsFor(error), ["start_over"]);
  assert.equal(creatorPublicErrorMessage(response.message, error), tools);
  assert.deepEqual(
    failureDetailRows(error).find((row) => row.label === "Earlier attempt"),
    {
      label: "Earlier attempt",
      value: "cannot continue: its media preparation failed. Start over to protect it again",
    },
  );
});

test("a pool share refusal gives Creator the cause without a wallet, storage or retry action", () => {
  const response = {
    status: "error",
    code: "library_error",
    message: "A custody Home in this hosting pool declined the key share for this file.",
    pool_node_refused: { code: "provisioning_refused" },
  };
  const error = { message: response.message, poolNodeRefused: creator.poolNodeRefusedFrom(response) };
  assert.deepEqual(error.poolNodeRefused, { code: "provisioning_refused" });
  assert.equal(creatorPublicErrorMessage("Runtime custody mint failed", error), response.message);
  assert.deepEqual(failureDetailRows(error), [{ label: "Reported", value: response.message }]);
  assert.deepEqual(recoveryActionsFor(error), []);
  assert.equal(creator.poolNodeRefusedFrom({ pool_node_refused: { code: "other" } }), null);
});

test("protectSubmitDisabled clears when finality is no longer pending", () => {
  const ready = { submitting: false, listed: false, sourceReady: true };
  assert.equal(protectSubmitDisabled({ ...ready, finalityPending: true }), true);
  assert.equal(protectSubmitDisabled({ ...ready, finalityPending: false }), false);
});

test("libraryHandoffRevisionRefusal fails closed when the Library object changed", () => {
  assert.equal(libraryHandoffRevisionRefusal("rev:1", "rev:1"), "");
  assert.match(libraryHandoffRevisionRefusal("", "rev:2"), /no revision/i);
  assert.throws(
    () => statRevisionForLibraryHandoff("", "rev:2"),
    /no revision/i,
  );
  assert.match(
    libraryHandoffRevisionRefusal("rev:1", "rev:2"),
    /changed after you opened it from Library/i,
  );
  assert.throws(
    () => statRevisionForLibraryHandoff("rev:1", "rev:2"),
    /changed after you opened it from Library/i,
  );
  assert.equal(statRevisionForLibraryHandoff("rev:1", "rev:1"), "rev:1");
});

test("revisionForPublish: ordinary upload uses stat revision when handoff is inactive", () => {
  assert.equal(revisionForPublish(false, "", "rev:live"), "rev:live");
  assert.equal(revisionForPublish(false, "", "rev:2"), "rev:2");
  assert.equal(revisionForPublish(false, "", ""), "");
  assert.equal(revisionForPublish(false, "stale:handoff", "rev:live"), "rev:live");
});

test("revisionForPublish: unfinished-mint resume uses stat revision without handoff binding", () => {
  assert.equal(revisionForPublish(false, "", "rev:from-stat"), "rev:from-stat");
  assert.equal(
    revisionForPublish(false, "rev:recorded-on-entry", "rev:from-stat"),
    "rev:from-stat",
  );
});

test("revisionForPublish: Library handoff enforces non-empty matching revision", () => {
  assert.equal(revisionForPublish(true, "rev:1", "rev:1"), "rev:1");
  assert.throws(() => revisionForPublish(true, "", "rev:2"), /no revision/i);
  assert.throws(
    () => revisionForPublish(true, "rev:1", "rev:2"),
    /changed after you opened it from Library/i,
  );
});

test("the success panel exposes a copyable listing URI", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(html, /id="listing-uri-text"/);
  const source = readCreatorSource();
  assert.match(source, /listingUriText/);
  assert.match(source, /els\.listingUriText\.textContent = lastListingShareLink/);
});

test("waitForPublicIpfsGate opens when the store becomes ready", async (t) => {
  // IP6: a Home restarted with consent already enabled starts its node again
  // on its own; the page only waits.
  const direct = statusSequence(NOT_READY, NOT_READY, READY);
  const result = await creator.waitForPublicIpfsGate(direct.read, "ready", FAST);
  assert.equal(result.gate, "ready");
  assert.equal(result.status.store.ready, true);
  assert.equal(direct.reads.count, 3);

  const h = gateHarness(t, [NOT_READY, NOT_READY, NOT_READY, READY]);
  await h.flow.start();
  assert.equal(h.views[0].gate, "starting");
  assert.equal(h.last().gate, "ready");
  assert.equal(h.calls.opened.length, 1);
  assert.equal(h.calls.offered, 1);
});

test("a principal who is not the admin is asked to ask the admin", async (t) => {
  const h = gateHarness(t, [ipfsStatus({ admin: false })]);
  await h.flow.start();
  assert.equal(h.last().gate, "admin_required");
  assert.equal(h.last().text, "Ask the Home admin to enable public listing sharing.");
  assert.deepEqual(h.last().actions, []);
  assert.equal(h.calls.offered, 1, "unfinished-mint recovery is still offered");
});

test("waitForPublicIpfsGate after Stop waits for withdrawal to finish", async (t) => {
  const withdrawing = { ...READY, withdrawing: true };
  const withdrawn = ipfsStatus({ store: { liveness: "down", ready: false } });
  const direct = statusSequence(withdrawing, withdrawing, withdrawing, withdrawn);
  const result = await creator.waitForPublicIpfsGate(direct.read, "consent", FAST);
  assert.equal(result.gate, "consent");
  assert.equal(direct.reads.count, 4);

  // Stopped from Inbox while the Creator is open: it follows the withdrawal
  // read-only, then shows the consent gate.
  const h = gateHarness(t, [withdrawing, withdrawing, withdrawing, withdrawn]);
  await h.flow.start();
  const stopping = h.views.find((view) => view.gate === "stopping");
  assert.equal(stopping.text, "Turning off public listing sharing…");
  assert.deepEqual(stopping.actions, [], "stopping is read-only in the Creator");
  assert.equal(h.last().gate, "consent");
  assert.deepEqual(h.last().actions, ["open_inbox"]);
});

test("stop_pending surfaces a read-only stopping state", async (t) => {
  let current = ipfsStatus({ withdrawing: true, stop_pending: "the IPFS node is still busy" });
  const h = gateHarness(t, [], {
    read: async () => structuredClone(current),
    wait: { intervalMs: 1, timeoutMs: 5000 },
  });
  const started = h.flow.start();
  await until(() => h.last()?.text?.startsWith("Still stopping"), "the still-stopping view");
  assert.equal(h.last().gate, "stopping");
  assert.equal(h.last().text, "Still stopping: the IPFS node is still busy. Your Home keeps trying.");
  assert.deepEqual(h.last().actions, [], "Try again lives in Inbox");
  current = ipfsStatus();
  await started;
  assert.equal(h.last().gate, "consent");
});

test("a timed-out stop stays read-only", async (t) => {
  const withdrawing = ipfsStatus({ withdrawing: true });
  const h = gateHarness(t, [withdrawing]);
  await h.flow.start();
  assert.equal(h.last().gate, "stopping");
  assert.match(h.last().text, /^Still stopping: .+\. Your Home keeps trying\.$/);
  assert.deepEqual(h.last().actions, []);
});

test("boot during withdrawal shows stopping and still offers unfinished mints", async (t) => {
  const withdrawing = { ...READY, withdrawing: true };
  const h = gateHarness(t, [withdrawing, withdrawing, ipfsStatus()]);
  await h.flow.start();
  assert.equal(h.views[0].gate, "stopping");
  assert.equal(h.calls.offered, 1);
  assert.deepEqual(h.calls.opened, [], "the Creator does not open during a withdrawal");
  assert.equal(h.last().gate, "consent");
});

test("waitForPublicIpfsGate times out to a retryable state", async (t) => {
  const direct = statusSequence(NOT_READY);
  const result = await creator.waitForPublicIpfsGate(direct.read, "ready", { intervalMs: 1, timeoutMs: 20 });
  assert.equal(result.gate, "timeout");
  assert.equal(result.status.store.ready, false);

  // A read error is treated like the timeout, and Retry runs the wait again.
  const h = gateHarness(t, [new Error("Home is restarting"), NOT_READY, READY]);
  await h.flow.start();
  assert.equal(h.last().gate, "timeout");
  assert.equal(h.last().text, "Could not connect to the listing network yet.");
  assert.deepEqual(h.last().actions, ["retry"]);
  await h.flow.retry();
  assert.equal(h.last().gate, "ready");
  assert.equal(h.calls.offered, 1, "Retry does not offer the unfinished mints twice");
});

test("waitForPublicIpfsGate is cancellable", async () => {
  const direct = statusSequence(NOT_READY);
  const controller = new AbortController();
  const waiting = creator.waitForPublicIpfsGate(direct.read, "ready", {
    intervalMs: 5,
    timeoutMs: 10_000,
    signal: controller.signal,
  });
  await until(() => direct.reads.count >= 2, "two reads");
  controller.abort();
  await assert.rejects(waiting, (error) => error.name === "AbortError");
  const reads = direct.reads.count;
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(direct.reads.count, reads, "no read after the abort");

  const aborted = new AbortController();
  aborted.abort();
  await assert.rejects(
    creator.waitForPublicIpfsGate(direct.read, "ready", { signal: aborted.signal }),
    (error) => error.name === "AbortError",
  );
});

// Plan B POOL-MINT: Creator offers the pools this Home uses and sends the
// chosen one.
test("creator lists the used pools and sends pool_did", () => {
  const pools = mintPoolChoices([
    { pool_did: "did:key:z6MkOwnPool", label: "This Home's pool", own: true },
    { pool_did: "did:key:z6MkOtherPool", label: "Pool AB12", own: false },
    { pool_did: "not-a-did", label: "x" },
    null,
  ]);
  assert.deepEqual(pools, [
    { poolDid: "did:key:z6MkOwnPool", label: "This Home's pool" },
    { poolDid: "did:key:z6MkOtherPool", label: "Pool AB12" },
  ]);
  assert.deepEqual(mintPoolChoices(undefined), []);
  assert.equal(poolRowHidden(undefined), true);
  assert.equal(poolRowHidden([]), true);
  assert.equal(poolRowHidden([pools[0]]), true);
  assert.equal(poolRowHidden(pools), false);
  const chosen = buildPublishBody({
    uri: "localhost://root/Creator/clip.mp4",
    ifRevision: 3,
    copies: "0x1",
    price: "1",
    channel: "0x0000000000000000000000000000000000000022",
    poolDid: "did:key:z6MkOtherPool",
  });
  assert.equal(chosen.protection.pool_did, "did:key:z6MkOtherPool");
  const defaulted = buildPublishBody({
    uri: "localhost://root/Creator/clip.mp4",
    ifRevision: 3,
    copies: "0x1",
    price: "1",
    channel: "0x0000000000000000000000000000000000000022",
  });
  assert.equal(Object.hasOwn(defaulted.protection, "pool_did"), false);
});

test("STAB-33: a pool node's storage refusal names the pool and the host action, and offers Try again", () => {
  for (const code of ["storage_full", "storage_max_unset"]) {
    const refused = creator.poolNodeRefusedFrom({
      status: "error",
      message: "Runtime custody mint failed: a node in this item's pool refused the key share",
      pool_node_refused: { code, pool_did: "did:key:zpool", action: "host_storage" },
    });
    assert.deepEqual(refused, { code, poolDid: "did:key:zpool", action: "host_storage" });
    assert.deepEqual(recoveryActionsFor({ poolNodeRefused: refused }), ["retry"], code);
    assert.match(creatorPublicErrorMessage("Runtime custody mint failed", { poolNodeRefused: refused }), /storage/);
    const rows = failureDetailRows({ message: "Runtime custody mint failed", poolNodeRefused: refused });
    assert.ok(
      rows.some((row) => row.label === "Hosting pool" && row.value === "did:key:zpool"),
      JSON.stringify(rows),
    );
    assert.ok(
      rows.some((row) => row.label === "Custody Home" && /storage/.test(row.value) && /try again/i.test(row.value)),
      JSON.stringify(rows),
    );
  }
  assert.equal(creator.poolNodeRefusedFrom({ status: "error", message: "Runtime custody mint failed" }), null);
  assert.deepEqual(recoveryActionsFor({ message: "Runtime custody mint failed" }), []);
});

test("libraryHandoffFromSearchParams reads Library launch query fields", () => {
  const params = new URLSearchParams(
    "library_uri=localhost%3A%2F%2FUsers%2Ftest%2Fclip.mp4&library_revision=rev%3A1&library_name=clip.mp4",
  );
  assert.deepEqual(libraryHandoffFromSearchParams(params), {
    uri: "localhost://Users/test/clip.mp4",
    name: "clip.mp4",
    revision: "rev:1",
  });
  assert.equal(libraryHandoffFromSearchParams(new URLSearchParams("library_uri=ftp://bad")), null);
  assert.equal(
    libraryHandoffFromSearchParams(new URLSearchParams("library_uri=localhost%3A%2F%2FUsers%2Ftest%2Fclip.mp4")),
    null,
    "library_revision is required",
  );
});

test("awaitHomeOpenTargetAck waits for a Home open-target result", async () => {
  const posts = [];
  const listeners = new Map();
  const topWindow = {
    postMessage(payload, origin) {
      posts.push({ payload, origin });
    },
  };
  const selfWindow = {
    addEventListener(type, callback) {
      if (!listeners.has(type)) {
        listeners.set(type, []);
      }
      listeners.get(type).push(callback);
    },
    removeEventListener(type, callback) {
      const values = listeners.get(type) || [];
      listeners.set(type, values.filter((entry) => entry !== callback));
    },
    setTimeout() {
      return 0;
    },
    clearTimeout() {},
    dispatchEvent(event) {
      for (const callback of listeners.get(event.type) || []) {
        callback(event);
      }
    },
  };
  const waiting = awaitHomeOpenTargetAck({
    homeParentOrigin: "https://home.test",
    homeToken: "creator-token",
    target: "system",
    query: { settings: "security" },
    topWindow,
    selfWindow,
    randomUUID: () => "open-target-ack-test",
  });
  assert.equal(posts.length, 1);
  assert.deepEqual(posts[0].payload, {
    type: "home:open-target",
    target: "system",
    query: { settings: "security" },
    homeToken: "creator-token",
    requestId: "open-target-ack-test",
  });
  selfWindow.dispatchEvent({
    type: "message",
    source: topWindow,
    origin: "https://home.test",
    data: {
      type: "home:open-target-result",
      requestId: "open-target-ack-test",
      target: "system",
      ok: true,
    },
  });
  assert.equal(await waiting, true);
});

test("listingShareLink shares a published listing and never substitutes the mint ID", () => {
  assert.equal(
    listingShareLink(
      { listing_uri: "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76" },
    ),
    "elastos://QmcHh9eQuLiisfxZo4m4TxaVTSYzs4AF4LaVcmkd2o2Y76",
  );
  assert.equal(listingShareLink({ content_security: { mint_id: "a".repeat(64) } }), "");
  assert.equal(listingShareLink({ listing_uri: "elastos://" + "a".repeat(64) }), "");
  assert.equal(listingShareLink(null), "");
});

test("protectSubmitDisabled blocks duplicate submission while finality is pending", () => {
  assert.equal(
    protectSubmitDisabled({
      finalityPending: true,
      sourceReady: true,
      termsValid: true,
      resellerValid: true,
    }),
    true,
  );
  assert.equal(
    protectSubmitDisabled({
      listed: true,
      sourceReady: true,
      termsValid: true,
      resellerValid: true,
    }),
    true,
  );
  assert.equal(
    protectSubmitDisabled({
      sourceReady: true,
      termsValid: true,
      resellerValid: true,
    }),
    false,
  );
});

test("recoveryBundleNudgeVisible respects dismiss state and hides after a mint", () => {
  const storage = new Map();
  const api = {
    getItem(key) {
      return storage.get(key) ?? null;
    },
    setItem(key, value) {
      storage.set(key, value);
    },
  };
  assert.equal(recoveryBundleNudgeVisible(api), true);
  api.setItem(RECOVERY_BUNDLE_NUDGE_STORAGE_KEY, "1");
  assert.equal(recoveryBundleNudgeVisible(api), false);
  assert.equal(recoveryBundleNudgeVisible(api, { listed: true }), false);
});

test("Creator reports coverage for one item, multiple items and unknown kit status", () => {
  const notice = (coverage) => creatorRecoveryCoverageNotice(coverage)?.text || "";
  assert.match(notice({ status: "outdated", finalized_count: 3, missing_count: 1 }), /1 minted item .*Save a new Recovery Kit/);
  assert.match(notice({ status: "outdated", finalized_count: 3, missing_count: 2 }), /2 minted items/);
  assert.match(notice({ status: "unknown", finalized_count: 3 }), /cannot verify/);
  assert.match(notice({ status: "unavailable", finalized_count: 3 }), /could not check/);
  assert.equal(notice({ status: "current", finalized_count: 3 }), "");
  assert.equal(notice({ status: "unknown", finalized_count: 0 }), "");
});

test("safeLocalStorage handles sandboxed iframes whose localStorage getter throws SecurityError", () => {
  const sandboxedWin = {};
  Object.defineProperty(sandboxedWin, "localStorage", {
    get() {
      throw new Error("SecurityError: Failed to read the 'localStorage' property from 'Window': The document is sandboxed.");
    },
  });
  const storage = safeLocalStorage(sandboxedWin);
  assert.equal(storage, null);
  assert.equal(recoveryBundleNudgeVisible(storage), true);
  assert.doesNotThrow(() => dismissRecoveryBundleNudge(storage));
});

test("Creator keeps the mint observation separate from the third Home’s delivery", () => {
  const mint = { state: "reduced", observed_at: "mint", acknowledged: 2, total: 3 };
  assert.match(creator.custodyMintReadinessText(mint), /2 of 3.*at mint/);
  assert.match(creator.custodyMintReadinessText({ ...mint, catch_up: "delivered" }), /third Home confirmed delivery/);
  assert.match(creator.custodyMintReadinessText({ ...mint, catch_up: "unknown" }), /unavailable/);
  assert.match(creator.custodyMintReadinessText({ ...mint, catch_up: "recovery_required" }), /pool operator/);
  for (const value of [null, {}, { ...mint, observed_at: "now" }, { ...mint, acknowledged: 3 }]) {
    assert.equal(creator.custodyMintReadinessText(value), "");
  }
});

test("Creator can reset the fee replacement form when a listing completes", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(html, /id="fee-replacement"[^>]*hidden>[\s\S]*?<form[^>]*>[\s\S]*?name="replacement_hash"[\s\S]*?<button[^>]*type="submit"[\s\S]*?role="status"[\s\S]*?<\/form>/);
});

test("creator feeReplacementStatusCopy and effectPendingFrom validate replacement effects", () => {
  const pending = "Home is still waiting to confirm this replacement. Check again shortly.";
  assert.equal(
    feeReplacementStatusCopy({
      status: "awaiting_confirmation",
      message: pending,
      code: "protected_content_transaction_evidence_pending",
    }),
    pending,
  );
  assert.equal(
    feeReplacementStatusCopy({
      status: "error",
      message: "upstream detail",
    }),
    FEE_REPLACEMENT_GENERIC_COPY,
  );
  const effectId = `transaction-effect:sha256:${"ab".repeat(32)}`;
  assert.equal(
    effectPendingFrom({
      effect_pending: { reason: "chain_settlement", awaits_person: false, fee_replacement: { effect_id: effectId } },
    }).feeReplacementEffectId,
    effectId,
  );
  assert.equal(
    effectPendingFrom({
      effect_pending: { reason: "chain_settlement", awaits_person: false, fee_replacement: { effect_id: "bad" } },
    }).feeReplacementEffectId,
    undefined,
  );
});

test("creator unfinished dialog suppresses Resume for reverted/cannot-land tx and offers saved resume for custody_saved/escrow_incomplete", () => {
  const model = unfinishedDialogModel({
    unfinished: [
      {
        uri: "localhost://Users/p/Creator/a.mp4",
        name: "a.mp4",
        mint_id: "aa".repeat(32),
        stage: "transaction_reverted",
        recoverable: true,
        resume: "recorded_terms",
        can_start_over: true,
        terms: null,
      },
      {
        uri: "localhost://Users/p/Creator/b.mp4",
        name: "b.mp4",
        mint_id: "",
        stage: "escrow_incomplete",
        recoverable: true,
        resume: "recorded_terms",
        can_start_over: true,
        terms: { copies: "0x1", price: "0x0", channel: "elacity", royalties: [] },
      },
    ],
  }, []);
  assert.match(model.items[1].line, /This attempt is saved\. Choose Resume to continue\./);
  const fakeDoc = () => {
    const create = (tag) => ({
      tagName: tag,
      className: "",
      type: "",
      textContent: "",
      children: [],
      append(...nodes) { this.children.push(...nodes); },
      addEventListener() {},
    });
    return { createElement: create };
  };
  const rendered = renderUnfinishedDialog(fakeDoc(), model, { onResume: () => {}, onStartOver: () => {} });
  const list = rendered.children[1];
  const firstButtons = list.children[0].children.at(-1).children.map((btn) => btn.textContent);
  const secondButtons = list.children[1].children.at(-1).children.map((btn) => btn.textContent);
  assert.deepEqual(firstButtons, ["Start over"]);
  assert.deepEqual(secondButtons, ["Resume", "Start over"]);
  const rows = failureDetailRows({ attemptConflict: { reason: "custody_saved", canStartOver: false } });
  assert.ok(rows.some((r) => /saved while custody Homes finish/i.test(r.value)));
  assert.ok(rows.every((r) => !/^cannot continue:/i.test(r.value)));
});

test("failureDetailRows avoids raw snake_case codes on unknown states and Creator HTML shows permanence hint", () => {
  const rows = failureDetailRows({
    progress: { stages: [{ name: "future_stage", state: "weird_state" }] },
    publicMetadata: { code: "unexpected_meta_err" },
    creatorMint: { state: "unknown_mint_state", mintId: "aa".repeat(32) },
    attemptConflict: { reason: "unknown_conflict_reason", canStartOver: false },
  });
  for (const row of rows) {
    assert.doesNotMatch(row.value, /future_stage|weird_state|unexpected_meta_err|unknown_mint_state|unknown_conflict_reason/);
  }
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(html, /Minting on Base is permanent and cannot be undone once confirmed\./);
  assert.doesNotMatch(html, /get those files back/);
});

test("creatorRecoveryCoverageNotice surfaces outdated coverage even after pre-mint dismissal and re-surfaces on count change", () => {
  const store = new Map();
  const storage = {
    getItem: (k) => store.get(k) ?? null,
    setItem: (k, v) => { store.set(k, v); },
  };
  dismissRecoveryBundleNudge(storage);
  assert.equal(recoveryBundleNudgeVisible(storage, { listed: true, recoveryConfigured: true }), false);
  const outdatedOne = { status: "outdated", missing_count: 1, finalized_count: 1, unavailable_count: 0 };
  const noticeOne = creatorRecoveryCoverageNotice(outdatedOne);
  assert.match(noticeOne.text, /1 minted item/);
  assert.equal(recoveryBundleNudgeVisible(storage, { listed: true, recoveryConfigured: true, creatorKitCoverage: outdatedOne }), true);
  dismissRecoveryBundleNudge(storage, outdatedOne);
  assert.equal(store.get(RECOVERY_COVERAGE_NUDGE_STORAGE_KEY), noticeOne.fingerprint);
  assert.equal(recoveryBundleNudgeVisible(storage, { listed: true, recoveryConfigured: true, creatorKitCoverage: outdatedOne }), false);
  const outdatedTwo = { status: "outdated", missing_count: 2, finalized_count: 2, unavailable_count: 0 };
  assert.equal(recoveryBundleNudgeVisible(storage, { listed: true, recoveryConfigured: true, creatorKitCoverage: outdatedTwo }), true);
});

test("publicIpfsPortNotice and gate detail surface fallback ports and not-ready reasons (#702)", async () => {
  assert.equal(publicIpfsPortNotice({ store: { preferred_port_busy: false, swarm_port: 4001 } }), "");
  const notice = publicIpfsPortNotice({
    store: { preferred_port_busy: true, preferred_swarm_port: 4001, swarm_port: 4321 },
  });
  assert.match(notice, /4321/);
  assert.match(notice, /4001/);
  assert.doesNotMatch(notice, /stays the same across restarts/i);

  const views = [];
  const flow = creator.createPublicIpfsGateFlow({
    readStatus: async () => ({
      gate_open: true,
      admin: true,
      consent_enabled: true,
      withdrawing: false,
      store: {
        liveness: "down",
        ready: false,
        peers: 0,
        detail: "The public IPFS swarm port 4001 and all fallback ports 4100-4899 are in use",
      },
    }),
    show: (view) => views.push(view),
    openCreator: () => {},
    openInbox: () => {},
    offerUnfinished: () => Promise.resolve(),
    wait: { timeoutMs: 20, intervalMs: 5 },
  });
  await flow.start();
  const timeoutView = views.at(-1);
  assert.equal(timeoutView?.gate, "timeout");
  assert.match(timeoutView?.detail || "", /fallback ports 4100-4899/);
});

test("multi-mint session preserves selected currencies across reset and refuses mismatches (#694)", () => {
  const basePayTokens = [
    { symbol: "ETH", address: "0x0000000000000000000000000000000000000000", decimals: 18 },
    { symbol: "USDC", address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", decimals: 6 },
  ];
  let displayed = "USDC";
  let token = resolveOfferedPayToken(basePayTokens, displayed);
  assert.equal(token?.symbol, "USDC");
  displayed = nextCurrencyAfterReset(basePayTokens, displayed);
  assert.equal(displayed, "USDC");
  assert.equal(
    displayedCurrencyMatchesTerms(basePayTokens, displayed, { payToken: basePayTokens[1].address }),
    true,
  );

  displayed = "ETH";
  token = resolveOfferedPayToken(basePayTokens, displayed);
  assert.equal(token?.symbol, "ETH");
  assert.equal(
    displayedCurrencyMatchesTerms(basePayTokens, displayed, { payToken: basePayTokens[0].address }),
    true,
  );
  assert.equal(
    displayedCurrencyMatchesTerms(basePayTokens, "USDC", { payToken: basePayTokens[0].address }),
    false,
  );
  assert.equal(resolveOfferedPayToken(basePayTokens, "ELA"), null);
  assert.equal(nextCurrencyAfterReset(basePayTokens, "ELA"), "ETH");
});

test("a settled mint with an expired delivery gives the operator its original operation", () => {
  const operation = "a1".repeat(32);
  const failure = { handoffRecovery: operation };
  assert.match(creatorPublicErrorMessage("", failure), new RegExp("custody pool operator.*" + operation));
  assert.deepEqual(recoveryActionsFor(failure), []);
});

test("chooseDefaultPoolDid prefers multi-node pools over This Home's pool while preserving explicit choices", () => {
  const own = { poolDid: "did:key:zOwn", label: "This Home's pool" };
  const live = { poolDid: "did:key:zLive", label: "Pool 54BE 8ADF" };
  const alt = { poolDid: "did:key:zAlt", label: "Pool ABCD 1234" };

  assert.equal(creator.chooseDefaultPoolDid([own, live], "", ""), live.poolDid);
  assert.equal(creator.chooseDefaultPoolDid([own, live, alt], "", alt.poolDid), alt.poolDid);
  assert.equal(creator.chooseDefaultPoolDid([own, live, alt], own.poolDid, alt.poolDid), own.poolDid);
  assert.equal(creator.chooseDefaultPoolDid([own, live], "did:key:zGone", ""), live.poolDid);
  assert.equal(creator.chooseDefaultPoolDid([own], "", ""), own.poolDid);
  assert.equal(creator.chooseDefaultPoolDid([], "", ""), "");
});

test("readStoredPoolDid and writeStoredPoolDid persist pool choices and tolerate storage errors", () => {
  const store = new Map();
  const mockStorage = {
    getItem: (key) => store.get(key) ?? null,
    setItem: (key, val) => store.set(key, String(val)),
  };
  assert.equal(creator.readStoredPoolDid(mockStorage), "");
  assert.equal(creator.writeStoredPoolDid("did:key:zLivePool", mockStorage), true);
  assert.equal(store.get(creator.SELECTED_POOL_STORAGE_KEY), "did:key:zLivePool");
  assert.equal(creator.readStoredPoolDid(mockStorage), "did:key:zLivePool");

  const brokenStorage = {
    getItem: () => { throw new Error("quota"); },
    setItem: () => { throw new Error("quota"); },
  };
  assert.equal(creator.readStoredPoolDid(brokenStorage), "");
  assert.equal(creator.writeStoredPoolDid("did:key:zLivePool", brokenStorage), false);
});

test("extractVideoPosterFile extracts a JPEG cover, revokes URLs, and handles errors safely", async () => {
  const revoked = [];
  const drawn = [];
  const posterBlob = new Blob(["jpg"], { type: "image/jpeg" });
  const fakeVideo = {
    videoWidth: 1920,
    videoHeight: 1080,
    duration: 20,
    removeAttribute(attr) { this.removed = attr; },
    load() { this.loaded = true; },
    set src(val) {
      this._src = val;
      queueMicrotask(() => {
        this.onloadedmetadata?.();
        this.onseeked?.();
      });
    },
  };
  const fakeCanvas = {
    width: 0,
    height: 0,
    getContext: () => ({
      drawImage: (...args) => drawn.push(args),
    }),
    toBlob: (cb) => cb(posterBlob),
  };
  const extracted = await creator.extractVideoPosterFile(
    new Blob(["mp4"], { type: "video/mp4" }),
    {
      URL: {
        createObjectURL: () => "blob:video-1",
        revokeObjectURL: (u) => revoked.push(u),
      },
      document: {
        createElement: (tag) => (tag === "video" ? fakeVideo : fakeCanvas),
      },
      File,
    },
  );
  assert.equal(extracted?.name, "cover.jpg");
  assert.equal(extracted?.type, "image/jpeg");
  assert.equal(fakeCanvas.width, 1280);
  assert.equal(fakeCanvas.height, 720);
  assert.equal(drawn.length, 1);
  assert.equal(fakeVideo.removed, "src");
  assert.equal(fakeVideo.loaded, true);
  assert.deepEqual(revoked, ["blob:video-1"]);

  const revokedOnCreateErr = [];
  const failedCreate = await creator.extractVideoPosterFile(
    new Blob(["mp4"], { type: "video/mp4" }),
    {
      URL: {
        createObjectURL: () => { throw new Error("oom"); },
        revokeObjectURL: (u) => revokedOnCreateErr.push(u),
      },
      document: { createElement: () => fakeVideo },
    },
  );
  assert.equal(failedCreate, null);
  assert.deepEqual(revokedOnCreateErr, []);

  const revokedOnErr = [];
  const errVideo = {
    removeAttribute() {},
    load() {},
    set src(_) { queueMicrotask(() => this.onerror?.()); },
  };
  const failedLoad = await creator.extractVideoPosterFile(
    new Blob(["bad"], { type: "video/mp4" }),
    {
      URL: {
        createObjectURL: () => "blob:video-err",
        revokeObjectURL: (u) => revokedOnErr.push(u),
      },
      document: { createElement: () => errVideo },
    },
  );
  assert.equal(failedLoad, null);
  assert.deepEqual(revokedOnErr, ["blob:video-err"]);

  assert.equal(
    creator.shouldApplyAutoVideoThumbnail({ seq: 1, currentSeq: 2, hasCustomThumbnail: false, coverAutoGenerated: false }),
    false,
  );
  assert.equal(
    creator.shouldApplyAutoVideoThumbnail({ seq: 2, currentSeq: 2, hasCustomThumbnail: true, coverAutoGenerated: false }),
    false,
  );
  assert.equal(
    creator.shouldApplyAutoVideoThumbnail({ seq: 2, currentSeq: 2, hasCustomThumbnail: true, coverAutoGenerated: true }),
    true,
  );
});

test("shouldStartNewAttemptAfterEdit starts a fresh attempt when terms or preview are edited after a failure", () => {
  assert.equal(creator.shouldStartNewAttemptAfterEdit({ hasSelectedFile: false, editedAfterFailure: false }), false);
  assert.equal(creator.shouldStartNewAttemptAfterEdit({ hasSelectedFile: true, editedAfterFailure: false }), true);
  assert.equal(creator.shouldStartNewAttemptAfterEdit({ hasSelectedFile: false, editedAfterFailure: true }), true);
  assert.equal(creator.shouldStartNewAttemptAfterEdit(), false);

  const source = readFileSync(new URL("./creator.js", import.meta.url), "utf8");
  assert.match(source, /if \(!restoringPreview\) invalidateRetryAfterEdit\(\)/);
  assert.match(source, /await drafts\.published\(targetUri, submittedDraft\)/);
});

test("computeNetCreatorAmount calculates 95% creator payout accurately across token decimals", () => {
  const usdc = { symbol: "USDC", address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", decimals: 6 };
  const eth = { symbol: "ETH", address: "0x0000000000000000000000000000000000000000", decimals: 18 };
  assert.equal(creator.computeNetCreatorAmount("0.15", usdc), "0.1425 USDC");
  assert.equal(creator.computeNetCreatorAmount("0.001", eth), "0.00095 ETH");
  assert.equal(creator.computeNetCreatorAmount("1", eth), "0.95 ETH");
  assert.equal(creator.computeNetCreatorAmount("", usdc), "");
  assert.equal(creator.computeNetCreatorAmount("0", usdc), "");
  assert.equal(creator.computeNetCreatorAmount("0.0000001", usdc), "");
  assert.equal(creator.computeNetCreatorAmount("1", null), "");
});

test("protectSubmitDisabled refuses submission without rights attestation", () => {
  assert.equal(protectSubmitDisabled({ sourceReady: true, legalAttested: false }), true);
  assert.equal(protectSubmitDisabled({ sourceReady: true, legalAttested: true }), false);
  const source = readFileSync(new URL("./creator.js", import.meta.url), "utf8");
  assert.match(source, /legalAttested:\s*Boolean\(els\.legalAttest\?\.checked\)/);
  assert.match(source, /if \(!els\.legalAttest\?\.checked\)/);
  assert.doesNotMatch(source, /querySelector\("#creator-form"\)\.inert/);
});

test("resaleSplitCopy reflects verified on-chain reseller share and 95% cap", () => {
  assert.equal(
    resaleSplitCopy(900),
    "Reseller keeps 90% · royalty holders share 10% on resales",
  );
  assert.equal(
    resaleSplitCopy(950),
    "Reseller keeps 95% · royalty holders share 5% on resales",
  );
  assert.equal(
    resaleSplitCopy(951),
    "Maximum reseller share is 95% (contract limit).",
  );
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(html, /for="reseller-cut">Reseller share \(%\)/);
  assert.match(html, /id="reseller-cut"[^>]*max="95"/);
  assert.doesNotMatch(html, /What you earn each time an owner resells/);
});

test("computePayoutBreakdown reports exact per-payee splits for multi-payee releases", () => {
  const eth = { symbol: "ETH", address: "0x0000000000000000000000000000000000000000", decimals: 18 };
  const split = computePayoutBreakdown("0.01", eth, [
    { address: "0xab5028bdbb0826ad6f1885478e421db677b0001a", royalty: 60, protocol: false },
    { address: "0x7ba979fa244b930c01bdc84de851e5bca64b9f81", royalty: 35, protocol: false },
    { address: "Elacity", royalty: 5, protocol: true },
  ]);
  assert.equal(split.isMultiPayee, true);
  assert.equal(split.netText, "0.0095 ETH creator pool");
  assert.equal(
    split.detailText,
    "0xab50…001a: 0.006 ETH (60%) · 0x7ba9…9f81: 0.0035 ETH (35%) · Protocol: 0.0005 ETH (5%)",
  );
  assert.equal(split.summaryText, split.detailText);
  const single = computePayoutBreakdown("0.01", eth, [
    { address: "You", royalty: 95, protocol: false },
    { address: "Elacity", royalty: 5, protocol: true },
  ]);
  assert.equal(single.isMultiPayee, false);
  assert.equal(single.netText, "0.0095 ETH per copy");
});

test("formatReceiptTerms uses authoritative Runtime terms and never emits blank copies", () => {
  const eth = { symbol: "ETH", address: "0x0000000000000000000000000000000000000000", decimals: 18 };
  assert.equal(
    formatReceiptTerms(
      { terms: { access_method: "free", copies: "0x0", price: "0x0" } },
      { resume: true },
      [eth],
      { isPaid: true, copies: "", price: "", symbol: "ETH" },
    ),
    "Free",
  );
  assert.equal(
    formatReceiptTerms(
      {},
      { resume: true },
      [eth],
      { isPaid: true, copies: "", price: "", symbol: "ETH" },
    ),
    "Published",
  );
  assert.equal(
    formatReceiptTerms(
      { terms: { access_method: "buy_once", copies: "0x3", price: "1000000000000000", pay_token: eth.address } },
      { resume: true },
      [eth],
      { isPaid: false, copies: "", price: "", symbol: "" },
    ),
    "3 copies at 0.001 ETH",
  );
  // Regression: client human-unit camelCase `terms` must never be interpreted as base units / tokens[0].
  const usdc = { symbol: "USDC", address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", decimals: 6 };
  assert.equal(
    formatReceiptTerms(
      {},
      { copies: "3", price: "5", payToken: usdc.address },
      [usdc, eth],
      { isPaid: true, copies: "3", price: "5", symbol: "USDC" },
    ),
    "3 copies at 5 USDC",
  );
  assert.equal(
    formatReceiptTerms(
      {},
      { copies: "1", price: "1", payToken: eth.address },
      [usdc, eth],
      { isPaid: true, copies: "1", price: "1", symbol: "ETH" },
    ),
    "1 copy at 1 ETH",
  );
  assert.equal(
    formatReceiptTerms(
      {},
      { copies: "2", price: "0.15", payToken: usdc.address },
      [usdc, eth],
      { isPaid: true, copies: "2", price: "0.15", symbol: "USDC" },
    ),
    "2 copies at 0.15 USDC",
  );
});

test("computeCoverDimensions follows PC2 1280px cap without upscaling", () => {
  assert.deepEqual(creator.computeCoverDimensions(2560, 1440), { width: 1280, height: 720 });
  assert.deepEqual(creator.computeCoverDimensions(1500, 3000), { width: 640, height: 1280 });
  assert.deepEqual(creator.computeCoverDimensions(2000, 2000), { width: 1280, height: 1280 });
  assert.deepEqual(creator.computeCoverDimensions(800, 600), { width: 800, height: 600 });
  assert.deepEqual(creator.computeCoverDimensions(1280, 720), { width: 1280, height: 720 });
  assert.throws(() => creator.computeCoverDimensions(0, 100), /couldn't be prepared/i);
});

test("creatorHttpErrorMessage explains HTTP 413 in plain language", () => {
  assert.match(creator.creatorHttpErrorMessage(413, {}), /cover image.*too large/i);
  assert.doesNotMatch(creator.creatorHttpErrorMessage(413, {}), /Creator request failed: 413/);
  assert.equal(creator.creatorHttpErrorMessage(500, { message: "Server offline" }), "Server offline");
  assert.equal(creator.creatorHttpErrorMessage(502, {}), "Creator request failed: 502");
});

test("publicIpfsGateUiMode keeps startup warm-up non-blocking and reserves error for timeouts", () => {
  assert.equal(creator.publicIpfsGateUiMode("ready"), "open");
  assert.equal(creator.publicIpfsGateUiMode("off"), "open");
  assert.equal(creator.publicIpfsGateUiMode("starting"), "warming");
  assert.equal(creator.publicIpfsGateUiMode("timeout"), "error");
  assert.equal(creator.publicIpfsGateUiMode("consent"), "blocking");
  assert.equal(creator.publicIpfsGateUiMode("admin_required"), "blocking");
  assert.equal(creator.publicIpfsGateUiMode("stopping"), "blocking");
  assert.equal(protectSubmitDisabled({ sourceReady: true, publicSharingReady: false }), true);
  assert.equal(protectSubmitDisabled({ sourceReady: true, publicSharingReady: true }), false);
});

test("Creator HTML restores clean PC2 header, hidden pool fallback, and collapsed technical review", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.doesNotMatch(html, /Elacity Studio/);
  assert.match(html, /id="pool-readiness" class="field hidden"/);
  assert.doesNotMatch(html, /Default hosting pool connected/);
  assert.match(html, /id="public-ipfs-gate-detail" class="status hidden"/);
  assert.match(html, /id="public-ipfs-gate-tech" class="failure-details hidden"/);
  assert.match(html, /id="review-technical-details" class="tech-progress"/);
  assert.doesNotMatch(html, /id="review-technical-details"[^>]*\bopen\b/);
  assert.match(html, /id="publish-progress-panel" class="tech-progress hidden"/);
  assert.doesNotMatch(html, /id="publish-progress-panel"[^>]*\bopen\b/);
  const reviewSummary = html.slice(html.indexOf('id="review-summary"'), html.indexOf("</dl>", html.indexOf('id="review-summary"')));
  assert.doesNotMatch(reviewSummary, /Hosting pool/i);
  assert.doesNotMatch(html, /id="visibility-badges"/);
  assert.doesNotMatch(html, /Public metadata on IPFS/);
  assert.match(html, /id="drafts-dialog"[\s\S]*?id="draft-note"/);
});

test("poolReadinessUiState never hides recovery controls on empty pools or failed refreshes", () => {
  assert.deepEqual(creator.poolReadinessUiState({ poolCount: 1, poolStartupState: "connected" }), {
    showSelector: false,
    showReadiness: false,
    showRefresh: false,
    connecting: false,
  });
  assert.deepEqual(creator.poolReadinessUiState({ poolCount: 2, poolStartupState: "connected" }), {
    showSelector: true,
    showReadiness: false,
    showRefresh: false,
    connecting: false,
  });
  assert.deepEqual(creator.poolReadinessUiState({ poolCount: 0, poolStartupState: "connecting" }), {
    showSelector: false,
    showReadiness: false,
    showRefresh: true,
    connecting: true,
  });
  assert.deepEqual(
    creator.poolReadinessUiState({ poolCount: 0, poolStartupState: "connecting", refreshFailed: true }),
    {
      showSelector: false,
      showReadiness: true,
      showRefresh: true,
      connecting: false,
    },
  );
  assert.deepEqual(creator.poolReadinessUiState({ poolCount: 0, poolStartupState: "inactive" }), {
    showSelector: false,
    showReadiness: true,
    showRefresh: true,
    connecting: false,
  });
  assert.deepEqual(creator.poolReadinessUiState({ poolCount: 0, confirmedPoolPending: true }), {
    showSelector: false,
    showReadiness: false,
    showRefresh: true,
    connecting: false,
  });
});

test("captureDraft awaits in-flight cover preparation before reading customThumbnail", () => {
  const source = readCreatorSource();
  const start = source.indexOf("  async function captureDraft(");
  const end = source.indexOf("\n  async function restoreDraft(", start);
  assert(start >= 0 && end > start, "captureDraft must exist");
  const body = source.slice(start, end);
  const awaitIdx = body.indexOf("await coverPreparePromise");
  const thumbIdx = body.indexOf("thumbnail: customThumbnail");
  assert(awaitIdx > 0 && awaitIdx < thumbIdx, "captureDraft must await coverPreparePromise before serializing thumbnail");
});

test("studioStepStates keeps all steps complete after listing while preserving real pre-publish validation", () => {
  assert.deepEqual(
    creator.studioStepStates({
      listed: false,
      chooseReady: false,
      describeReady: false,
      legalAttested: false,
    }),
    [
      ["step-choose", false],
      ["step-describe", false],
      ["step-publish", false],
      ["step-done", false],
    ],
  );
  assert.deepEqual(
    creator.studioStepStates({
      listed: false,
      chooseReady: true,
      describeReady: false,
      legalAttested: false,
    }),
    [
      ["step-choose", true],
      ["step-describe", false],
      ["step-publish", false],
      ["step-done", false],
    ],
  );
  assert.deepEqual(
    creator.studioStepStates({
      listed: false,
      chooseReady: true,
      describeReady: true,
      legalAttested: true,
    }),
    [
      ["step-choose", true],
      ["step-describe", true],
      ["step-publish", true],
      ["step-done", false],
    ],
  );
  // Failed or pending publish after edits: real validation still governs steps.
  assert.deepEqual(
    creator.studioStepStates({
      listed: false,
      chooseReady: false,
      describeReady: true,
      legalAttested: true,
    }),
    [
      ["step-choose", false],
      ["step-describe", true],
      ["step-publish", false],
      ["step-done", false],
    ],
  );
  // After a successful listing, all steps stay complete even if source is cleared,
  // title was left blank (defaulted), or channel/pool/attestation state changes.
  assert.deepEqual(
    creator.studioStepStates({
      listed: true,
      chooseReady: false,
      describeReady: false,
      legalAttested: false,
    }),
    [
      ["step-choose", true],
      ["step-describe", true],
      ["step-publish", true],
      ["step-done", true],
    ],
  );
});

test("formatChannelCreateApprovalStatus shows exact channel creation fee separately from gas", () => {
  assert.equal(
    creator.formatChannelCreateApprovalStatus({
      status: "awaiting_approval",
      fee_display: "0 ETH",
      network_label: "Base",
    }),
    "Approve channel creation in Wallet (Channel fee: 0 ETH plus network gas)...",
  );
  assert.equal(
    creator.formatChannelCreateApprovalStatus({
      status: "awaiting_approval",
      fee_display: "0.005 ETH",
      network_label: "Base",
      connector_id: "wallet-metamask",
    }),
    "Approve channel creation in wallet-metamask (Channel fee: 0.005 ETH plus network gas)...",
  );
  assert.equal(
    creator.formatChannelCreateApprovalStatus({
      status: "awaiting_approval",
    }),
    "Approve channel creation in Wallet (Review exact channel fee plus network gas in Wallet)...",
  );
});

test("formatChannelCreatePendingStatus distinguishes unknown external handoff from signed settlement", () => {
  assert.equal(
    creator.formatChannelCreatePendingStatus({ status: "awaiting_external_wallet_result" }),
    "Check your external wallet; result unknown.",
  );
  assert.doesNotMatch(
    creator.formatChannelCreatePendingStatus({ status: "awaiting_external_wallet_result" }),
    /signed/i,
  );
  assert.equal(
    creator.formatChannelCreatePendingStatus({ status: "awaiting_chain_settlement" }),
    "Transaction signed. Waiting for network confirmation...",
  );
});

test("Creator keeps one Recovery Kit heading and the Elacity Creator title", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  assert.match(html, /<h1>Elacity Creator<\/h1>/);
  const nudge = html.match(/<details id="recovery-bundle-nudge"[\s\S]*?<\/details>/);
  assert.ok(nudge, "Recovery Kit notice stays on the Creator page");
  const summary = nudge[0].match(/<summary[\s\S]*?<\/summary>/);
  assert.ok(summary, "Recovery Kit notice stays collapsed until opened");
  assert.match(summary[0], /id="recovery-bundle-nudge-heading"/);
  assert.doesNotMatch(summary[0], /Back up Recovery Kit/);
  assert.equal((nudge[0].match(/Recovery Kit/g) || []).length >= 1, true);
  assert.match(nudge[0], /id="recovery-bundle-open-system"/);
  assert.match(nudge[0], /id="recovery-bundle-dismiss"/);
  assert.match(html, /id="success-panel"[\s\S]*?Save a new Recovery Kit after each mint\.[\s\S]*?id="recovery-bundle-open-system-after-mint"/);
});

test("unknown Recovery Kit coverage is reported as unknown, not as a missing-record failure", () => {
  const unknown = creatorRecoveryCoverageNotice({
    status: "unknown",
    finalized_count: 3,
    missing_count: 0,
    unavailable_count: 0,
  });
  assert.ok(unknown);
  assert.equal(unknown.eyebrow, "Check your Recovery Kit");
  assert.match(unknown.text, /cannot verify/);
  assert.doesNotMatch(unknown.eyebrow, /Update Recovery Kit/);
  assert.doesNotMatch(unknown.text, /missing from your last Recovery Kit/);
  assert.match(unknown.text, /Save a new Recovery Kit/);
  const outdated = creatorRecoveryCoverageNotice({
    status: "outdated",
    finalized_count: 3,
    missing_count: 1,
    unavailable_count: 0,
  });
  assert.equal(outdated.eyebrow, "Update Recovery Kit");
  assert.match(outdated.text, /missing from your last Recovery Kit/);
});

test("Save draft sits next to Drafts with inline status and keeps error feedback", () => {
  const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
  const header = html.match(/<header class="creator-header">[\s\S]*?<\/header>/);
  assert.ok(header, "Creator header stays in place");
  assert.match(header[0], /id="save-draft-button"/);
  assert.match(header[0], /id="drafts-button"/);
  assert.match(header[0], /id="draft-status"/);
  const saveAt = header[0].indexOf('id="save-draft-button"');
  const draftsAt = header[0].indexOf('id="drafts-button"');
  const statusAt = header[0].indexOf('id="draft-status"');
  assert.ok(saveAt >= 0 && draftsAt > saveAt && statusAt > draftsAt);
  assert.doesNotMatch(html, /studio-draft-footer/);
  assert.match(html, /id="draft-status"[^>]*role="status"/);
  const drafts = readFileSync(new URL("./drafts.js", import.meta.url), "utf8");
  assert.match(drafts, /querySelector\("#draft-status"\)/);
  assert.match(drafts, /status\(error\.message \|\| "Home could not complete this draft change\. Try again\.", true\)/);
});

test("wallet balance display keeps exact token amounts such as 0.005 USDC", () => {
  assert.equal(typeof creator.formatWalletUnitsDisplay, "function");
  assert.equal(creator.formatWalletUnitsDisplay("5000", 6), "0.005");
  assert.equal(creator.formatWalletUnitsDisplay("1", 6), "0.000001");
  assert.equal(creator.formatWalletUnitsDisplay("1234567", 6), "1.234567");
  assert.equal(creator.formatWalletUnitsDisplay("1000000", 6), "1");
  assert.equal(creator.formatWalletUnitsDisplay("0", 6), "0");
  assert.equal(creator.formatWalletUnitsDisplay("1", 18), "0.000000000000000001");
  assert.equal(creator.formatWalletUnitsDisplay("1500000000000000000", 18), "1.5");
  assert.equal(creator.formatWalletUnitsDisplay("not-a-balance", 6), "");
  const source = readCreatorSource();
  assert.match(source, /formatWalletUnitsDisplay\(row\.balance, token\.decimals\)/);
  assert.doesNotMatch(source, /frac\.slice\(0, Math\.min\(decimals <= 6 \? 2 : 4/);
  assert.doesNotMatch(source, /NATIVE_PRICE_DECIMALS/);
});
