import assert from "node:assert/strict";
import test from "node:test";
import { draftFileName, draftToken, readDrafts, writeDraft } from "./drafts.js";

test("different draft uploads keep the original extension and get independent Library names", () => {
  const first = draftFileName("My clip.MP4", "a".repeat(32));
  const second = draftFileName("My clip.MP4", "b".repeat(32));
  assert.notEqual(first, second);
  assert.match(first, /^My clip.*\.MP4$/);
  assert.ok(new TextEncoder().encode(draftFileName("猫".repeat(240) + ".png", "c".repeat(32))).length <= 255);
});

test("saved currency selection binds token and scale, even if the symbol stays the same", () => {
  const token = { symbol: "USD", address: "0xA", decimals: 6 };
  assert.equal(draftToken(token), draftToken({ ...token, address: "0xa" }));
  assert.notEqual(draftToken(token), draftToken({ ...token, decimals: 18 }));
  assert.notEqual(draftToken(token), draftToken({ ...token, address: "0xb" }));
  assert.equal(draftToken(null), "");
});

test("draft updates and discards carry the revision and a renewed Creator token", async () => {
  const requests = [];
  const id = "a".repeat(32);
  const draft = { source: { name: "demo.mp4", revision: "rev", uri: "localhost://Users/test/demo.mp4" } };
  const fetcher = async (url, options) => {
    assert.equal(url, "/api/apps/creator/drafts");
    requests.push(options);
    return Response.json({ schema: "elastos.creator.drafts/v1", drafts: [{id,revision:3,draft}], revision:4 });
  };
  const [record] = await readDrafts("initial", fetcher);
  await writeDraft("renewed", record, draft, fetcher);
  await writeDraft("renewed", record, null, fetcher);
  assert.equal(requests[0].method,"GET");
  for (const [index, body] of [draft, null].entries()) {
    assert.equal(requests[index + 1].method, "PUT");
    assert.equal(requests[index + 1].headers["x-elastos-home-token"], "renewed");
    assert.deepEqual(JSON.parse(requests[index + 1].body), { id, if_revision: 3, draft: body });
  }
  await assert.rejects(writeDraft("renewed",record,null,async () => new Response("", {status:409})), /changed/);
  await assert.rejects(readDrafts("renewed",async () => Response.json({})), /draft/i);
});
