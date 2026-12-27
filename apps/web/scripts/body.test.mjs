import assert from "node:assert/strict";
import test from "node:test";
import { readBody } from "../app/body.ts";

const endless = (piece, seen) => new ReadableStream({ pull(controller) { seen.pieces += 1; controller.enqueue(new Uint8Array(piece)); }, cancel() { seen.cancelled = true; } });
const post = (body, headers = {}) => new Request("http://nazar.test/", { method: "POST", body, headers, duplex: "half" });

test("a body without Content-Length is cut off at the limit instead of being collected first", async () => {
  const seen = { pieces: 0, cancelled: false };
  assert.equal(await readBody(post(endless(1000, seen)), 10_000), null);
  assert.ok(seen.pieces <= 13, `${seen.pieces} pieces were read`);
  assert.ok(seen.cancelled);
});

test("a declared size over the limit is refused before anything is read", async () => {
  const seen = { pieces: 0, cancelled: false };
  const request = post(endless(1, seen), { "content-length": "5000" });
  assert.equal(await readBody(request, 100), null);
  assert.equal(request.bodyUsed, false);
});

test("the limit counts bytes, not characters", async () => {
  assert.equal(await readBody(post("ў".repeat(60)), 100), null);
  assert.equal(new TextDecoder().decode(await readBody(post("ў".repeat(50)), 100)), "ў".repeat(50));
  assert.equal((await readBody(post(null), 100)).byteLength, 0);
});
