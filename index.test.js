import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { afterEach, beforeEach, test } from "node:test";
import { createSandbox, KEY } from "./index.js";

let sandbox, app, seen, statuses;
beforeEach(async () => {
  [seen, statuses] = [[], []];
  sandbox = await createSandbox({ stepMs: 15, retryDelays: [5, 5, 5] });
  app = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    seen.push({ raw, headers: req.headers, ...JSON.parse(raw) });
    res.writeHead(statuses.shift() ?? 200).end();
  }).listen(0, "127.0.0.1");
  await once(app, "listening");
});
afterEach(async () => (await sandbox.close(), app.closeAllConnections?.(), app.close()));

async function call(method, path, body, headers) {
  const response = await fetch(`${sandbox.url}/v1/my${path}`, { method, headers: { authorization: `Bearer ${KEY}`, "content-type": "application/json", ...headers }, body: body && JSON.stringify(body) });
  return { status: response.status, headers: response.headers, body: await response.json() };
}
const mail = (to, more) => ({ channel: "email", idempotency_key: `key-${to}`, to, subject: "Hi", html: "<p>Hi</p>", tags: { order: "77" }, ...more });
const send = (to, more, headers) => call("POST", "/messages", mail(to, more), headers);
const hook = (events) => call("POST", "/webhooks", { url: `http://127.0.0.1:${app.address().port}/`, events });
const code = ({ status, body }) => [status, body.error_code];
async function until(check) {
  for (let i = 0; i < 300; i++) {
    const found = await check();
    if (found) return found;
    await new Promise((go) => setTimeout(go, 10));
  }
  assert.fail("waited too long");
}

test("an email is accepted, sent and delivered, with signed webhooks", async () => {
  const { body } = await hook(["email.sent", "email.delivered"]);
  const sent = await send("ada@example.com");
  assert.deepEqual([sent.status, sent.body.status, sent.body.rfc_message_id, sent.body.ignored_fields], [201, "queued", null, []]);
  await until(() => seen.length === 2);
  assert.deepEqual(seen.map((s) => s.type), ["email.sent", "email.delivered"]);
  // The four steps of "Verify the signature" in Nitrosend's docs.
  for (const { raw, headers } of seen) {
    const signed = `${headers["webhook-id"]}.${headers["webhook-timestamp"]}.${raw}`;
    assert.equal(headers["webhook-signature"], `v1,${createHmac("sha256", Buffer.from(body.secret.replace("whsec_", ""), "base64")).update(signed).digest("base64")}`);
  }
  const { data } = seen[1];
  assert.deepEqual([data.message_id, data.idempotency_key, data.tags, data.thread_id], [sent.body.id, "key-ada@example.com", { order: "77" }, `m${sent.body.id}`]);
  assert.equal((await call("GET", `/messages/${sent.body.id}`)).body.rfc_message_id, data.rfc_message_id);
  assert.notEqual((await call("GET", `/webhooks/${body.id}`)).body.secret, body.secret);
  assert.equal((await call("GET", `/webhooks/${body.id}?reveal=true`)).body.secret, body.secret);
});

test("a lost answer is settled by lookup, and sending again makes no second email", async () => {
  assert.equal((await call("GET", "/messages/lookup?idempotency_key=key-ada@example.com")).body.item, null);
  await assert.rejects(send("ada@example.com", {}, { "x-sandbox": "lost" }));
  const { item } = (await call("GET", "/messages/lookup?idempotency_key=key-ada@example.com")).body;
  assert.equal(item.status, "pending");
  const again = await send("ada@example.com");
  assert.deepEqual([again.status, String(again.body.id)], [200, item.id]);
  assert.equal((await call("GET", "/messages")).headers.get("x-total-count"), "1");
  assert.deepEqual(code(await send("ada@example.com", { subject: "Other" })), [409, "idempotency_conflict"]);
  assert.deepEqual(code(await send("ada@example.com", { idempotency_key: undefined })), [400, "idempotency_key_required"]);
});

test("a 503 asks to wait, and the same key works afterwards", async () => {
  const busy = await send("busy@example.com");
  assert.deepEqual([...code(busy), busy.body.retryable, busy.headers.get("retry-after")], [503, "delivery_evidence_pending", true, "1"]);
  assert.ok(Date.parse(busy.body.retry_at));
  assert.equal((await send("busy@example.com")).status, 201);
});

test("bounce, complaint, failure, review and reply", async () => {
  await hook(["email.bounced", "email.complained", "email.failed", "email.received"]);
  const ids = {};
  for (const who of ["bounce", "complaint+1", "fail", "review", "reply"]) ids[who] = (await send(`${who}@example.com`)).body;
  assert.equal(ids.review.status_reason_code, "content_review_pending");
  await until(() => seen.length === 4);
  assert.deepEqual(seen.map((s) => s.type).sort(), ["email.bounced", "email.complained", "email.failed", "email.received"]);
  assert.equal(seen.find((s) => s.type === "email.received").data.message_id, ids.reply.id);
  const failed = (await call("GET", `/messages/${ids.fail.id}`)).body;
  assert.deepEqual([failed.status, failed.failure_code], ["failed", "provider_rejected"]);
  assert.deepEqual(code(await send("bounce@example.com", { idempotency_key: "second" })), [422, "recipient_suppressed"]);
  assert.deepEqual(code(await send("reply@example.com", { idempotency_key: "nudge", unless_inbound_since: "2026-01-01T00:00:00Z" })), [422, "inbound_since"]);
  assert.equal((await send("reply@example.com", { idempotency_key: "nudge" })).status, 201); // a refused send keeps nothing
});

test("suppressions: an unsubscribe does not stop transactional email, a complaint does", async () => {
  const stop = (reason) => call("POST", "/suppressions", { email: "bo@example.com", reason });
  const check = async () => (await call("GET", "/suppressions/check?email=bo@example.com")).body.stops.map((s) => s.blocks);
  assert.equal((await stop("unsubscribe")).status, 201);
  assert.deepEqual(await check(), ["marketing"]);
  assert.equal((await send("bo@example.com")).status, 201);
  await stop("complaint");
  await stop("unsubscribe");
  assert.deepEqual(await check(), ["all"]);
  assert.deepEqual(code(await send("bo@example.com", { idempotency_key: "b" })), [422, "recipient_suppressed"]);
  assert.deepEqual(code(await send("cy@example.com", { cc: ["Bo <bo@example.com>"] })), [422, "other_recipient_suppressed"]);
  assert.equal((await call("GET", "/suppressions?reason=complaint")).body.length, 1);
});

test("a refused webhook comes again with the same id", async () => {
  const { id } = (await hook(["email.delivered"])).body;
  statuses = [500, 302];
  const first = await call("POST", `/webhooks/${id}/test`);
  assert.deepEqual([first.status, first.body.status], [202, "pending"]);
  await until(() => seen.length === 3);
  assert.equal(new Set(seen.map((s) => s.headers["webhook-id"])).size, 1);
  assert.deepEqual([seen[0].data.test, seen[0].data.message_id], [true, null]);
  await until(async () => (await call("GET", `/webhooks/${id}/deliveries`)).body[0].status === "delivered");
  assert.equal((await call("GET", `/webhooks/${id}/deliveries`)).body[0].attempts, 3);
});

test("events can be read by cursor instead", async () => {
  const start = (await call("GET", "/webhooks/events")).body;
  assert.deepEqual([start.events, start.more], [[], false]);
  for (const who of ["ada", "bounce", "bob"]) await send(`${who}@example.com`);
  await until(async () => (await call("GET", "/webhooks/events?from=start")).body.events.length === 3);
  const types = [];
  for (let cursor = start.cursor, more = true; more; ) {
    const { body } = await call("GET", `/webhooks/events?limit=1&after=${cursor}`);
    types.push(...body.events.map((e) => e.type));
    ({ cursor, more } = body);
  }
  assert.deepEqual(types, ["email.delivered", "email.bounced", "email.delivered"]);
  assert.equal((await call("GET", "/webhooks/events?from=start&events=email.bounced")).body.events.length, 1);
});

test("bad requests name the field", async () => {
  const cases = [
    [{ to: "nope" }, "to"],
    [{ subject: "" }, "subject"],
    [{ html: undefined }, "base"],
    [{ headers: { "Message-ID": "x" } }, "headers"],
    [{ headers: { "X-A": "a\r\nBcc: b@example.com" } }, "headers"],
    [{ tags: { kind: "a b" } }, "tags"],
    [{ from: "Acme <hi@unverified.example>" }, "from"],
  ];
  for (const [more, field] of cases) {
    const { status, body } = await send("ada@example.com", more);
    assert.deepEqual([status, Object.keys(body.validation_errors ?? {})], [422, [field]], JSON.stringify(body));
  }
  assert.deepEqual((await send("ada@example.com", { sujet: "x" })).body.ignored_fields, ["sujet"]);
  assert.equal((await send("ada@example.com", { channel: "sms" })).status, 501);
  assert.equal((await call("GET", "/messages", undefined, { authorization: "Bearer nskey_live_real" })).status, 401);
  assert.equal((await call("GET", "/campaigns")).status, 501);
  assert.equal((await call("POST", "/webhooks", { url: "http://example.com", events: ["email.sent"] })).status, 422);
});
