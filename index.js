import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { createServer } from "node:http";

export const KEY = "nskey_live_sandbox"; // the only one it takes, so a real key cannot be used here by mistake
const FIELDS = ["channel", "to", "cc", "bcc", "subject", "body", "html", "template_id", "contact_id", "from", "from_email", "from_name", "reply_to", "headers", "tags", "data", "mail_action", "idempotency_key", "unless_inbound_since"];
const EMAIL_EVENTS = ["sent", "delivered", "bounced", "complained", "opened", "clicked", "failed", "received"].map((name) => `email.${name}`);
const ACCOUNT_EVENTS = ["campaign.completed", "campaign.failed", "campaign.stopped", "flow.paused", "sending.paused", "sending.limit_approaching", "sending.limit_reached", "import.completed", "import.failed", "domain.verified", "domain.verification_lost", "domain.dns_degraded", "webhook.disabled"];
const FEED = ["email.received", "email.delivered", "email.bounced", "email.complained"];
const RESERVED = /^(from|to|cc|bcc|subject|reply-to|return-path|dkim-signature|list-unsubscribe|list-unsubscribe-post|message-id|mime-version|x-nitro-.*|content-.*)$/i;
const ADDRESS = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

class Refusal extends Error {
  constructor(status, error_code, message, more, headers) {
    super(message);
    Object.assign(this, { status, headers, body: { error: true, code: status, message, error_code, ...more } });
  }
}
const invalid = (field, problem, more) => new Refusal(422, undefined, `${field} ${problem}`, { validation_errors: { [field]: [problem] }, ...more });
const notFound = (what) => new Refusal(404, undefined, `${what} not found`);
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const sorted = (value) => (Array.isArray(value) ? value.map(sorted) : isObject(value) ? Object.fromEntries(Object.keys(value).sort().map((key) => [key, sorted(value[key])])) : value);
const now = () => new Date().toISOString();
/** "Acme <hello@example.com>" -> hello@example.com */
const bare = (value) => (typeof value === "string" ? (/<([^<>]+)>\s*$/.exec(value)?.[1] ?? value).trim().toLowerCase() : "");

export async function createSandbox({ port = 0, stepMs = 1000, retryDelays = [1000, 2000, 4000, 8000, 16_000, 32_000], log = () => {} } = {}) {
  const messages = new Map();
  const keys = new Map(); // idempotency key -> { hash, message }, or { hash } after a 503
  const stops = new Map([["suppressed@example.com", { email: "suppressed@example.com", reason: "hard_bounce", at: now(), id: 1 }]]);
  const replies = new Map(); // address -> time of the last reply
  const hooks = new Map();
  const deliveries = [];
  const feed = [];
  const timers = new Set();
  let lastId = 1000;

  function later(ms, work) {
    const timer = setTimeout(() => (timers.delete(timer), work()), ms);
    timers.add(timer);
  }

  // --- webhooks ---

  function emit(type, data) {
    const id = `evt_${randomUUID()}`;
    const payload = { type, timestamp: now(), data };
    if (FEED.includes(type)) feed.push({ id, ...payload });
    for (const hook of hooks.values()) if (hook.enabled && hook.events.includes(type)) enqueue(hook, id, payload);
  }

  function enqueue(hook, event_id, payload) {
    const delivery = { id: ++lastId, event_id, event_type: payload.type, status: "pending", attempts: 0, last_response_status: null, last_error: null, payload, created_at: now() };
    deliveries.push({ hook: hook.id, delivery });
    const shown = { ...delivery };
    deliver(hook, delivery, JSON.stringify(payload));
    return shown;
  }

  async function deliver(hook, delivery, body) {
    const seconds = Math.floor(Date.now() / 1000);
    const signature = createHmac("sha256", Buffer.from(hook.secret.slice(6), "base64")).update(`${delivery.event_id}.${seconds}.${body}`).digest("base64");
    const headers = { "content-type": "application/json", "user-agent": "Nitrosend-Sandbox/0.1", "webhook-id": delivery.event_id, "webhook-timestamp": String(seconds), "webhook-signature": `v1,${signature}` };
    delivery.attempts++;
    try {
      const answer = await fetch(hook.url, { method: "POST", headers, body, redirect: "manual", signal: AbortSignal.timeout(10_000) });
      delivery.last_response_status = answer.status;
      delivery.last_error = answer.ok ? null : `HTTP ${answer.status}`;
      await answer.body?.cancel();
    } catch (error) {
      delivery.last_response_status = null;
      delivery.last_error = error.cause?.code ?? error.message;
    }
    log(`webhook ${delivery.event_type} ${delivery.last_error ?? "ok"}`);
    if (!delivery.last_error) delivery.status = "delivered";
    else if (delivery.attempts > retryDelays.length) delivery.status = "failed";
    else if (server.listening && hooks.has(hook.id)) later(retryDelays[delivery.attempts - 1], () => deliver(hook, delivery, body));
  }

  function createHook({ url, events, inbox_id = null, enabled = true }) {
    // Nitrosend takes public https addresses only. Your own computer is allowed here too: that is the point of a sandbox.
    if (typeof url !== "string" || !URL.canParse(url) || !/^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)[:/])/.test(url)) throw invalid("url", "must be an https address");
    if (!Array.isArray(events) || !events.length || events.some((event) => ![...EMAIL_EVENTS, ...ACCOUNT_EVENTS].includes(event))) throw invalid("events", "must list known events");
    if (hooks.size >= 10) throw invalid("base", "a brand can have up to 10 webhooks");
    const hook = { id: ++lastId, url, events, inbox_id, enabled, status: "active", failing_since: null, secret: `whsec_${randomBytes(24).toString("base64")}`, created_at: now(), updated_at: now() };
    hooks.set(hook.id, hook);
    return hook;
  }
  const masked = (hook) => ({ ...hook, secret: `whsec_...${hook.secret.slice(-4)}` });
  const hookOf = (id) => hooks.get(Number(id)) ?? raise(notFound("Webhook"));
  const raise = (error) => {
    throw error;
  };

  // --- sending ---

  function checkMessage(input) {
    const ignored_fields = Object.keys(input).filter((name) => !FIELDS.includes(name));
    const wrong = (field, problem) => raise(invalid(field, problem, { ignored_fields }));
    const { channel, to, subject, html, body, headers = {}, tags = {}, unless_inbound_since: since } = input;
    if (channel === "sms" || input.template_id || input.mail_action) throw new Refusal(501, "not_in_sandbox", "The sandbox sends email with html or body only. This answer is not Nitrosend's.");
    if (channel !== "email") wrong("channel", "must be email or sms");
    for (const [field, value] of [["to", to], ["reply_to", input.reply_to], ["from", input.from ?? input.from_email]]) if ((field === "to" || value !== undefined) && !ADDRESS.test(bare(value))) wrong(field, "must be an email address");
    for (const field of ["cc", "bcc"]) if (input[field] !== undefined && !(Array.isArray(input[field]) && input[field].every((value) => ADDRESS.test(bare(value))))) wrong(field, "must be a list of email addresses");
    if (typeof subject !== "string" || !subject) wrong("subject", "can't be blank");
    if (![html, body].some((value) => typeof value === "string" && value)) wrong("base", "one of html, body or template_id is needed");
    if (!isObject(headers) || Object.keys(headers).length > 20) wrong("headers", "must be an object with at most 20 headers");
    for (const [name, value] of Object.entries(headers)) {
      if (RESERVED.test(name)) wrong("headers", `${name} is reserved`);
      if (!/^[A-Za-z0-9-]{1,80}$/.test(name) || typeof value !== "string" || value.length > 2000 || /[\r\n]/.test(value)) wrong("headers", `${name} is not valid`);
    }
    if (!isObject(tags)) wrong("tags", "must be an object");
    for (const [name, value] of Object.entries(tags)) if (!/^[\w-]+$/.test(name) || !/^[\w-]+$/.test(String(value)) || ["account_id", "brand_id", "message_id"].includes(name)) wrong("tags", `${name} is not allowed`);
    if (since !== undefined && Number.isNaN(Date.parse(since))) wrong("unless_inbound_since", "must be an RFC 3339 time");
    if (bare(input.from ?? input.from_email).endsWith("@unverified.example")) wrong("from", "is not a verified sender");
    return ignored_fields;
  }

  const blocked = (address) => stops.has(address) && stops.get(address).reason !== "unsubscribe"; // an unsubscribe stops marketing only
  const replied = ({ to, since }) => since && replies.get(to) > Date.parse(since);

  /** The part of the recipient before "+" or "@" chooses what happens. */
  function send(input, header) {
    const key = header ?? input.idempotency_key;
    if (typeof key !== "string" || !key) throw new Refusal(400, "idempotency_key_required", "Send an Idempotency-Key header or an idempotency_key field.");
    const ignored_fields = checkMessage(input);
    const { idempotency_key, ...payload } = input;
    const hash = createHash("sha256").update(JSON.stringify(sorted(payload))).digest("hex");
    const earlier = keys.get(key);
    if (earlier && earlier.hash !== hash) throw new Refusal(409, "idempotency_conflict", "This idempotency key was used with a different payload.");
    if (earlier?.message) return [200, { ...show(earlier.message), ignored_fields }];

    const to = bare(input.to);
    const does = to.split(/[+@]/)[0];
    if (does === "busy" && !earlier) {
      keys.set(key, { hash });
      throw new Refusal(503, "delivery_evidence_pending", "Delivery checks have not finished. Retry with the same key.", { retryable: true, retry_at: new Date(Date.now() + stepMs).toISOString() }, { "retry-after": Math.ceil(stepMs / 1000) });
    }
    if (blocked(to)) throw new Refusal(422, "recipient_suppressed", "The recipient is suppressed.");
    if ([input.cc, input.bcc].flat().some((address) => blocked(bare(address)))) throw new Refusal(422, "other_recipient_suppressed", "A CC or BCC recipient is suppressed.");
    if (replied({ to, since: input.unless_inbound_since })) throw new Refusal(422, "inbound_since", "The recipient has written since then.");

    const message = { id: ++lastId, key, input, to, does, since: input.unless_inbound_since, status: "queued", reason: null, failure: null, sent_at: null, created_at: now() };
    if (does === "review") message.reason = "content_review_pending";
    messages.set(message.id, message);
    keys.set(key, { hash, message });
    later(does === "review" ? 2 * stepMs : stepMs, () => dispatch(message));
    return [201, { ...show(message), ignored_fields }];
  }

  const rfcId = ({ id, sent_at }) => (sent_at ? `<${id}.sandbox@mail.sandbox.example>` : null);
  const eventData = (message, more) => ({ message_id: message.id, to: message.to, subject: message.input.subject, idempotency_key: message.key, tags: Object.fromEntries(Object.entries(message.input.tags ?? {}).map(([name, value]) => [name, String(value)])), thread_id: `m${message.id}`, rfc_message_id: rfcId(message), ...more });

  function dispatch(message) {
    const { does, to } = message;
    message.reason = null;
    const failure = replied(message) ? { code: "inbound_since", reason: "The recipient has written since then.", category: "recipient" } : blocked(to) ? { code: "recipient_suppressed", reason: "The recipient is suppressed.", category: "recipient" } : does === "fail" ? { code: "provider_rejected", reason: "The sandbox was asked to fail this message.", category: "provider" } : null;
    if (failure) {
      Object.assign(message, { status: "failed", failure });
      return emit("email.failed", eventData(message, { failure }));
    }
    Object.assign(message, { status: "sent", sent_at: now() });
    emit("email.sent", eventData(message, { sent_at: message.sent_at }));
    later(stepMs, () => {
      if (does === "bounce") {
        stop(to, "hard_bounce");
        return emit("email.bounced", eventData(message, { bounce: { type: "hard", subtype: "NoEmail" } }));
      }
      emit("email.delivered", eventData(message));
      if (does === "complaint") {
        stop(to, "complaint");
        emit("email.complained", eventData(message, { complaint: { feedback_type: "abuse" } }));
      }
      if (does === "reply") later(stepMs, () => receive(message, "Can I change the delivery address?"));
    });
  }

  function receive(message, text) {
    replies.set(message.to, Date.now());
    const { message_id, idempotency_key, tags, thread_id } = eventData(message);
    emit("email.received", { message_id, idempotency_key, tags, from: message.to, to: bare(message.input.reply_to) || "inbox@sandbox.example", subject: `Re: ${message.input.subject}`, text, html: null, truncated: false, auto_submitted: false, attachments: [], conversation_id: message.id, conversation_message_id: ++lastId, thread_id, rfc_message_id: `<${lastId}@example.com>` });
  }

  function show(message) {
    const { id, to, input, status, reason, failure, sent_at, created_at } = message;
    const recipients = { to: [to], cc: input.cc ?? [], bcc: input.bcc ?? [] };
    return {
      ...{ id, channel: "email", to, recipients, subject: input.subject, status, provider_id: sent_at && `sandbox-${id}`, rfc_message_id: rfcId(message), sent_at, created_at },
      ...{ status_reason_code: reason, status_reason: reason && "Nitrosend is checking the content.", ...(reason && { status_reason_category: "content_review" }) },
      ...{ failure_code: failure?.code ?? null, failure_reason: failure?.reason ?? null, ...(failure && { failure_category: failure.category }) },
    };
  }

  function lookup({ idempotency_key: key, id }) {
    if ((key === undefined) === (id === undefined)) throw new Refusal(400, undefined, "Give exactly one of idempotency_key and id.");
    const message = key === undefined ? messages.get(Number(id)) : keys.get(key)?.message;
    if (!message) return { item: null };
    const { input, status, reason, failure, sent_at } = message;
    const early = ["recipient_suppressed", "inbound_since"].includes(failure?.code); // stopped before it went
    const item = { id: String(message.id), idempotency_key: message.key, thread_id: `m${message.id}`, rfc_message_id: rfcId(message), to: message.to, from_email: bare(input.from ?? input.from_email) || "hello@sandbox.example", from_name: input.from_name ?? null, reply_to: input.reply_to ?? null, subject: input.subject, body: input.body ?? null, in_reply_to: input.headers?.["In-Reply-To"] ?? null };
    return { item: { ...item, status: early ? "refused" : { queued: "pending" }[status] ?? status, status_reason_code: reason, sent_at, ...(early && { refusal: { code: failure.code, reason: failure.reason } }) } };
  }

  // --- suppressions ---

  function stop(email, reason) {
    if (stops.get(email)?.reason !== reason) stops.set(email, { id: ++lastId, email, reason, at: now() });
  }

  function addStop({ email, reason }) {
    if (!ADDRESS.test(bare(email))) throw invalid("email", "must be an email address");
    const kept = { unsubscribe: "unsubscribe", complaint: "complaint", bounce: "hard_bounce" }[reason];
    if (typeof reason !== "string" || !kept) throw invalid("reason", "must be unsubscribe, complaint or bounce");
    if (!blocked(bare(email))) stop(bare(email), kept); // a weaker stop does not replace a stronger one
    return { address: bare(email), suppressed: true, reason: stops.get(bare(email)).reason };
  }

  function checkStop({ email }) {
    if (!email) throw new Refusal(400, undefined, "Give an email.");
    const found = stops.get(bare(email));
    const list = found ? [{ scope: "brand", reason: found.reason, blocks: found.reason === "unsubscribe" ? "marketing" : "all", occurred_at: found.at }] : [];
    return { address: bare(email), suppressed: list.length > 0, reason: found?.reason ?? null, stops: list };
  }

  const showStop = ({ id, email, reason, at }) => ({ id, email, reason, scope: "brand_scoped", brand_id: 1, active: true, contact_id: null, source_provider: "sandbox", event_occurred_at: at, expires_at: null, created_at: at, updated_at: at });

  // --- lists ---

  function page(items, { page: number = "1", limit = "25" }) {
    const [at, size] = [Number(number), Number(limit)];
    if (![at, size].every((value) => Number.isInteger(value) && value > 0) || size > 100) throw invalid("limit", "must be 1 to 100, and page 1 or more");
    const pages = Math.ceil(items.length / size);
    const headers = { "x-total-count": items.length, "x-total-pages": pages, "x-page-number": at, ...(at < pages && { "x-next-page": at + 1 }), ...(at > 1 && { "x-prev-page": at - 1 }) };
    return [200, items.slice((at - 1) * size, at * size), headers];
  }

  /** The cursor is the number of events before it. */
  function events({ after, from, events: names, limit = "50" }) {
    const size = Number(limit);
    if ((after !== undefined && !/^\d+$/.test(after)) || !Number.isInteger(size) || size < 1 || size > 100) throw new Refusal(400, undefined, "The cursor or the limit is not valid.");
    let at = after === undefined ? (from === "start" ? 0 : feed.length) : Number(after);
    const wanted = names?.split(",");
    const found = [];
    for (; at < feed.length && found.length < size; at++) if (!wanted || wanted.includes(feed[at].type)) found.push(feed[at]);
    return { events: found, cursor: String(at), more: at < feed.length };
  }

  const newest = (map) => [...map.values()].reverse();
  const routes = [
    ["POST", /^\/messages$/, ({ input, headers }) => send(input, headers["idempotency-key"])],
    ["GET", /^\/messages$/, ({ query }) => page(newest(messages).filter((m) => !query.status || m.status === query.status).map(show), query)],
    ["GET", /^\/messages\/lookup$/, ({ query }) => [200, lookup(query)]],
    ["GET", /^\/messages\/(\d+)$/, ({ id }) => [200, show(messages.get(Number(id)) ?? raise(notFound("Message")))]],
    ["GET", /^\/suppressions$/, ({ query }) => page(newest(stops).filter((s) => ["email", "reason"].every((name) => !query[name] || s[name] === query[name])).map(showStop), query)],
    ["POST", /^\/suppressions$/, ({ input }) => [201, addStop(input)]],
    ["GET", /^\/suppressions\/check$/, ({ query }) => [200, checkStop(query)]],
    ["GET", /^\/webhooks$/, ({ query }) => page(newest(hooks).map(masked), query)],
    ["POST", /^\/webhooks$/, ({ input }) => [201, createHook(input)]],
    ["GET", /^\/webhooks\/events$/, ({ query }) => [200, events(query)]],
    ["GET", /^\/webhooks\/(\d+)$/, ({ id, query }) => [200, query.reveal === "true" ? hookOf(id) : masked(hookOf(id))]],
    ["DELETE", /^\/webhooks\/(\d+)$/, ({ id }) => {
      const hook = hookOf(id);
      hooks.delete(hook.id);
      return [200, masked(hook)];
    }],
    ["POST", /^\/webhooks\/(\d+)\/test$/, ({ id, input: { type = "email.delivered" } }) => {
      const hook = hookOf(id);
      if (!EMAIL_EVENTS.includes(type)) throw invalid("type", "the sandbox sends email events only");
      const nulls = { message_id: null, thread_id: null, rfc_message_id: null, tags: {}, test: true };
      const data = type === "email.received" ? { ...nulls, from: "ada@example.com", to: "inbox@sandbox.example", subject: "Test", text: "Test", html: null, truncated: false, auto_submitted: false, attachments: [], conversation_id: null, conversation_message_id: null } : { ...nulls, to: "ada@example.com", subject: "Test" };
      return [202, enqueue(hook, `evt_${randomUUID()}`, { type, timestamp: now(), data })];
    }],
    ["GET", /^\/webhooks\/(\d+)\/deliveries$/, ({ id, query }) => page(deliveries.filter(({ hook }) => hook === hookOf(id).id).map(({ delivery }) => delivery).reverse(), query)],
  ];

  const server = createServer(async (req, res) => {
    const { pathname, searchParams } = new URL(req.url, "http://sandbox");
    const answer = (status, body, headers) => res.writeHead(status, { "content-type": "application/json", ...headers }).end(JSON.stringify(body));
    try {
      let raw = "";
      for await (const chunk of req.setEncoding("utf8")) raw += chunk;
      if (req.headers.authorization !== `Bearer ${KEY}`) throw new Refusal(401, undefined, `Invalid or missing API key. The sandbox takes only ${KEY}.`);
      const path = /^\/v1\/my(\/.*)$/.exec(pathname)?.[1];
      const route = routes.find(([method, pattern]) => method === req.method && pattern.test(path ?? ""));
      if (!route) throw new Refusal(501, "not_in_sandbox", `The sandbox has no ${req.method} ${pathname}. This answer is not Nitrosend's.`);
      let input = {};
      if (raw) {
        try {
          input = JSON.parse(raw);
        } catch {
          input = null;
        }
        if (!isObject(input)) throw new Refusal(400, undefined, "The body is not a JSON object.");
      }
      const [status, body, headers] = route[2]({ id: route[1].exec(path)[1], input, headers: req.headers, query: Object.fromEntries(searchParams) });
      log(`${req.method} ${pathname} ${status}`);
      if (req.headers["x-sandbox"] === "lost") return req.socket.destroy(); // the work is done, the answer is not
      answer(status, body, headers);
    } catch (error) {
      if (!(error instanceof Refusal)) console.error(error);
      const { status, body, headers } = error instanceof Refusal ? error : new Refusal(500, undefined, "The sandbox has a bug.");
      log(`${req.method} ${pathname} ${status} ${body.error_code ?? body.message}`);
      answer(status, body, headers);
    }
  });
  await new Promise((ready, fail) => server.once("error", fail).listen(port, "127.0.0.1", ready));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    close() {
      timers.forEach(clearTimeout);
      server.closeAllConnections?.();
      return new Promise((done) => server.close(done));
    },
  };
}
