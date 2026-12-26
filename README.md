# nitrosend-sandbox (unofficial)

A local stand-in for the transactional email part of the [Nitrosend API](https://docs.nitrosend.com/integrations/rest-api). Test receipts, retries, bounces, replies and webhooks without sending an email. Node 18 or later, no dependencies. Built from the public docs and API file by Vivek Kumar Sulaniya. Not affiliated with Nitrosend.

```bash
npx github:Vivek300705/NitrosendSandbox
```

It listens on `http://127.0.0.1:8000` only, never calls the real API and takes one fake key, `nskey_live_sandbox`. Port 8000 is the "Local development" server in Nitrosend's own API file.

```bash
curl -X POST http://127.0.0.1:8000/v1/my/messages \
  -H "Authorization: Bearer nskey_live_sandbox" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: welcome-1" \
  -d '{ "channel": "email", "to": "bounce@example.com", "subject": "Welcome", "body": "Hello" }'
```

With the official SDK, pass one object. A second argument is ignored, and your request would go to the real API:

```js
const ns = new Nitrosend({ apiKey: "nskey_live_sandbox", baseUrl: "http://127.0.0.1:8000" });
```

## The recipient chooses what happens

Only the part before `@` or `+` counts, so `bounce+1@example.com` works too.

| Recipient | Result |
|---|---|
| anyone else | queued, then `email.sent` and `email.delivered` |
| `bounce@…` | `email.sent`, then `email.bounced`; the next send is refused with `recipient_suppressed` |
| `complaint@…` | delivered, then `email.complained`; the next send is refused |
| `reply@…` | delivered, then `email.received`; `unless_inbound_since` then stops a follow-up |
| `fail@…` | accepted, then `email.failed` |
| `review@…` | queued with `content_review_pending` first, sent later |
| `busy@…` | the first try of a key gets `503 delivery_evidence_pending`; the same key works afterwards |
| `suppressed@example.com` | refused from the start |

Send the header `x-sandbox: lost` and the email is accepted but the connection drops, so you can test your `lookup` and retry code. A sender at `@unverified.example` is refused.

## What it covers

- `POST /messages`, `GET /messages`, `GET /messages/{id}`, `GET /messages/lookup`
- `GET` and `POST /suppressions`, `GET /suppressions/check`
- `GET`, `POST` and `DELETE /webhooks`, `POST /webhooks/{id}/test`, `GET /webhooks/{id}/deliveries`, `GET /webhooks/events`
- Signed webhooks, retried with the same `webhook-id`. The waits are 1 to 32 seconds instead of 1 minute to 24 hours, and `http://localhost` addresses are allowed.
- Idempotency: the same key and payload return the first message, another payload gets `409 idempotency_conflict`.

SMS, templates, campaigns, contacts, threads and everything else answer `501`, which is not an answer Nitrosend gives.

`PORT` changes the port and `STEP_MS` the time between steps (1000). In tests, use it directly:

```js
import { createSandbox, KEY } from "nitrosend-sandbox";

const sandbox = await createSandbox({ stepMs: 10 });
// ... point your code at sandbox.url ...
await sandbox.close();
```

## Not tested

It has not been compared with a real Nitrosend account. The answers fit the published API file, but the wording of messages and some choices are guesses: the `failure_code` of `fail@…`, and the exact 422 for a suppressed recipient. Data is kept in memory and is gone when it stops.

MIT licence.
