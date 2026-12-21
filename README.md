# @andrewpopov/webhook-kit

Framework-agnostic **outbound webhook delivery** for Node services. Owns the
security-sensitive core that repos kept re-implementing and drifting on:

- Required HMAC-SHA256 signing over `` `${timestamp}.${deliveryId}.${body}` ``
  with `X-Webhook-Signature: sha256=<hex>`, `X-Webhook-Timestamp`, and a unique
  `X-Webhook-Delivery-Id` header.
- A required **fire-time SSRF re-check** hook — the app injects its own URL
  guard, run per attempt. The guard must use a pinned transport for full DNS
  rebinding protection.
- Per-attempt timeout and `redirect: 'manual'` (a 3xx can't bounce past the guard).
- Bounded fan-out concurrency and error isolation: delivery failures come back
  in the result.
- A matching **receiver-side verifier** so subscribers (and your tests) can
  verify what this library signs, with a freshness window.

Zero runtime dependencies — Node `crypto` and the global `fetch` (Node ≥ 20).

## Install

```
npm install github:andrewpopov/webhook-kit#v1.0.4
```

## Sending

```ts
import { deliverWebhooks, matchesEvent } from '@andrewpopov/webhook-kit';

async function fire(event: string, payload: Record<string, unknown>) {
  const targets = (await listActiveWebhooks())
    .filter((w) => matchesEvent(JSON.parse(w.events), event))
    .map((w) => ({ url: w.url, secret: w.secret, id: w.id }));

  // Each consumer keeps its own body shape — the library signs whatever you pass.
  const body = JSON.stringify({ event, timestamp: new Date().toISOString(), ...payload });

  const results = await deliverWebhooks(targets, body, {
    assertSafeUrl: (url) => assertPublicHttpUrl(url), // your SSRF guard; throw to skip
    timeoutMs: 10_000,
    concurrency: 8,
  });

  for (const r of results) {
    if (r.skipped) log.warn('webhook skipped (unsafe url)', { id: r.id });
    else if (!r.ok) log.warn('webhook delivery failed', { id: r.id, status: r.status, err: r.error?.message });
  }
}
```

The body shape and the SSRF guard are injected, so a consumer's exact wire
contract and logging are preserved — only the signing/transport core is shared.

## Receiving (subscriber side)

```ts
import { verifyWebhookDelivery } from '@andrewpopov/webhook-kit';

app.post('/hook', async (req, res) => {
  const ok = await verifyWebhookDelivery({
    secret: MY_SECRET,
    rawBody: req.rawBody,                       // the exact bytes received
    signatureHeader: req.header('X-Webhook-Signature'),
    timestampHeader: req.header('X-Webhook-Timestamp'),
    deliveryIdHeader: req.header('X-Webhook-Delivery-Id'),
    replayStore: deliveries,                   // atomic `claim(id, expiresAt)` store
    toleranceSec: 300,                          // reject deliveries older than 5 min
  });
  if (!ok) return res.status(401).end();
  // ... handle the verified event
});
```

## API

One entry point: `@andrewpopov/webhook-kit` (`dist/index.js`).

### Constants

- `SIGNATURE_HEADER`: `'X-Webhook-Signature'`.
- `TIMESTAMP_HEADER`: `'X-Webhook-Timestamp'`.
- `DELIVERY_ID_HEADER`: `'X-Webhook-Delivery-Id'`.
- `DEFAULT_TIMEOUT_MS`: `10_000`.
- `DEFAULT_TOLERANCE_SEC`: `300`.

### Sending

- `deliverWebhook(target: WebhookTarget, body: string, options: DeliverOptions): Promise<DeliveryResult>`: one signed, guarded `POST` (`redirect: 'manual'`, abort after `timeoutMs`). Never throws. A missing `target.secret` returns `skipped: true` with error "Webhook signing secret is required"; a missing `assertSafeUrl` returns `skipped: true` with "Webhook URL guard is required"; a guard that throws or rejects returns `skipped: true` with that error. Nothing is sent in those cases. `ok` and `status` come from the response.
- `deliverWebhooks(targets: readonly WebhookTarget[], body: string, options: DeliverOptions): Promise<DeliveryResult[]>`: `deliverWebhook` per target with at most `concurrency` in flight (default `8`); results keep target order. Rejects with `TypeError('concurrency must be a positive integer')` (the function is async, so it never throws synchronously) for an invalid `concurrency`.
- `deliverWebhookUnsafe(target, body, options: UnsafeDeliverOptions = {}): Promise<DeliveryResult>`: migration-only; sends even with no secret (unsigned) or no `assertSafeUrl`.
- `buildSignedHeaders(secret: string | null | undefined, body: string, options: BuildHeadersOptions = {}): { headers, timestamp, deliveryId }`: `Content-Type` (default `application/json`) plus, when `secret` is truthy, the three `X-Webhook-*` headers. `timestamp` is unix seconds; `deliveryId` defaults to `crypto.randomUUID()`.
- `signWebhookDelivery(secret, timestamp, deliveryId, body): string`: `sha256=<hex>` over `${timestamp}.${deliveryId}.${body}`.
- `signWebhookBody(secret, timestamp, body): string`: legacy `sha256=<hex>` over `${timestamp}.${body}`.
- `matchesEvent(subscribedEvents: readonly string[], event: string): boolean`: exact match or a `'*'` entry.
- `generateWebhookSecret(): string`: 256-bit hex secret.
- `resolveSecretRotation(input: string | null | undefined): string | undefined`: `undefined` leaves the secret unchanged; a non-empty string is used as is; `null` or `''` returns a fresh secret.

### Receiving

- `verifyWebhookDelivery(params: VerifyParams & { deliveryIdHeader; replayStore: WebhookReplayStore }): Promise<boolean>`: recommended. Requires a delivery ID matching `^[A-Za-z0-9._-]{1,200}$`, a valid delivery-ID-bound signature and a fresh timestamp, then claims the ID. A replay, or a `claim` that throws, returns `false`. The claim is held through the end of the final fresh second.
- `verifyWebhookSignature(params: VerifyParams): boolean`: signature (constant-time) and freshness only; no replay claim. Without `deliveryIdHeader` it checks the legacy two-part signature. Timestamp must be digits; future-dated beyond `toleranceSec` is rejected.

### Types

- `WebhookTarget`: `url`, `secret?: string | null`, `id?` (echoed in the result).
- `DeliverOptions`: `assertSafeUrl: (url) => unknown` (required; only whether it throws matters), `timeoutMs?` (`10000`), `fetchImpl?` (global `fetch`), `now?` (unix ms), `contentType?`, `concurrency?` (`8`, used by `deliverWebhooks`).
- `UnsafeDeliverOptions`: `DeliverOptions` with `assertSafeUrl` optional.
- `DeliveryResult`: `url` (redacted), `id?`, `deliveryId?`, `ok`, `status?`, `skipped?`, `error?: Error`.
- `BuildHeadersOptions`: `now?`, `contentType?`, `deliveryId?`.
- `VerifyParams`: `secret`, `rawBody`, `signatureHeader`, `timestampHeader`, `deliveryIdHeader?`, `toleranceSec?` (`300`), `now?`.
- `WebhookReplayStore`: `claim(deliveryId: string, expiresAt: Date): Promise<boolean> | boolean`; atomic, `false` when already claimed.

## Signature scheme

```
X-Webhook-Timestamp: <unix-seconds>
X-Webhook-Delivery-Id: <unique-id>
X-Webhook-Signature: sha256=HMAC_SHA256(secret, `${X-Webhook-Timestamp}.${X-Webhook-Delivery-Id}.${rawBody}`)
```

A receiver reconstructs the three-part input, compares the HMAC constant-time,
and rejects deliveries outside its freshness window. Call `verifyWebhookDelivery`
with a replay store whose `claim(deliveryId, expiresAt)` operation is atomic: it
must return `false` when the ID was already claimed, and retain a claim through
`expiresAt`. This package provides the protocol and fail-closed contract; storage
selection remains application-owned.

`signWebhookBody` and `verifyWebhookSignature` remain for legacy wire
compatibility. They check only signature and freshness, so they do not provide
replay prevention.

## Verify locally

```bash
npm ci
npm run verify
npm audit --omit=dev --audit-level=high
```

## Standards

See `agent_brain/knowledge/shared-package-standards.md` for the shared package standards.

## Project policies

See [Contributing](./CONTRIBUTING.md), [Support](./SUPPORT.md), and the
[Security Policy](./SECURITY.md). This package is licensed under [MIT](./LICENSE).
