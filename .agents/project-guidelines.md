# webhook-kit project guidelines

`@andrewpopov/webhook-kit`: framework-agnostic outbound webhook delivery: HMAC signing, fire-time SSRF re-check, bounded fan-out, and a receiver-side verifier. The body shape, URL guard, replay store and logging are injected by the app. One entry point (`src/index.ts`). Behaviour and exports: the README `## API`. Fleet-wide boundaries: `packages-meta`.

## Commands and gates

Run each through `lane run --repo webhook-kit --lane <lane> -- <cmd>` (`~/proj/CLAUDE.md`, *Tests and lanes*).

| Command | What it does |
|---|---|
| `npm run typecheck` | `tsc --noEmit -p tsconfig.typecheck.json` |
| `npm test` | `vitest run` (`src/__tests__/index.test.ts`) |
| `npm run compile` | `tsc` into `dist/` |
| `npm run verify:dist-fresh` | fails when committed `dist/` differs from a fresh compile |
| `npm run verify:pack` | packs the tarball and checks CJS and ESM named exports in a throwaway project |
| `npm run verify` | typecheck, test, compile, verify:dist-fresh, verify:pack, in that order |
| `npm run release:check` / `release:hygiene` | release-kit gates (see `RELEASING.md`) |

`.githooks/pre-push` (enabled by `npm run hooks`) runs `npm install --prefer-offline`, fails if the lockfile moves, runs `deploy-kit verify-pins`, then `npm run verify`. `.github/workflows/ci.yml` runs typecheck, test, verify:pack, a `git diff --exit-code dist` after compile, and `release:hygiene` on pull requests.

## Architecture rules

- `src/index.ts` is the only entry point; every export is a compatibility commitment.
- Zero runtime dependencies: Node `crypto` and the global `fetch`.
- Signing is mandatory on the safe path: `deliverWebhook` and `deliverWebhooks` skip (never send) a target with no secret or when `assertSafeUrl` is absent. Only `deliverWebhookUnsafe` may send unsigned or unguarded.
- The URL guard runs per attempt, and every request uses `redirect: 'manual'` so a 3xx cannot bounce past it.
- Delivery never throws (guard rejection, timeout and transport failure come back in `DeliveryResult`); the one exception is an invalid `concurrency`, which throws `TypeError`.
- Result URLs and error text are redacted (credentials, query and hash removed).
- Signature freshness and the replay-claim expiry both come from `freshnessCutoffMs`; never compute them separately.
- `dist/` is committed and must match `src/`.

## Conventions

- A user-visible change adds a fragment under `.changes/unreleased/` (`RELEASING.md`).
- Code standards: `agent_brain/knowledge/shared-package-standards.md`. Contribution and release mechanics: `CONTRIBUTING.md`, `RELEASING.md`.

## Pointers

- `README.md` `## API`: exports, options, headers, results; `## Signature scheme`: the wire format.
- `packages-meta`: fleet architecture and composition rules.
