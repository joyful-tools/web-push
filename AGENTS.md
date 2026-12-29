# AGENTS.md

Operational guide for working on `@joyful.tools/web-push`.

## Where to Look

| Area                                            | Path                                                 |
| :---------------------------------------------- | :--------------------------------------------------- |
| Public entrypoint                               | `src/index.ts`                                       |
| Public API manifest                             | `public-api.ts`                                      |
| Request builder and fetch sender                | `src/web-push.ts`                                    |
| RFC 8291 `aes128gcm` and `aesgcm` encryption    | `src/encryption.ts`                                  |
| RFC 8292 VAPID JWT signing                      | `src/vapid.ts`                                       |
| P-256 key generation and encoding               | `src/keys.ts`                                        |
| HKDF-SHA-256 derivation                         | `src/hkdf.ts`                                        |
| Base64 / base64url and byte helpers             | `src/base64.ts`, `src/bytes.ts`                      |
| Unit tests (including RFC 8291 decryptor)       | `src/web-push.test.ts`                               |
| Toolchain config (pack, lint, fmt, test, hooks) | `vite.config.ts`                                     |
| Docs & package verification                     | `scripts/check-docs.ts`, `scripts/verify-package.ts` |

## Non-Negotiable Conventions

- Keep `@joyful.tools/web-push` **zero runtime dependencies** and pure Web Standards (`crypto.subtle`, `fetch`, `TextEncoder`/`TextDecoder`).
- Keep cryptographic construction (`buildWebPushRequest`, `encryptWebPushPayload`, `generateVapidHeaders`) pure and separate from network I/O (`sendWebPush`).
- Never use `as` type assertions, `any`, `null`, `@ts-ignore`, `@ts-expect-error`, `Array.prototype.reduce`, or `forEach`.
- Import test helpers from `'vite-plus/test'` and config helpers from `'vite-plus'`.

## Commands

```bash
vp run check          # Full gate: docs:check, vp check, knip, test:coverage, build + verify
vp run test           # Run unit tests
vp run typecheck      # Docs check and TypeScript check
vp run lint           # Format check and Oxlint
vp run format         # Format and autofix
vp run build          # Typecheck, vp pack, and tarball verification
vp run knip           # Unused files and dependencies check
```

## Changesets

- Always create changesets with `vp exec changeset`; never hand-craft `.changeset/` files.
- Leave versioning and publishing to `.github/workflows/release.yml`.

## Definition of Done

A previous passing run is never evidence for a later edit. Before finishing, run `vp run check` and confirm zero errors.
