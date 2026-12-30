# @joyful.tools/web-push

## 0.2.0

### Minor Changes

- [`a6e7c74`](https://github.com/joyful-tools/web-push/commit/a6e7c7487f1670dddc27fda62c8a2301b27213af) Thanks [@web-flow](https://github.com/web-flow)! - Harden Web Push status handling, VAPID key ergonomics, payload validation, and client reuse:
  
  - Limit `WebPushResult.NOT_SUBSCRIBED` to HTTP `404` and `410`, classifying `400`/`401`/`403` as `WebPushResult.ERROR`.
  - Export `importVapidKeys(publicKey, privateKey)` and accept `{ publicKey, privateKey }` raw base64url VAPID keys alongside JWK across signing/sending APIs; include `privateKey` in `generateVapidKeys()`.
  - Enforce the single-record RFC 8188 `aes128gcm` payload ceiling (`MAX_AES128GCM_PAYLOAD_BYTES = 4079`) with a `RangeError`.
  - Require `d: string` on `VapidKeys` and `assertVapidKeys` (introducing `VapidPublicKey` for public-only JWKs).
  - Add `createWebPushClient` to reuse the imported VAPID signing `CryptoKey`, forward `signal?: AbortSignal` in `WebPushSendOptions`, validate RFC 8030 `topic` and RFC 8292 `subject` (`isValidWebPushTopic`, `isValidVapidSubject`), and remove the unrelated `generateRandomId` export.
