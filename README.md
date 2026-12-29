# @joyful.tools/web-push

Zero-dependency Web Crypto implementation of Web Push (RFC 8291 `aes128gcm`, legacy `aesgcm`, and RFC 8292 VAPID) for Node.js, Cloudflare Workers, Deno, Bun, and modern browsers.

- Defaults to RFC 8291 `aes128gcm` (compatible with Chrome, Firefox, Edge, and Safari) with opt-in legacy `aesgcm`
- RFC 8292 VAPID (`ES256` JWT) header generation and P-256 key generation via Web Crypto
- Separates pure cryptographic request building (`buildWebPushRequest`) from `fetch` delivery (`sendWebPush`)
- Zero runtime dependencies

## Install

```bash
pnpm add @joyful.tools/web-push
```

## Quick Start

```ts
import { WebPushResult, generateVapidKeys, sendWebPush } from '@joyful.tools/web-push';

const { jwk } = await generateVapidKeys();

const subscription = {
  endpoint: 'https://fcm.googleapis.com/fcm/send/example',
  keys: {
    p256dh: 'BACRqsrr7LH3mVExd_lkMCCoi35Q8uqvBOE45nE_xqXWYvBPrU5LqGAioAZDK9WWtZcQOZgJZa1INR1_hiJueZk',
    auth: 'iEKQbR_pflFFTkifaf3LqA',
  },
};

const { result } = await sendWebPush(
  {
    payload: JSON.stringify({ title: 'Hello', body: 'New update available' }),
    subject: 'mailto:ops@example.com',
    ttl: 3600,
    urgency: 'normal',
  },
  subscription,
  jwk,
);

if (result === WebPushResult.NOT_SUBSCRIBED) {
  console.log('Remove stale subscription');
}
```

See [USAGE.md](./USAGE.md) for pure request building, VAPID key generation, and legacy `aesgcm` support.

## License

MIT
