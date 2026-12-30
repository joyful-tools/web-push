# Usage Guide

## Generating VAPID Keys

Generate a P-256 VAPID key pair once and store `jwk` securely as a server secret. Pass `publicKey` to `PushManager.subscribe({ applicationServerKey })` on the client:

```ts
import { generateVapidKeys } from '@joyful.tools/web-push';

export async function createKeys(): Promise<{ readonly publicKey: string; readonly secretJson: string }> {
  const { jwk, publicKey } = await generateVapidKeys();
  return {
    publicKey,
    secretJson: JSON.stringify(jwk),
  };
}
```

## Pure Request Construction (Without Network I/O)

Use `buildWebPushRequest` to inspect or queue encrypted requests before sending them:

```ts
import { buildWebPushRequest } from '@joyful.tools/web-push';

import type { PushSubscription, VapidKeys } from '@joyful.tools/web-push';

export async function prepareNotification(subscription: PushSubscription, vapidKeys: VapidKeys): Promise<Request> {
  const request = await buildWebPushRequest(
    {
      payload: JSON.stringify({ title: 'Build passed' }),
      subject: 'mailto:ops@example.com',
      ttl: 600,
      urgency: 'high',
      topic: 'ci-status',
    },
    subscription,
    vapidKeys,
  );

  return new Request(request.url, {
    method: request.method,
    headers: request.headers,
    body: request.body,
  });
}
```

## Importing Raw Base64url VAPID Keys

If your application stores `VAPID_PUBLIC_KEY` (65-byte uncompressed key) and `VAPID_PRIVATE_KEY` (32-byte private key) as base64url strings, convert them with `importVapidKeys` or pass `{ publicKey, privateKey }` directly:

```ts
import { createWebPushClient, importVapidKeys } from '@joyful.tools/web-push';

import type { PushSubscription } from '@joyful.tools/web-push';

export async function sendWithRawKeys(subscription: PushSubscription, publicKey: string, privateKey: string): Promise<void> {
  const jwk = importVapidKeys(publicKey, privateKey);
  const client = createWebPushClient(jwk);

  await client.send(
    {
      payload: JSON.stringify({ title: 'Batch update' }),
      subject: 'mailto:ops@example.com',
      ttl: 3600,
    },
    subscription,
    { signal: AbortSignal.timeout(5_000) },
  );
}
```

## Legacy `aesgcm` Content Encoding

By default, `buildWebPushRequest` and `sendWebPush` use RFC 8291 (`aes128gcm`). To interoperate with legacy push services requiring `aesgcm`:

```ts
import { buildWebPushRequest } from '@joyful.tools/web-push';

import type { PushSubscription, VapidKeys, WebPushRequest } from '@joyful.tools/web-push';

export async function buildLegacyRequest(subscription: PushSubscription, vapidKeys: VapidKeys): Promise<WebPushRequest> {
  return buildWebPushRequest(
    {
      payload: 'Hello',
      subject: 'mailto:ops@example.com',
      ttl: 3600,
    },
    subscription,
    vapidKeys,
    { contentEncoding: 'aesgcm' },
  );
}
```
