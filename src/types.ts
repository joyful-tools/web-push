import type { WebPushResultType } from './result.ts';

export interface PushSubscriptionKeys {
	/** Client P-256 ECDH public key (uncompressed, base64url encoded). */
	readonly p256dh: string;
	/** Client 16-byte authentication secret (base64url encoded). */
	readonly auth: string;
}

export interface PushSubscription {
	readonly endpoint: string;
	readonly keys: PushSubscriptionKeys;
}

export type PushUrgency = 'very-low' | 'low' | 'normal' | 'high';

export type WebPushContentEncoding = 'aes128gcm' | 'aesgcm';

export interface WebPushMessage {
	readonly payload: string | Uint8Array;
	/** VAPID subject URI (`mailto:...` or `https://...`). */
	readonly subject: string;
	/** Time-to-live in seconds (RFC 8030). */
	readonly ttl: number;
	readonly urgency?: PushUrgency;
	/** Optional RFC 8030 Topic header (up to 32 URL-safe base64 characters). */
	readonly topic?: string;
}

/** Public P-256 JWK coordinates (`x` and `y`). */
export type VapidPublicKey = JsonWebKey & {
	readonly x: string;
	readonly y: string;
};

/** P-256 JWK key pair containing public coordinates (`x`, `y`) and private coordinate (`d`) for VAPID signing. */
export type VapidKeys = VapidPublicKey & {
	readonly d: string;
};

/** Base64url-encoded raw P-256 VAPID key pair (65-byte uncompressed public key and 32-byte private key). */
export interface RawVapidKeys {
	readonly publicKey: string;
	readonly privateKey: string;
}

/** VAPID signing key material accepted as either a P-256 JWK key pair or raw base64url strings. */
export type VapidKeysInput = VapidKeys | RawVapidKeys;

export interface GeneratedVapidKeys {
	/** Private + public P-256 JWK for server-side VAPID signing. */
	readonly jwk: VapidKeys;
	/** Base64url-encoded 65-byte uncompressed public key for browser `PushManager.subscribe()`. */
	readonly publicKey: string;
	/** Base64url-encoded 32-byte raw P-256 private key. */
	readonly privateKey: string;
}

export interface VapidHeaderOptions {
	/** JWT lifetime in seconds (defaults to 43200 / 12 hours, max 86400). */
	readonly expirationSeconds?: number;
	/** Optional clock override returning epoch milliseconds for deterministic testing. */
	readonly now?: () => number;
}

export interface WebPushRequestOptions extends VapidHeaderOptions {
	/** Content encoding to use (defaults to RFC 8291 `'aes128gcm'`). */
	readonly contentEncoding?: WebPushContentEncoding;
}

export interface WebPushSendOptions extends WebPushRequestOptions {
	/** Optional custom `fetch` implementation for testing or custom transports. */
	readonly fetch?: typeof globalThis.fetch;
	/** Optional `AbortSignal` to cancel or time out the underlying `fetch` request. */
	readonly signal?: AbortSignal;
}

export interface WebPushRequest {
	readonly url: string;
	readonly method: 'POST';
	readonly headers: Readonly<Record<string, string>>;
	readonly body: Uint8Array<ArrayBuffer>;
}

export interface WebPushResponse {
	readonly result: WebPushResultType;
	readonly response: Response;
}

export interface WebPushClient {
	generateVapidHeaders(endpoint: string, subject: string, options?: VapidHeaderOptions): Promise<{ readonly Authorization: string }>;
	generateVapidV1Headers(
		endpoint: string,
		subject: string,
		options?: VapidHeaderOptions,
	): Promise<{ readonly Authorization: string; readonly 'Crypto-Key': string }>;
	buildRequest(message: WebPushMessage, subscription: PushSubscription, options?: WebPushRequestOptions): Promise<WebPushRequest>;
	send(message: WebPushMessage, subscription: PushSubscription, options?: WebPushSendOptions): Promise<WebPushResponse>;
}
