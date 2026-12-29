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

/** P-256 JWK key pair containing at minimum public coordinates `x` and `y` (and `d` for signing). */
export type VapidKeys = JsonWebKey & {
	readonly x: string;
	readonly y: string;
};

export interface GeneratedVapidKeys {
	/** Private + public P-256 JWK for server-side VAPID signing. */
	readonly jwk: VapidKeys & { readonly d: string };
	/** Base64url-encoded 65-byte uncompressed public key for browser `PushManager.subscribe()`. */
	readonly publicKey: string;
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
