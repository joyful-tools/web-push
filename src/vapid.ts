import { encodeBase64Url } from './base64.ts';
import { encodeUtf8 } from './bytes.ts';
import { exportUncompressedPublicKey, normalizeVapidKeys } from './keys.ts';

import type { VapidHeaderOptions, VapidKeysInput } from './types.ts';

const DEFAULT_EXPIRATION_SECONDS = 12 * 60 * 60;
const MAX_EXPIRATION_SECONDS = 24 * 60 * 60;

export interface PreparedVapidKey {
	readonly serverKey: string;
	readonly getSigningKey: () => Promise<CryptoKey>;
}

/**
 * Returns `true` if `subject` is a valid RFC 8292 VAPID subject URI (`mailto:...` or `https://...`).
 */
export function isValidVapidSubject(subject: string): boolean {
	try {
		const parsed = new URL(subject);
		if (parsed.protocol === 'https:') {
			return parsed.hostname.length > 0;
		}
		if (parsed.protocol === 'mailto:') {
			return parsed.pathname.trim().length > 0;
		}
		return false;
	} catch {
		return false;
	}
}

function assertValidVapidSubject(subject: string): void {
	if (!isValidVapidSubject(subject)) {
		throw new Error('VAPID subject must be a valid mailto: or https:// URI');
	}
}

export function prepareVapidKey(vapidKeys: VapidKeysInput): PreparedVapidKey {
	const jwk = normalizeVapidKeys(vapidKeys);
	const serverKey = encodeBase64Url(exportUncompressedPublicKey(jwk));
	let signingKeyPromise: Promise<CryptoKey> | undefined;

	return {
		serverKey,
		getSigningKey(): Promise<CryptoKey> {
			if (signingKeyPromise === undefined) {
				signingKeyPromise = crypto.subtle
					.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
					.catch((error: unknown) => {
						signingKeyPromise = undefined;
						throw error;
					});
			}
			return signingKeyPromise;
		},
	};
}

async function signJwt(unsignedToken: string, preparedKey: PreparedVapidKey): Promise<string> {
	const signingKey = await preparedKey.getSigningKey();
	const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, encodeUtf8(unsignedToken));
	return encodeBase64Url(new Uint8Array(signature));
}

async function generateVapidTokenWithPreparedKey(
	endpoint: string,
	preparedKey: PreparedVapidKey,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly token: string; readonly serverKey: string }> {
	assertValidVapidSubject(subject);

	const expirationSeconds = options?.expirationSeconds ?? DEFAULT_EXPIRATION_SECONDS;
	if (!Number.isInteger(expirationSeconds) || expirationSeconds < 1 || expirationSeconds > MAX_EXPIRATION_SECONDS) {
		throw new RangeError(`VAPID expirationSeconds must be an integer between 1 and ${MAX_EXPIRATION_SECONDS}`);
	}

	const nowMilliseconds = options?.now ? options.now() : Date.now();
	const pushServiceUrl = new URL(endpoint);

	const header = {
		typ: 'JWT',
		alg: 'ES256',
	};
	const payload = {
		aud: pushServiceUrl.origin,
		exp: Math.trunc(nowMilliseconds / 1000) + expirationSeconds,
		sub: subject,
	};

	const unsignedToken = `${encodeJsonBase64Url(header)}.${encodeJsonBase64Url(payload)}`;
	const signature = await signJwt(unsignedToken, preparedKey);
	return {
		token: `${unsignedToken}.${signature}`,
		serverKey: preparedKey.serverKey,
	};
}

export async function generateVapidHeadersWithPreparedKey(
	endpoint: string,
	preparedKey: PreparedVapidKey,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly Authorization: string }> {
	const { token, serverKey } = await generateVapidTokenWithPreparedKey(endpoint, preparedKey, subject, options);
	return {
		Authorization: `vapid t=${token}, k=${serverKey}`,
	};
}

export async function generateVapidV1HeadersWithPreparedKey(
	endpoint: string,
	preparedKey: PreparedVapidKey,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly Authorization: string; readonly 'Crypto-Key': string }> {
	const { token, serverKey } = await generateVapidTokenWithPreparedKey(endpoint, preparedKey, subject, options);
	return {
		Authorization: `WebPush ${token}`,
		'Crypto-Key': `p256ecdsa=${serverKey}`,
	};
}

/**
 * Generates RFC 8292 VAPID v2 `Authorization` header (`vapid t=..., k=...`).
 */
export async function generateVapidHeaders(
	endpoint: string,
	vapidKeys: VapidKeysInput,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly Authorization: string }> {
	return generateVapidHeadersWithPreparedKey(endpoint, prepareVapidKey(vapidKeys), subject, options);
}

/**
 * Generates legacy VAPID v1 `Authorization` and `Crypto-Key` headers.
 */
export async function generateVapidV1Headers(
	endpoint: string,
	vapidKeys: VapidKeysInput,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly Authorization: string; readonly 'Crypto-Key': string }> {
	return generateVapidV1HeadersWithPreparedKey(endpoint, prepareVapidKey(vapidKeys), subject, options);
}

function encodeJsonBase64Url(value: Record<string, unknown>): string {
	return encodeBase64Url(encodeUtf8(JSON.stringify(value)));
}
