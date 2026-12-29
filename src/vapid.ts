import { encodeBase64Url } from './base64.ts';
import { encodeUtf8 } from './bytes.ts';
import { exportUncompressedPublicKey } from './keys.ts';

import type { VapidHeaderOptions, VapidKeys } from './types.ts';

const DEFAULT_EXPIRATION_SECONDS = 12 * 60 * 60;
const MAX_EXPIRATION_SECONDS = 24 * 60 * 60;

async function signJwt(unsignedToken: string, vapidKeys: VapidKeys): Promise<string> {
	const signingKey = await crypto.subtle.importKey('jwk', vapidKeys, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
	const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, encodeUtf8(unsignedToken));
	return encodeBase64Url(new Uint8Array(signature));
}

async function generateVapidToken(
	endpoint: string,
	vapidKeys: VapidKeys,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly token: string; readonly serverKey: string }> {
	const expirationSeconds = options?.expirationSeconds ?? DEFAULT_EXPIRATION_SECONDS;
	if (!Number.isInteger(expirationSeconds) || expirationSeconds < 1 || expirationSeconds > MAX_EXPIRATION_SECONDS) {
		throw new RangeError(`VAPID expirationSeconds must be an integer between 1 and ${MAX_EXPIRATION_SECONDS}`);
	}

	const nowMilliseconds = options?.now ? options.now() : Date.now();
	const pushServiceUrl = new URL(endpoint);
	const serverKey = encodeBase64Url(exportUncompressedPublicKey(vapidKeys));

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
	const signature = await signJwt(unsignedToken, vapidKeys);
	return {
		token: `${unsignedToken}.${signature}`,
		serverKey,
	};
}

/**
 * Generates RFC 8292 VAPID v2 `Authorization` header (`vapid t=..., k=...`).
 */
export async function generateVapidHeaders(
	endpoint: string,
	vapidKeys: VapidKeys,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly Authorization: string }> {
	const { token, serverKey } = await generateVapidToken(endpoint, vapidKeys, subject, options);
	return {
		Authorization: `vapid t=${token}, k=${serverKey}`,
	};
}

/**
 * Generates legacy VAPID v1 `Authorization` and `Crypto-Key` headers.
 */
export async function generateVapidV1Headers(
	endpoint: string,
	vapidKeys: VapidKeys,
	subject: string,
	options?: VapidHeaderOptions,
): Promise<{ readonly Authorization: string; readonly 'Crypto-Key': string }> {
	const { token, serverKey } = await generateVapidToken(endpoint, vapidKeys, subject, options);
	return {
		Authorization: `WebPush ${token}`,
		'Crypto-Key': `p256ecdsa=${serverKey}`,
	};
}

function encodeJsonBase64Url(value: Record<string, unknown>): string {
	return encodeBase64Url(encodeUtf8(JSON.stringify(value)));
}
