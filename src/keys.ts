import { decodeBase64Url, encodeBase64Url } from './base64.ts';

import type { GeneratedVapidKeys, VapidKeys, VapidKeysInput, VapidPublicKey } from './types.ts';

const UNCOMPRESSED_POINT_PREFIX = 0x04;
const UNCOMPRESSED_P256_BYTE_LENGTH = 65;
const P256_COORDINATE_BYTE_LENGTH = 32;

export function assertP256PublicKeyJwk(jwk: JsonWebKey): asserts jwk is VapidPublicKey {
	if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || jwk.x.length === 0 || jwk.y.length === 0) {
		throw new Error('P-256 JWK must include non-empty x and y coordinates');
	}
}

export function assertVapidKeys(jwk: JsonWebKey): asserts jwk is VapidKeys {
	if (
		typeof jwk.x !== 'string' ||
		typeof jwk.y !== 'string' ||
		typeof jwk.d !== 'string' ||
		jwk.x.length === 0 ||
		jwk.y.length === 0 ||
		jwk.d.length === 0
	) {
		throw new Error('VAPID JWK must include non-empty x, y, and d coordinates');
	}
}

export function importVapidKeys(publicKey: string, privateKey: string): VapidKeys {
	const publicKeyBytes = decodeBase64Url(publicKey);
	if (publicKeyBytes.byteLength !== UNCOMPRESSED_P256_BYTE_LENGTH || publicKeyBytes[0] !== UNCOMPRESSED_POINT_PREFIX) {
		throw new Error('VAPID public key must be a 65-byte uncompressed P-256 public key');
	}

	const privateKeyBytes = decodeBase64Url(privateKey);
	if (privateKeyBytes.byteLength !== P256_COORDINATE_BYTE_LENGTH) {
		throw new Error('VAPID private key must be a 32-byte P-256 private key');
	}

	return {
		kty: 'EC',
		crv: 'P-256',
		x: encodeBase64Url(publicKeyBytes.subarray(1, 33)),
		y: encodeBase64Url(publicKeyBytes.subarray(33, 65)),
		d: encodeBase64Url(privateKeyBytes),
		ext: true,
		key_ops: ['sign'],
	};
}

export function normalizeVapidKeys(keys: VapidKeysInput): VapidKeys {
	if ('publicKey' in keys && 'privateKey' in keys) {
		return importVapidKeys(keys.publicKey, keys.privateKey);
	}
	assertVapidKeys(keys);
	return keys;
}

export function exportUncompressedPublicKey(keys: VapidPublicKey): Uint8Array<ArrayBuffer> {
	const xBytes = decodeBase64Url(keys.x);
	const yBytes = decodeBase64Url(keys.y);
	if (xBytes.byteLength !== P256_COORDINATE_BYTE_LENGTH || yBytes.byteLength !== P256_COORDINATE_BYTE_LENGTH) {
		throw new Error('Invalid P-256 public key coordinates');
	}

	const buffer = new ArrayBuffer(UNCOMPRESSED_P256_BYTE_LENGTH);
	const bytes = new Uint8Array(buffer);
	bytes[0] = UNCOMPRESSED_POINT_PREFIX;
	bytes.set(xBytes, 1);
	bytes.set(yBytes, 33);
	return bytes;
}

export async function importP256PublicKeyFromRaw(rawKeyBytes: Uint8Array): Promise<CryptoKey> {
	if (rawKeyBytes.byteLength !== UNCOMPRESSED_P256_BYTE_LENGTH || rawKeyBytes[0] !== UNCOMPRESSED_POINT_PREFIX) {
		throw new Error('Subscription p256dh key must be a 65-byte uncompressed P-256 public key');
	}

	return crypto.subtle.importKey(
		'jwk',
		{
			kty: 'EC',
			crv: 'P-256',
			x: encodeBase64Url(rawKeyBytes.subarray(1, 33)),
			y: encodeBase64Url(rawKeyBytes.subarray(33, 65)),
			ext: true,
		},
		{ name: 'ECDH', namedCurve: 'P-256' },
		true,
		[],
	);
}

export async function generateVapidKeys(): Promise<GeneratedVapidKeys> {
	const generated = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
	if (!isCryptoKeyPair(generated)) {
		throw new Error('ECDSA P-256 key generation did not produce a CryptoKeyPair');
	}

	const exported = await crypto.subtle.exportKey('jwk', generated.privateKey);
	assertVapidKeys(exported);

	return {
		jwk: exported,
		publicKey: encodeBase64Url(exportUncompressedPublicKey(exported)),
		privateKey: exported.d,
	};
}

export function isCryptoKeyPair(value: CryptoKey | CryptoKeyPair): value is CryptoKeyPair {
	return 'privateKey' in value && 'publicKey' in value;
}
