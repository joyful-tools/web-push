import { decodeBase64Url, encodeBase64Url } from './base64.ts';
import { concatBytes, encodeUtf8 } from './bytes.ts';
import { hkdfDerive } from './hkdf.ts';
import { assertP256PublicKeyJwk, exportUncompressedPublicKey, importP256PublicKeyFromRaw, isCryptoKeyPair } from './keys.ts';

import type { PushSubscription, WebPushContentEncoding } from './types.ts';

const DEFAULT_RECORD_SIZE = 4096;
const AES_GCM_TAG_BYTE_LENGTH = 16;
const AES128GCM_DELIMITER_BYTE_LENGTH = 1;
const SALT_BYTE_LENGTH = 16;

/** Maximum plaintext byte length for a single RFC 8188 `aes128gcm` record (`rs = 4096`). */
export const MAX_AES128GCM_PAYLOAD_BYTES = DEFAULT_RECORD_SIZE - AES_GCM_TAG_BYTE_LENGTH - AES128GCM_DELIMITER_BYTE_LENGTH;

export interface EncryptedWebPushPayload {
	readonly contentEncoding: WebPushContentEncoding;
	readonly body: Uint8Array<ArrayBuffer>;
	readonly headers: Readonly<Record<string, string>>;
}

export async function encryptWebPushPayload(
	payload: string | Uint8Array,
	subscription: PushSubscription,
	contentEncoding: WebPushContentEncoding = 'aes128gcm',
): Promise<EncryptedWebPushPayload> {
	const payloadBytes = typeof payload === 'string' ? encodeUtf8(payload) : copyToArrayBufferBytes(payload);
	if (contentEncoding === 'aes128gcm' && payloadBytes.byteLength > MAX_AES128GCM_PAYLOAD_BYTES) {
		throw new RangeError(
			`Web Push aes128gcm payload exceeds single-record maximum of ${MAX_AES128GCM_PAYLOAD_BYTES} bytes (received ${payloadBytes.byteLength} bytes)`,
		);
	}

	const clientPublicKeyBytes = decodeBase64Url(subscription.keys.p256dh);
	const authSecretBytes = decodeBase64Url(subscription.keys.auth);

	if (authSecretBytes.byteLength !== 16) {
		throw new Error('Subscription auth secret must be 16 bytes');
	}

	const clientPublicKey = await importP256PublicKeyFromRaw(clientPublicKeyBytes);
	const ephemeralKeyPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
	if (!isCryptoKeyPair(ephemeralKeyPair)) {
		throw new Error('ECDH P-256 key generation did not produce a CryptoKeyPair');
	}

	const exportedServerJwk = await crypto.subtle.exportKey('jwk', ephemeralKeyPair.publicKey);
	assertP256PublicKeyJwk(exportedServerJwk);
	const serverPublicKeyBytes = exportUncompressedPublicKey(exportedServerJwk);

	const sharedSecret = await crypto.subtle.deriveBits({ name: 'ECDH', public: clientPublicKey }, ephemeralKeyPair.privateKey, 256);

	const salt = new Uint8Array(new ArrayBuffer(SALT_BYTE_LENGTH));
	crypto.getRandomValues(salt);

	if (contentEncoding === 'aes128gcm') {
		return encryptAes128Gcm({
			payloadBytes,
			sharedSecret,
			authSecretBytes,
			clientPublicKeyBytes,
			serverPublicKeyBytes,
			salt,
		});
	}

	return encryptLegacyAesGcm({
		payloadBytes,
		sharedSecret,
		authSecretBytes,
		clientPublicKeyBytes,
		serverPublicKeyBytes,
		salt,
	});
}

interface EncryptionInputs {
	readonly payloadBytes: Uint8Array<ArrayBuffer>;
	readonly sharedSecret: ArrayBuffer;
	readonly authSecretBytes: Uint8Array<ArrayBuffer>;
	readonly clientPublicKeyBytes: Uint8Array<ArrayBuffer>;
	readonly serverPublicKeyBytes: Uint8Array<ArrayBuffer>;
	readonly salt: Uint8Array<ArrayBuffer>;
}

async function encryptAes128Gcm(inputs: EncryptionInputs): Promise<EncryptedWebPushPayload> {
	const keyInfo = concatBytes([encodeUtf8('WebPush: info\x00'), inputs.clientPublicKeyBytes, inputs.serverPublicKeyBytes]);
	const inputKeyingMaterial = await hkdfDerive(inputs.sharedSecret, inputs.authSecretBytes, keyInfo, 32);

	const [contentEncryptionKey, nonce] = await Promise.all([
		hkdfDerive(inputKeyingMaterial, inputs.salt, encodeUtf8('Content-Encoding: aes128gcm\x00'), 16),
		hkdfDerive(inputKeyingMaterial, inputs.salt, encodeUtf8('Content-Encoding: nonce\x00'), 12),
	]);

	// RFC 8188 final record delimiter byte (0x02) appended after plaintext payload.
	const plaintextRecord = concatBytes([inputs.payloadBytes, new Uint8Array([0x02])]);
	const ciphertext = await encryptAesGcmBytes(contentEncryptionKey, nonce, plaintextRecord);

	// RFC 8188 header: salt (16) || rs (uint32 BE) || idlen (uint8 = 65) || keyid (65).
	const recordSizeBytes = new Uint8Array(4);
	new DataView(recordSizeBytes.buffer).setUint32(0, DEFAULT_RECORD_SIZE, false);
	const keyIdLengthByte = new Uint8Array([inputs.serverPublicKeyBytes.byteLength]);

	const body = concatBytes([inputs.salt, recordSizeBytes, keyIdLengthByte, inputs.serverPublicKeyBytes, ciphertext]);

	return {
		contentEncoding: 'aes128gcm',
		body,
		headers: {
			'Content-Encoding': 'aes128gcm',
		},
	};
}

async function encryptLegacyAesGcm(inputs: EncryptionInputs): Promise<EncryptedWebPushPayload> {
	const pseudoRandomKey = await hkdfDerive(inputs.sharedSecret, inputs.authSecretBytes, encodeUtf8('Content-Encoding: auth\x00'), 32);
	const context = buildLegacyContext(inputs.clientPublicKeyBytes, inputs.serverPublicKeyBytes);

	const [contentEncryptionKey, nonce] = await Promise.all([
		hkdfDerive(pseudoRandomKey, inputs.salt, concatBytes([encodeUtf8('Content-Encoding: aesgcm\x00'), context]), 16),
		hkdfDerive(pseudoRandomKey, inputs.salt, concatBytes([encodeUtf8('Content-Encoding: nonce\x00'), context]), 12),
	]);

	// Draft-04 aesgcm record: 2-byte big-endian padding length (0) followed by payload bytes.
	const plaintextRecord = concatBytes([new Uint8Array([0x00, 0x00]), inputs.payloadBytes]);
	const ciphertext = await encryptAesGcmBytes(contentEncryptionKey, nonce, plaintextRecord);

	return {
		contentEncoding: 'aesgcm',
		body: ciphertext,
		headers: {
			'Content-Encoding': 'aesgcm',
			Encryption: `salt=${encodeBase64Url(inputs.salt)}`,
			'Crypto-Key': `dh=${encodeBase64Url(inputs.serverPublicKeyBytes)}`,
		},
	};
}

function buildLegacyContext(clientPublicKeyBytes: Uint8Array, serverPublicKeyBytes: Uint8Array): Uint8Array<ArrayBuffer> {
	const clientLength = new Uint8Array([0x00, clientPublicKeyBytes.byteLength]);
	const serverLength = new Uint8Array([0x00, serverPublicKeyBytes.byteLength]);
	return concatBytes([encodeUtf8('P-256\x00'), clientLength, clientPublicKeyBytes, serverLength, serverPublicKeyBytes]);
}

async function encryptAesGcmBytes(
	keyBytes: ArrayBuffer,
	nonce: ArrayBuffer,
	plaintext: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
	const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
	const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', tagLength: 128, iv: nonce }, key, plaintext);
	return new Uint8Array(encrypted);
}

function copyToArrayBufferBytes(input: Uint8Array): Uint8Array<ArrayBuffer> {
	const buffer = new ArrayBuffer(input.byteLength);
	const copy = new Uint8Array(buffer);
	copy.set(input);
	return copy;
}
