import { describe, expect, test, vi } from 'vite-plus/test';

import { decodeBase64Url, encodeBase64, encodeBase64Url } from './base64.ts';
import { concatBytes, encodeUtf8 } from './bytes.ts';
import { hkdfDerive, hmacSign } from './hkdf.ts';
import {
	MAX_AES128GCM_PAYLOAD_BYTES,
	WebPushResult,
	assertVapidKeys,
	buildWebPushRequest,
	createWebPushClient,
	encryptWebPushPayload,
	exportUncompressedPublicKey,
	generateVapidHeaders,
	generateVapidKeys,
	generateVapidV1Headers,
	importVapidKeys,
	isValidVapidSubject,
	isValidWebPushTopic,
	sendWebPush,
} from './index.ts';
import { assertP256PublicKeyJwk, importP256PublicKeyFromRaw, isCryptoKeyPair } from './keys.ts';

import type { PushSubscription, VapidKeys, WebPushMessage } from './index.ts';

const TEST_VAPID_KEYS = {
	crv: 'P-256',
	d: 'MM3IEY73Br5_Hdtfknab6QIXqCHXv7S5cZrlD3lrjuk',
	ext: true,
	key_ops: ['sign'],
	kty: 'EC',
	x: 'YNEmMB5QyQULW4WepHQvn5WWrBXpHGFB51eJ3oJj3k4',
	y: 'NU3NCQI82-WvNWc2vc9HV8YOIAC9VsMrMhJhi3XS8MQ',
} satisfies VapidKeys;

const EXPECTED_VAPID_PUBLIC_KEY = 'BGDRJjAeUMkFC1uFnqR0L5-VlqwV6RxhQedXid6CY95ONU3NCQI82-WvNWc2vc9HV8YOIAC9VsMrMhJhi3XS8MQ';
const FIXED_NOW_MS = 1_487_076_708_000;

async function createTestClientSubscription(): Promise<{
	readonly subscription: PushSubscription;
	readonly clientPrivateKey: CryptoKey;
	readonly clientPublicKeyBytes: Uint8Array<ArrayBuffer>;
	readonly authSecret: Uint8Array<ArrayBuffer>;
}> {
	const keyPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
	if (!isCryptoKeyPair(keyPair)) {
		throw new Error('Expected ECDH CryptoKeyPair');
	}
	const exportedPublicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
	assertP256PublicKeyJwk(exportedPublicJwk);
	const clientPublicKeyBytes = exportUncompressedPublicKey(exportedPublicJwk);

	const authSecret = new Uint8Array(new ArrayBuffer(16));
	crypto.getRandomValues(authSecret);

	return {
		subscription: {
			endpoint: 'https://fcm.example.com/fcm/send/1234',
			keys: {
				p256dh: encodeBase64Url(clientPublicKeyBytes),
				auth: encodeBase64Url(authSecret),
			},
		},
		clientPrivateKey: keyPair.privateKey,
		clientPublicKeyBytes,
		authSecret,
	};
}

async function decryptAes128GcmBody(
	body: Uint8Array<ArrayBuffer>,
	clientPrivateKey: CryptoKey,
	clientPublicKeyBytes: Uint8Array<ArrayBuffer>,
	authSecret: Uint8Array<ArrayBuffer>,
): Promise<string> {
	const salt = body.slice(0, 16);
	const keyIdLength = body[20] ?? 0;
	const serverPublicKeyBytes = body.slice(21, 21 + keyIdLength);
	const ciphertext = body.slice(21 + keyIdLength);

	const serverPublicKey = await importP256PublicKeyFromRaw(serverPublicKeyBytes);
	const sharedSecret = await crypto.subtle.deriveBits({ name: 'ECDH', public: serverPublicKey }, clientPrivateKey, 256);

	const keyInfo = concatBytes([encodeUtf8('WebPush: info\x00'), clientPublicKeyBytes, serverPublicKeyBytes]);
	const ikm = await hkdfDerive(sharedSecret, authSecret, keyInfo, 32);
	const cek = await hkdfDerive(ikm, salt, encodeUtf8('Content-Encoding: aes128gcm\x00'), 16);
	const nonce = await hkdfDerive(ikm, salt, encodeUtf8('Content-Encoding: nonce\x00'), 12);

	const aesKey = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['decrypt']);
	const decrypted = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', tagLength: 128, iv: nonce }, aesKey, ciphertext));

	// Strip trailing 0x00 padding and final RFC 8188 delimiter (0x02).
	let end = decrypted.length;
	while (end > 0 && decrypted[end - 1] === 0x00) {
		end -= 1;
	}
	expect(decrypted[end - 1]).toBe(0x02);
	return new TextDecoder().decode(decrypted.subarray(0, end - 1));
}

describe('HKDF and byte utilities', () => {
	test('hmacSign matches Web Crypto HMAC-SHA-256', async () => {
		const randomKey = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign', 'verify']);
		const ikm = await crypto.subtle.exportKey('raw', randomKey);
		const data = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9]);

		const key = await crypto.subtle.importKey('raw', ikm, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
		const expected = await crypto.subtle.sign('HMAC', key, data);
		const actual = await hmacSign(ikm, data);
		expect(new Uint8Array(actual)).toEqual(new Uint8Array(expected));
	});

	test('hkdfDerive matches reference vector', async () => {
		const ikm = new Uint8Array([
			98, 34, 225, 123, 163, 82, 246, 142, 66, 193, 206, 213, 202, 213, 45, 74, 154, 195, 179, 17, 56, 252, 18, 191, 215, 126, 82, 4, 85,
			41, 23, 74, 44, 147, 61, 30, 37, 39, 246, 185, 207, 0, 39, 203, 125, 171, 107, 91, 41, 118, 183, 247, 113, 88, 252, 94, 193, 19, 236,
			71, 86, 144, 219, 72,
		]);
		const salt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9]);
		const info = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9]);

		const derived = new Uint8Array(await hkdfDerive(ikm, salt, info, 32));
		expect(derived).toEqual(
			new Uint8Array([
				47, 101, 226, 47, 104, 106, 117, 246, 2, 90, 117, 101, 86, 202, 192, 46, 216, 254, 37, 79, 74, 60, 158, 29, 195, 1, 154, 227, 84,
				226, 221, 205,
			]),
		);
	});

	test('exportUncompressedPublicKey encodes 65-byte uncompressed P-256 point', () => {
		const exported = exportUncompressedPublicKey({
			x: '0PuTqTy3UQsmJdQNAJAVtAEl-CnYOWPoxLheHAzJmUg',
			y: 'sBMHWbagTCLacSSKL_GUu7it7uJ3givR300DHBOtqb0',
		});
		expect(encodeBase64(exported)).toBe('BND7k6k8t1ELJiXUDQCQFbQBJfgp2Dlj6MS4XhwMyZlIsBMHWbagTCLacSSKL/GUu7it7uJ3givR300DHBOtqb0=');
	});
});

describe('VAPID headers and key generation', () => {
	test('generateVapidKeys creates verifiable P-256 keys', async () => {
		const generated = await generateVapidKeys();
		expect(generated.jwk.kty).toBe('EC');
		expect(generated.jwk.crv).toBe('P-256');
		expect(generated.publicKey.length).toBe(87);

		const headers = await generateVapidHeaders('https://push.example.com/send/abc', generated.jwk, 'mailto:ops@example.com');
		expect(headers.Authorization).toContain(`k=${generated.publicKey}`);
	});

	test('generateVapidHeaders signs valid RFC 8292 ES256 JWT', async () => {
		const headers = await generateVapidHeaders('https://example.com/push/123', TEST_VAPID_KEYS, 'mailto:abc@email.com', {
			now: () => FIXED_NOW_MS,
		});

		const match = headers.Authorization.match(/^vapid t=(?<token>[^,]+), k=(?<key>[^,]+)$/u);
		expect(match).toBeTruthy();
		const token = match?.groups?.token ?? '';
		const serverKey = match?.groups?.key ?? '';
		expect(serverKey).toBe(EXPECTED_VAPID_PUBLIC_KEY);

		const [headerPart, bodyPart, signaturePart] = token.split('.');
		expect(headerPart).toBeDefined();
		expect(bodyPart).toBeDefined();
		expect(signaturePart).toBeDefined();

		const decoder = new TextDecoder();
		expect(JSON.parse(decoder.decode(decodeBase64Url(headerPart ?? '')))).toEqual({ typ: 'JWT', alg: 'ES256' });
		expect(JSON.parse(decoder.decode(decodeBase64Url(bodyPart ?? '')))).toEqual({
			aud: 'https://example.com',
			exp: 1_487_119_908,
			sub: 'mailto:abc@email.com',
		});

		const publicCryptoKey = await crypto.subtle.importKey(
			'jwk',
			{
				crv: 'P-256',
				ext: true,
				key_ops: ['verify'],
				kty: 'EC',
				x: TEST_VAPID_KEYS.x,
				y: TEST_VAPID_KEYS.y,
			},
			{ name: 'ECDSA', namedCurve: 'P-256' },
			false,
			['verify'],
		);

		const valid = await crypto.subtle.verify(
			{ name: 'ECDSA', hash: 'SHA-256' },
			publicCryptoKey,
			decodeBase64Url(signaturePart ?? ''),
			encodeUtf8(`${headerPart}.${bodyPart}`),
		);
		expect(valid).toBe(true);
	});

	test('generateVapidV1Headers produces WebPush Authorization and Crypto-Key headers', async () => {
		const headers = await generateVapidV1Headers('https://example.com/', TEST_VAPID_KEYS, 'mailto:abc@email.com', {
			now: () => FIXED_NOW_MS,
		});
		expect(headers.Authorization.startsWith('WebPush ')).toBe(true);
		expect(headers['Crypto-Key']).toBe(`p256ecdsa=${EXPECTED_VAPID_PUBLIC_KEY}`);
	});
});

describe('Web Push encryption and delivery', () => {
	test('encryptWebPushPayload round-trips RFC 8291 aes128gcm payload decryption', async () => {
		const client = await createTestClientSubscription();
		const secretMessage = JSON.stringify({ title: 'Hello', body: 'RFC 8291 works!' });

		const encrypted = await encryptWebPushPayload(secretMessage, client.subscription, 'aes128gcm');
		expect(encrypted.contentEncoding).toBe('aes128gcm');
		expect(encrypted.headers['Content-Encoding']).toBe('aes128gcm');

		const decrypted = await decryptAes128GcmBody(encrypted.body, client.clientPrivateKey, client.clientPublicKeyBytes, client.authSecret);
		expect(decrypted).toBe(secretMessage);
	});

	test('buildWebPushRequest supports legacy aesgcm headers and optional topic', async () => {
		const client = await createTestClientSubscription();
		const message: WebPushMessage = {
			payload: 'legacy-test',
			subject: 'mailto:ops@example.com',
			ttl: 3600,
			urgency: 'high',
			topic: 'updates',
		};

		const request = await buildWebPushRequest(message, client.subscription, TEST_VAPID_KEYS, {
			contentEncoding: 'aesgcm',
			now: () => FIXED_NOW_MS,
		});
		expect(request.headers['Content-Encoding']).toBe('aesgcm');
		expect(request.headers.Encryption?.startsWith('salt=')).toBe(true);
		expect(request.headers['Crypto-Key']?.startsWith('dh=')).toBe(true);
		expect(request.headers.TTL).toBe('3600');
		expect(request.headers.Urgency).toBe('high');
		expect(request.headers.Topic).toBe('updates');
	});

	test('sendWebPush classifies 404/410 as NOT_SUBSCRIBED and 400/401/403/500 as ERROR', async () => {
		const client = await createTestClientSubscription();
		const message: WebPushMessage = {
			payload: 'hello',
			subject: 'mailto:ops@example.com',
			ttl: 3600,
			urgency: 'normal',
		};

		const okFetch = vi.fn<typeof globalThis.fetch>(async () => new Response(undefined, { status: 201 }));
		const okResult = await sendWebPush(message, client.subscription, TEST_VAPID_KEYS, { fetch: okFetch });
		expect(okResult.result).toBe(WebPushResult.SUCCESS);
		expect(okFetch).toHaveBeenCalledTimes(1);

		for (const status of [404, 410]) {
			const unsubFetch = vi.fn<typeof globalThis.fetch>(async () => new Response('gone', { status }));
			const unsubResult = await sendWebPush(message, client.subscription, TEST_VAPID_KEYS, { fetch: unsubFetch });
			expect(unsubResult.result).toBe(WebPushResult.NOT_SUBSCRIBED);
		}

		for (const status of [400, 401, 403, 429, 500]) {
			const errorFetch = vi.fn<typeof globalThis.fetch>(async () => new Response('error', { status }));
			const errorResult = await sendWebPush(message, client.subscription, TEST_VAPID_KEYS, { fetch: errorFetch });
			expect(errorResult.result).toBe(WebPushResult.ERROR);
		}
	});

	test('sendWebPush forwards AbortSignal to fetch', async () => {
		const client = await createTestClientSubscription();
		const controller = new AbortController();
		let receivedSignal: AbortSignal | undefined;

		const spyFetch = vi.fn<typeof globalThis.fetch>(async (_input, init) => {
			receivedSignal = init?.signal ?? undefined;
			return new Response(undefined, { status: 201 });
		});

		await sendWebPush(
			{
				payload: 'hello',
				subject: 'https://example.com',
				ttl: 60,
			},
			client.subscription,
			TEST_VAPID_KEYS,
			{ fetch: spyFetch, signal: controller.signal },
		);

		expect(receivedSignal).toBe(controller.signal);
	});

	test('importVapidKeys and raw { publicKey, privateKey } input match JWK signing', async () => {
		const generated = await generateVapidKeys();
		const imported = importVapidKeys(generated.publicKey, generated.privateKey);
		expect(imported.x).toBe(generated.jwk.x);
		expect(imported.y).toBe(generated.jwk.y);
		expect(imported.d).toBe(generated.jwk.d);

		const fromHelper = importVapidKeys(EXPECTED_VAPID_PUBLIC_KEY, TEST_VAPID_KEYS.d);
		expect(fromHelper.x).toBe(TEST_VAPID_KEYS.x);
		expect(fromHelper.y).toBe(TEST_VAPID_KEYS.y);
		expect(fromHelper.d).toBe(TEST_VAPID_KEYS.d);

		const headers = await generateVapidHeaders(
			'https://example.com/push/123',
			{ publicKey: EXPECTED_VAPID_PUBLIC_KEY, privateKey: TEST_VAPID_KEYS.d },
			'https://example.com',
			{ now: () => FIXED_NOW_MS },
		);
		expect(headers.Authorization).toContain(`k=${EXPECTED_VAPID_PUBLIC_KEY}`);
	});

	test('createWebPushClient reuses the imported VAPID signing CryptoKey across calls', async () => {
		const client = await createTestClientSubscription();
		const importKeySpy = vi.spyOn(crypto.subtle, 'importKey');
		try {
			const pushClient = createWebPushClient(
				{ publicKey: EXPECTED_VAPID_PUBLIC_KEY, privateKey: TEST_VAPID_KEYS.d },
				{ now: () => FIXED_NOW_MS },
			);

			const headers1 = await pushClient.generateVapidHeaders('https://example.com/a', 'mailto:ops@example.com');
			const headers2 = await pushClient.generateVapidV1Headers('https://example.com/b', 'mailto:ops@example.com');
			expect(headers1.Authorization).toContain(`k=${EXPECTED_VAPID_PUBLIC_KEY}`);
			expect(headers2['Crypto-Key']).toBe(`p256ecdsa=${EXPECTED_VAPID_PUBLIC_KEY}`);

			const fetchMock = vi.fn<typeof globalThis.fetch>(async () => new Response(undefined, { status: 201 }));
			const request = await pushClient.buildRequest({ payload: 'one', subject: 'mailto:ops@example.com', ttl: 60 }, client.subscription);
			expect(request.headers.Authorization).toContain(`k=${EXPECTED_VAPID_PUBLIC_KEY}`);

			const delivery = await pushClient.send({ payload: 'two', subject: 'mailto:ops@example.com', ttl: 60 }, client.subscription, {
				fetch: fetchMock,
			});
			expect(delivery.result).toBe(WebPushResult.SUCCESS);

			const ecdsaImports = importKeySpy.mock.calls.filter((call) => {
				const algorithm = call[2];
				return typeof algorithm === 'object' && 'name' in algorithm && algorithm.name === 'ECDSA';
			});
			expect(ecdsaImports).toHaveLength(1);
		} finally {
			importKeySpy.mockRestore();
		}
	});

	test('encryptWebPushPayload enforces the single-record aes128gcm byte ceiling', async () => {
		const client = await createTestClientSubscription();
		const maxPayload = 'a'.repeat(MAX_AES128GCM_PAYLOAD_BYTES);

		const encrypted = await encryptWebPushPayload(maxPayload, client.subscription, 'aes128gcm');
		const decrypted = await decryptAes128GcmBody(encrypted.body, client.clientPrivateKey, client.clientPublicKeyBytes, client.authSecret);
		expect(decrypted).toBe(maxPayload);

		const oversizedPayload = new Uint8Array(MAX_AES128GCM_PAYLOAD_BYTES + 1);
		await expect(encryptWebPushPayload(oversizedPayload, client.subscription, 'aes128gcm')).rejects.toThrowError(RangeError);
	});

	test('encryptWebPushPayload round-trips legacy aesgcm decryption and Uint8Array payloads', async () => {
		const client = await createTestClientSubscription();
		const binaryPayload = new TextEncoder().encode('binary-web-push-payload');

		const encrypted = await encryptWebPushPayload(binaryPayload, client.subscription, 'aesgcm');
		expect(encrypted.contentEncoding).toBe('aesgcm');

		const saltEncoded = encrypted.headers.Encryption?.replace('salt=', '') ?? '';
		const serverKeyEncoded = encrypted.headers['Crypto-Key']?.replace('dh=', '') ?? '';
		const salt = decodeBase64Url(saltEncoded);
		const serverPublicKeyBytes = decodeBase64Url(serverKeyEncoded);

		const serverPublicKey = await importP256PublicKeyFromRaw(serverPublicKeyBytes);
		const sharedSecret = await crypto.subtle.deriveBits({ name: 'ECDH', public: serverPublicKey }, client.clientPrivateKey, 256);

		const prk = await hkdfDerive(sharedSecret, client.authSecret, encodeUtf8('Content-Encoding: auth\x00'), 32);
		const context = concatBytes([
			encodeUtf8('P-256\x00'),
			new Uint8Array([0x00, client.clientPublicKeyBytes.byteLength]),
			client.clientPublicKeyBytes,
			new Uint8Array([0x00, serverPublicKeyBytes.byteLength]),
			serverPublicKeyBytes,
		]);
		const cek = await hkdfDerive(prk, salt, concatBytes([encodeUtf8('Content-Encoding: aesgcm\x00'), context]), 16);
		const nonce = await hkdfDerive(prk, salt, concatBytes([encodeUtf8('Content-Encoding: nonce\x00'), context]), 12);

		const aesKey = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['decrypt']);
		const decrypted = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', tagLength: 128, iv: nonce }, aesKey, encrypted.body));
		// First 2 bytes are big-endian padding length (0).
		expect(decrypted[0]).toBe(0);
		expect(decrypted[1]).toBe(0);
		expect(new TextDecoder().decode(decrypted.subarray(2))).toBe('binary-web-push-payload');
	});

	test('validates invalid TTL, topic, subject, VAPID expiration, keys, and HKDF length', async () => {
		const client = await createTestClientSubscription();

		expect(isValidWebPushTopic('ci-status_1')).toBe(true);
		expect(isValidWebPushTopic('')).toBe(false);
		expect(isValidWebPushTopic('a'.repeat(33))).toBe(false);
		expect(isValidWebPushTopic('bad topic!')).toBe(false);

		expect(isValidVapidSubject('mailto:ops@example.com')).toBe(true);
		expect(isValidVapidSubject('https://example.com')).toBe(true);
		expect(isValidVapidSubject('http://example.com')).toBe(false);
		expect(isValidVapidSubject('mailto:')).toBe(false);
		expect(isValidVapidSubject('not-a-uri')).toBe(false);

		await expect(
			buildWebPushRequest({ payload: 'x', subject: 'mailto:ops@example.com', ttl: -1 }, client.subscription, TEST_VAPID_KEYS),
		).rejects.toThrowError(RangeError);

		await expect(
			buildWebPushRequest(
				{ payload: 'x', subject: 'mailto:ops@example.com', ttl: 60, topic: 'invalid topic!' },
				client.subscription,
				TEST_VAPID_KEYS,
			),
		).rejects.toThrowError(RangeError);

		await expect(generateVapidHeaders('https://example.com/', TEST_VAPID_KEYS, 'http://insecure.example.com')).rejects.toThrowError(
			/mailto: or https:\/\//u,
		);

		await expect(
			generateVapidHeaders('https://example.com/', TEST_VAPID_KEYS, 'mailto:ops@example.com', { expirationSeconds: 90_000 }),
		).rejects.toThrowError(RangeError);

		await expect(
			encryptWebPushPayload('hello', {
				endpoint: client.subscription.endpoint,
				keys: { p256dh: client.subscription.keys.p256dh, auth: 'c2hvcnQ' },
			}),
		).rejects.toThrowError(/auth secret must be 16 bytes/u);

		await expect(
			encryptWebPushPayload('hello', {
				endpoint: client.subscription.endpoint,
				keys: { p256dh: 'c2hvcnQ', auth: client.subscription.keys.auth },
			}),
		).rejects.toThrowError(/65-byte uncompressed P-256/u);

		await expect(hkdfDerive(new Uint8Array(16), new Uint8Array(16), new Uint8Array(4), 64)).rejects.toThrowError(RangeError);
		expect(() => assertVapidKeys({ kty: 'EC' })).toThrowError(/x, y, and d coordinates/u);
		expect(() => assertVapidKeys({ kty: 'EC', x: TEST_VAPID_KEYS.x, y: TEST_VAPID_KEYS.y })).toThrowError(/x, y, and d coordinates/u);
		expect(() => importVapidKeys('c2hvcnQ', TEST_VAPID_KEYS.d)).toThrowError(/65-byte uncompressed P-256/u);
		expect(() => importVapidKeys(EXPECTED_VAPID_PUBLIC_KEY, 'c2hvcnQ')).toThrowError(/32-byte P-256 private key/u);
		expect(() => exportUncompressedPublicKey({ x: 'c2hvcnQ', y: 'c2hvcnQ' })).toThrowError(/Invalid P-256/u);
	});
});
