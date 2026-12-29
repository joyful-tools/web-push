export async function hmacSign(keyBytes: BufferSource, data: BufferSource): Promise<ArrayBuffer> {
	const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
	return crypto.subtle.sign('HMAC', key, data);
}

/**
 * Single-block HKDF-Extract + HKDF-Expand (RFC 5869) for SHA-256 outputs up to 32 bytes.
 */
export async function hkdfDerive(
	inputKeyingMaterial: BufferSource,
	salt: BufferSource,
	info: Uint8Array,
	byteLength: number,
): Promise<ArrayBuffer> {
	if (!Number.isInteger(byteLength) || byteLength < 1 || byteLength > 32) {
		throw new RangeError('HKDF single-block byteLength must be between 1 and 32 bytes');
	}

	const infoWithCounter = new Uint8Array(new ArrayBuffer(info.byteLength + 1));
	infoWithCounter.set(info, 0);
	infoWithCounter[info.byteLength] = 0x01;

	const pseudoRandomKey = await hmacSign(salt, inputKeyingMaterial);
	const outputKeyingMaterial = await hmacSign(pseudoRandomKey, infoWithCounter);
	return outputKeyingMaterial.slice(0, byteLength);
}
