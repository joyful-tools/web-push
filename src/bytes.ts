export function concatBytes(chunks: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
	let totalLength = 0;
	for (const chunk of chunks) {
		totalLength += chunk.byteLength;
	}

	const buffer = new ArrayBuffer(totalLength);
	const combined = new Uint8Array(buffer);
	let offset = 0;
	for (const chunk of chunks) {
		combined.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return combined;
}

export function encodeUtf8(value: string): Uint8Array<ArrayBuffer> {
	const encoded = new TextEncoder().encode(value);
	const buffer = new ArrayBuffer(encoded.byteLength);
	const bytes = new Uint8Array(buffer);
	bytes.set(encoded);
	return bytes;
}

export function generateRandomId(byteLength: number = 16): string {
	if (!Number.isInteger(byteLength) || byteLength < 1) {
		throw new RangeError('byteLength must be a positive integer');
	}
	const bytes = new Uint8Array(byteLength);
	crypto.getRandomValues(bytes);

	let hex = '';
	for (const byte of bytes) {
		hex += byte.toString(16).padStart(2, '0');
	}
	return hex;
}
