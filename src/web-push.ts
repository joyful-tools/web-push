import { encryptWebPushPayload } from './encryption.ts';
import { WebPushResult } from './result.ts';
import { generateVapidHeadersWithPreparedKey, generateVapidV1HeadersWithPreparedKey, prepareVapidKey } from './vapid.ts';

import type {
	PushSubscription,
	VapidHeaderOptions,
	VapidKeysInput,
	WebPushClient,
	WebPushMessage,
	WebPushRequest,
	WebPushRequestOptions,
	WebPushResponse,
	WebPushSendOptions,
} from './types.ts';
import type { PreparedVapidKey } from './vapid.ts';

const WEB_PUSH_TOPIC_PATTERN = /^[A-Za-z0-9_-]{1,32}$/u;

/**
 * Returns `true` if `topic` is a valid RFC 8030 `Topic` header value (1 to 32 URL-safe characters).
 */
export function isValidWebPushTopic(topic: string): boolean {
	return WEB_PUSH_TOPIC_PATTERN.test(topic);
}

async function buildWebPushRequestWithPreparedKey(
	message: WebPushMessage,
	subscription: PushSubscription,
	preparedKey: PreparedVapidKey,
	options?: WebPushRequestOptions,
): Promise<WebPushRequest> {
	if (!Number.isInteger(message.ttl) || message.ttl < 0) {
		throw new RangeError('Web Push message ttl must be a non-negative integer');
	}
	if (message.topic !== undefined && !isValidWebPushTopic(message.topic)) {
		throw new RangeError('Web Push message topic must be 1 to 32 URL-safe characters ([A-Za-z0-9_-])');
	}

	const [vapidHeaders, encrypted] = await Promise.all([
		generateVapidHeadersWithPreparedKey(subscription.endpoint, preparedKey, message.subject, options),
		encryptWebPushPayload(message.payload, subscription, options?.contentEncoding),
	]);

	const headers: Record<string, string> = {
		...vapidHeaders,
		...encrypted.headers,
		'Content-Type': 'application/octet-stream',
		TTL: message.ttl.toString(),
	};

	if (message.urgency !== undefined) {
		headers.Urgency = message.urgency;
	}
	if (message.topic !== undefined) {
		headers.Topic = message.topic;
	}

	return {
		url: subscription.endpoint,
		method: 'POST',
		headers,
		body: encrypted.body,
	};
}

async function sendWebPushWithPreparedKey(
	message: WebPushMessage,
	subscription: PushSubscription,
	preparedKey: PreparedVapidKey,
	options?: WebPushSendOptions,
): Promise<WebPushResponse> {
	const request = await buildWebPushRequestWithPreparedKey(message, subscription, preparedKey, options);
	const fetchImplementation = options?.fetch ?? globalThis.fetch;

	const init: RequestInit = {
		method: request.method,
		headers: request.headers,
		body: request.body,
		...(options?.signal !== undefined ? { signal: options.signal } : {}),
	};

	const response = await fetchImplementation(request.url, init);

	if (response.ok) {
		return {
			result: WebPushResult.SUCCESS,
			response,
		};
	}

	// Only 404 and 410 reliably indicate an expired or unknown subscription; 400/401/403 can be server-side VAPID or header errors.
	if (response.status === 404 || response.status === 410) {
		return {
			result: WebPushResult.NOT_SUBSCRIBED,
			response,
		};
	}

	return {
		result: WebPushResult.ERROR,
		response,
	};
}

/**
 * Pure cryptographic builder that produces the HTTP request details for a Web Push message
 * without performing network I/O.
 */
export async function buildWebPushRequest(
	message: WebPushMessage,
	subscription: PushSubscription,
	vapidKeys: VapidKeysInput,
	options?: WebPushRequestOptions,
): Promise<WebPushRequest> {
	return buildWebPushRequestWithPreparedKey(message, subscription, prepareVapidKey(vapidKeys), options);
}

/**
 * Encrypts, signs, and delivers a Web Push notification using `fetch`.
 */
export async function sendWebPush(
	message: WebPushMessage,
	subscription: PushSubscription,
	vapidKeys: VapidKeysInput,
	options?: WebPushSendOptions,
): Promise<WebPushResponse> {
	return sendWebPushWithPreparedKey(message, subscription, prepareVapidKey(vapidKeys), options);
}

/**
 * Creates a reusable Web Push client that caches the imported VAPID signing `CryptoKey` across messages.
 */
export function createWebPushClient(vapidKeys: VapidKeysInput, defaultOptions?: WebPushSendOptions): WebPushClient {
	const preparedKey = prepareVapidKey(vapidKeys);

	return {
		generateVapidHeaders(endpoint: string, subject: string, options?: VapidHeaderOptions) {
			return generateVapidHeadersWithPreparedKey(endpoint, preparedKey, subject, {
				...defaultOptions,
				...options,
			});
		},
		generateVapidV1Headers(endpoint: string, subject: string, options?: VapidHeaderOptions) {
			return generateVapidV1HeadersWithPreparedKey(endpoint, preparedKey, subject, {
				...defaultOptions,
				...options,
			});
		},
		buildRequest(message: WebPushMessage, subscription: PushSubscription, options?: WebPushRequestOptions) {
			return buildWebPushRequestWithPreparedKey(message, subscription, preparedKey, {
				...defaultOptions,
				...options,
			});
		},
		send(message: WebPushMessage, subscription: PushSubscription, options?: WebPushSendOptions) {
			return sendWebPushWithPreparedKey(message, subscription, preparedKey, {
				...defaultOptions,
				...options,
			});
		},
	};
}
