import { encryptWebPushPayload } from './encryption.ts';
import { WebPushResult } from './result.ts';
import { generateVapidHeaders } from './vapid.ts';

import type {
	PushSubscription,
	VapidKeys,
	WebPushMessage,
	WebPushRequest,
	WebPushRequestOptions,
	WebPushResponse,
	WebPushSendOptions,
} from './types.ts';

/**
 * Pure cryptographic builder that produces the HTTP request details for a Web Push message
 * without performing network I/O.
 */
export async function buildWebPushRequest(
	message: WebPushMessage,
	subscription: PushSubscription,
	vapidKeys: VapidKeys,
	options?: WebPushRequestOptions,
): Promise<WebPushRequest> {
	if (!Number.isInteger(message.ttl) || message.ttl < 0) {
		throw new RangeError('Web Push message ttl must be a non-negative integer');
	}

	const [vapidHeaders, encrypted] = await Promise.all([
		generateVapidHeaders(subscription.endpoint, vapidKeys, message.subject, options),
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

/**
 * Encrypts, signs, and delivers a Web Push notification using `fetch`.
 */
export async function sendWebPush(
	message: WebPushMessage,
	subscription: PushSubscription,
	vapidKeys: VapidKeys,
	options?: WebPushSendOptions,
): Promise<WebPushResponse> {
	const request = await buildWebPushRequest(message, subscription, vapidKeys, options);
	const fetchImplementation = options?.fetch ?? globalThis.fetch;

	const response = await fetchImplementation(request.url, {
		method: request.method,
		headers: request.headers,
		body: request.body,
	});

	if (response.ok) {
		return {
			result: WebPushResult.SUCCESS,
			response,
		};
	}

	switch (response.status) {
		case 400:
		case 401:
		case 403:
		case 404:
		case 410:
			return {
				result: WebPushResult.NOT_SUBSCRIBED,
				response,
			};
		default:
			return {
				result: WebPushResult.ERROR,
				response,
			};
	}
}
