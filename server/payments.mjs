import crypto from 'node:crypto';
import { env } from './env.mjs';

/* Razorpay Orders API. The key secret never leaves the server. */

export function paymentsEnabled() {
  const id = env('RAZORPAY_KEY_ID');
  const secret = env('RAZORPAY_KEY_SECRET');
  if (Boolean(id) !== Boolean(secret)) {
    throw new Error('Set both RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET in .env (only one is filled in).');
  }
  return Boolean(id);
}

export async function razorpay(method, path, body) {
  const auth = Buffer.from(`${env('RAZORPAY_KEY_ID')}:${env('RAZORPAY_KEY_SECRET')}`).toString('base64');
  const resp = await fetch(`https://api.razorpay.com/v1/${path}`, {
    method,
    headers: { Authorization: `Basic ${auth}`, 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(15_000),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(`Razorpay ${method} ${path} failed (${resp.status}): ${data.error?.description || 'unknown error'}`);
  return data;
}

export function createOrder(rupees, teamName) {
  return razorpay('POST', 'orders', {
    amount: rupees * 100, // paise
    currency: 'INR',
    receipt: `aq_${crypto.randomBytes(8).toString('hex')}`,
    notes: { team: teamName },
  });
}

function hmacMatches(message, signature, secret) {
  const expected = crypto.createHmac('sha256', secret).update(message).digest();
  const given = Buffer.from(String(signature || ''), 'hex');
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

export const validCheckoutSignature = (orderId, paymentId, signature) =>
  hmacMatches(`${orderId}|${paymentId}`, signature, env('RAZORPAY_KEY_SECRET'));

export function validWebhookSignature(rawBody, signature) {
  const secret = env('RAZORPAY_WEBHOOK_SECRET');
  return Boolean(secret) && hmacMatches(rawBody, signature, secret);
}

// Asks Razorpay itself whether the money was received; captures it if it is only authorized.
export async function getCapturedPayment(paymentId) {
  const path = `payments/${encodeURIComponent(paymentId)}`;
  let payment = await razorpay('GET', path);
  if (payment.status === 'authorized') {
    try {
      payment = await razorpay('POST', `${path}/capture`, { amount: payment.amount, currency: payment.currency });
    } catch (err) {
      payment = await razorpay('GET', path); // may have been auto-captured meanwhile
      if (payment.status !== 'captured') throw err;
    }
  }
  return payment;
}
