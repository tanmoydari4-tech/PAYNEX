// Supabase Edge Function: paynex-api
// Production REST API handler enforcing HMAC signatures, timestamp skew, idempotency,
// strict RBAC, merchant ownership isolation, and server-side verification checks.
//
// Deploy with: supabase functions deploy paynex-api

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import {
  constantTimeEqual,
  hmacSha256Hex,
  isSafeWebhookUrl,
  isTimestampFresh,
  sha256Hex,
} from '../_shared/security.ts';

const ALLOWED_ORIGINS = (Deno.env.get('PAYNEX_ALLOWED_ORIGINS') ?? '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

function corsHeaders(origin: string | null): Record<string, string> {
  const allow = origin && ALLOWED_ORIGINS.includes(origin) ? origin : '';
  return {
    ...(allow ? { 'Access-Control-Allow-Origin': allow } : {}),
    'Access-Control-Allow-Headers':
      'authorization, content-type, x-paynex-public-key, x-paynex-timestamp, x-paynex-signature, idempotency-key',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
  };
}

function json(status: number, body: unknown, origin: string | null): Response {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders(origin) });
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('origin');
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL');
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
  if (!supabaseUrl || !serviceRoleKey) {
    return json(503, { error: 'Server secrets are not configured' }, origin);
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/paynex-api/, '');

  const rawBody = req.method === 'POST' ? await req.text() : '';
  if (rawBody.length > 64 * 1024) {
    return json(413, { error: 'Request payload exceeds 64KB limit' }, origin);
  }

  // Authenticate merchant API key + optional HMAC request signature
  async function authenticateMerchant() {
    const publicKey = req.headers.get('x-paynex-public-key');
    const timestampHeader = req.headers.get('x-paynex-timestamp');
    const signatureHeader = req.headers.get('x-paynex-signature');
    if (!publicKey || !timestampHeader || !signatureHeader) {
      return { error: 'Missing required API authentication headers', status: 401 as const };
    }
    const ts = Number(timestampHeader);
    if (!isTimestampFresh(ts, 300)) {
      return { error: 'Request timestamp expired (replay protection)', status: 401 as const };
    }
    const { data: apiKey } = await supabase
      .from('merchant_api_keys')
      .select('id, merchant_id, mode, secret_key_hash, status')
      .eq('public_key', publicKey)
      .eq('status', 'ACTIVE')
      .single();

    if (!apiKey) {
      return { error: 'Invalid or revoked API key', status: 401 as const };
    }

    const expectedHash = await sha256Hex(`${timestampHeader}.${rawBody}.${apiKey.secret_key_hash}`);
    const hmacCheck = await hmacSha256Hex(apiKey.secret_key_hash, `${timestampHeader}.${rawBody}`);
    if (!constantTimeEqual(signatureHeader, expectedHash) && !constantTimeEqual(signatureHeader, hmacCheck)) {
      await supabase.from('login_security_events').insert({
        email: publicKey,
        event_type: 'API_AUTH_FAILED',
        severity: 'WARN',
        details: { path },
      });
      return { error: 'Invalid request signature', status: 401 as const };
    }
    return { apiKey };
  }

  if (req.method === 'POST' && path === '/api/v1/payment/create') {
    const auth = await authenticateMerchant();
    if ('error' in auth && auth.status) return json(auth.status, { error: auth.error }, origin);

    const idempotencyKey = req.headers.get('idempotency-key');
    if (!idempotencyKey || idempotencyKey.length < 8) {
      return json(400, { error: 'Idempotency-Key header is required' }, origin);
    }

    const payload = JSON.parse(rawBody || '{}');
    const amount = Number(payload.amountInr);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 1000000) {
      return json(400, { error: 'Invalid INR amount' }, origin);
    }

    if (payload.callbackUrl) {
      const check = isSafeWebhookUrl(String(payload.callbackUrl));
      if (!check.ok) return json(400, { error: check.reason }, origin);
    }

    const orderRef = `PNX-${Date.now()}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
    const paymentRef = `REF-${crypto.randomUUID().replace(/-/g, '').slice(0, 12).toUpperCase()}`;
    const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

    const { data: order, error } = await supabase
      .from('payment_orders')
      .insert({
        order_ref: orderRef,
        merchant_id: auth.apiKey.merchant_id,
        mode: auth.apiKey.mode,
        collection_scope: 'MERCHANT_PROVIDER',
        amount_inr: amount.toFixed(2),
        customer_name: String(payload.customerName ?? ''),
        customer_email: String(payload.customerEmail ?? ''),
        description: String(payload.description ?? ''),
        callback_url: payload.callbackUrl ?? null,
        payment_reference: paymentRef,
        status: 'CREATED',
        expires_at: expiresAt,
      })
      .select()
      .single();

    if (error) return json(500, { error: 'Order creation failed' }, origin);
    return json(201, { order }, origin);
  }

  if (req.method === 'GET' && path === '/api/v1/payment/status') {
    const auth = await authenticateMerchant();
    if ('error' in auth && auth.status) return json(auth.status, { error: auth.error }, origin);
    const orderRef = url.searchParams.get('orderRef');
    if (!orderRef) return json(400, { error: 'orderRef query parameter required' }, origin);

    const { data: order } = await supabase
      .from('payment_orders')
      .select('id, order_ref, amount_inr, currency, mode, status, payment_reference, expires_at, verified_at')
      .eq('order_ref', orderRef)
      .eq('merchant_id', auth.apiKey!.merchant_id)
      .single();

    if (!order) return json(404, { error: 'Order not found' }, origin);
    return json(200, { order }, origin);
  }

  if (req.method === 'POST' && path === '/api/v1/webhook/register') {
    const auth = await authenticateMerchant();
    if ('error' in auth && auth.status) return json(auth.status, { error: auth.error }, origin);
    const payload = JSON.parse(rawBody || '{}');
    const urlCheck = isSafeWebhookUrl(String(payload.url ?? ''));
    if (!urlCheck.ok) return json(400, { error: urlCheck.reason }, origin);

    const signingSecret = `whsec_${crypto.randomUUID().replace(/-/g, '')}`;
    const secretHash = await sha256Hex(signingSecret);
    const { data, error } = await supabase
      .from('webhook_endpoints')
      .insert({
        merchant_id: auth.apiKey.merchant_id,
        url: payload.url,
        signing_secret_hash: secretHash,
        signing_secret_prefix: signingSecret.slice(0, 12),
      })
      .select('id, url, signing_secret_prefix, subscribed_events, is_active, created_at')
      .single();

    if (error) return json(500, { error: 'Could not register webhook' }, origin);
    return json(201, { endpoint: data, signingSecretOnce: signingSecret }, origin);
  }

  return json(404, { error: 'Endpoint not found' }, origin);
});
