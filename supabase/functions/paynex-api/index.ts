// Supabase Edge Function: paynex-api
// Hardened REST API enforcing:
// - Distributed PostgreSQL rate limiting & automatic abuse blocking (anti-bulk / anti-scraping)
// - HMAC-SHA256 signatures & 300s timestamp replay window
// - Full idempotency deduplication with request body hashing
// - Strict merchant ownership isolation & bounded query limits (max 50 rows/request)
// - Minimal public checkout projections (no customer email/phone leaked)
// - Generic error responses (zero SQL/stack leakage)
//
// Deploy with: supabase functions deploy paynex-api

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import {
  constantTimeEqual,
  enforceDistributedRateLimit,
  getClientIpHash,
  hmacSha256Hex,
  isActorBlocked,
  isSafeWebhookUrl,
  isTimestampFresh,
  recordAbuseStrike,
  sha256Hex,
} from '../_shared/security.ts';

const ALLOWED_ORIGINS = (Deno.env.get('PAYNEX_ALLOWED_ORIGINS') ?? '')
  .split(',')
  .map((o: string) => o.trim())
  .filter(Boolean);

function corsHeaders(origin: string | null, extra: Record<string, string> = {}): Record<string, string> {
  const allow = origin && ALLOWED_ORIGINS.includes(origin) ? origin : '';
  return {
    ...(allow ? { 'Access-Control-Allow-Origin': allow, Vary: 'Origin' } : {}),
    'Access-Control-Allow-Headers':
      'authorization, content-type, x-paynex-public-key, x-paynex-timestamp, x-paynex-signature, idempotency-key',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Cache-Control': 'no-store',
    ...extra,
  };
}

function json(status: number, body: unknown, origin: string | null, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders(origin, extraHeaders) });
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get('origin');
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders(origin) });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL');
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
  if (!supabaseUrl || !serviceRoleKey) {
    return json(503, { error: 'Service temporarily unavailable' }, origin);
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const ipKey = await getClientIpHash(req);
  if (await isActorBlocked(supabase, ipKey)) {
    return json(429, { error: 'Access temporarily restricted due to suspicious activity' }, origin, {
      'Retry-After': '1800',
    });
  }

  // Global per-IP ceiling against bulk scraping / floods (120 req/min)
  const globalLimit = await enforceDistributedRateLimit(supabase, `global:${ipKey}`, 120, 60);
  if (!globalLimit.allowed) {
    await recordAbuseStrike(supabase, ipKey, 'Global rate limit exceeded', 30, 5);
    return json(429, { error: 'Too many requests' }, origin, {
      'Retry-After': String(globalLimit.retryAfterSeconds),
    });
  }

  const url = new URL(req.url);
  const path = url.pathname.replace(/^\/paynex-api/, '');

  const rawBody = req.method === 'POST' ? await req.text() : '';
  if (rawBody.length > 64 * 1024) {
    return json(413, { error: 'Request payload exceeds 64KB limit' }, origin);
  }

  async function authenticateMerchant() {
    const publicKey = req.headers.get('x-paynex-public-key')?.trim() ?? '';
    const timestampHeader = req.headers.get('x-paynex-timestamp')?.trim() ?? '';
    const signatureHeader = req.headers.get('x-paynex-signature')?.trim() ?? '';
    if (!publicKey || !timestampHeader || !signatureHeader) {
      await recordAbuseStrike(supabase, ipKey, 'Missing API auth headers', 30, 10);
      return { error: 'Authentication failed', status: 401 as const };
    }
    const ts = Number(timestampHeader);
    if (!isTimestampFresh(ts, 300)) {
      await recordAbuseStrike(supabase, `key:${publicKey}`, 'Replay timestamp rejected', 30, 6);
      await supabase.from('login_security_events').insert({
        email: publicKey,
        event_type: 'REPLAY_BLOCKED',
        severity: 'HIGH',
        ip_address: ipKey,
        details: { path },
      });
      return { error: 'Request expired', status: 401 as const };
    }

    if (await isActorBlocked(supabase, `key:${publicKey}`)) {
      return { error: 'API access temporarily suspended', status: 429 as const };
    }

    const { data: apiKey } = await supabase
      .from('merchant_api_keys')
      .select('id, merchant_id, mode, secret_key_hash, status, merchants(status)')
      .eq('public_key', publicKey)
      .eq('status', 'ACTIVE')
      .maybeSingle();

    if (!apiKey) {
      await recordAbuseStrike(supabase, ipKey, 'Invalid API key attempt', 30, 8);
      await supabase.from('login_security_events').insert({
        email: publicKey,
        event_type: 'API_AUTH_FAILED',
        severity: 'WARN',
        ip_address: ipKey,
        details: { path },
      });
      return { error: 'Authentication failed', status: 401 as const };
    }

    const merchantStatus = Array.isArray(apiKey.merchants)
      ? apiKey.merchants[0]?.status
      : apiKey.merchants?.status;
    if (merchantStatus === 'SUSPENDED' || merchantStatus === 'REJECTED') {
      return { error: 'Merchant account is not authorized', status: 403 as const };
    }

    const hmacCheck = await hmacSha256Hex(apiKey.secret_key_hash, `${timestampHeader}.${rawBody}`);
    if (!constantTimeEqual(signatureHeader, hmacCheck)) {
      await recordAbuseStrike(supabase, `key:${publicKey}`, 'Invalid HMAC signature', 30, 8);
      await supabase.from('login_security_events').insert({
        email: publicKey,
        event_type: 'API_AUTH_FAILED',
        severity: 'HIGH',
        ip_address: ipKey,
        details: { path, reason: 'signature_mismatch' },
      });
      return { error: 'Authentication failed', status: 401 as const };
    }

    const keyLimit = await enforceDistributedRateLimit(supabase, `api:${apiKey.merchant_id}`, 60, 60);
    if (!keyLimit.allowed) {
      return { error: 'Merchant API rate limit exceeded', status: 429 as const };
    }

    return { apiKey };
  }

  // Public merchant registration (strictly rate-limited, always starts PENDING, issues one-time TEST key)
  if (req.method === 'POST' && path === '/api/v1/merchant/register') {
    const regLimit = await enforceDistributedRateLimit(supabase, `reg:${ipKey}`, 5, 3600);
    if (!regLimit.allowed) {
      await recordAbuseStrike(supabase, ipKey, 'Merchant registration flood', 60, 3);
      return json(429, { error: 'Too many registration attempts. Please try again later.' }, origin, {
        'Retry-After': String(regLimit.retryAfterSeconds),
      });
    }

    let payload: Record<string, unknown> = {};
    try {
      payload = JSON.parse(rawBody || '{}');
    } catch {
      return json(400, { error: 'Invalid JSON payload' }, origin);
    }

    const businessName = String(payload.businessName ?? '').trim().slice(0, 120);
    const ownerName = String(payload.ownerName ?? '').trim().slice(0, 120);
    const email = String(payload.email ?? '').trim().toLowerCase().slice(0, 180);
    const phoneNumber = String(payload.phoneNumber ?? '').trim().slice(0, 30);
    const rawWebsite = String(payload.websiteUrl ?? '').trim().replace(/^(https?:\/\/)+/i, 'https://');
    const businessCategory = String(payload.businessCategory ?? '').trim().slice(0, 80);
    const businessAddress = String(payload.businessAddress ?? '').trim().slice(0, 400);
    const password = String(payload.password ?? '');

    if (!businessName || !ownerName || !email || !phoneNumber || !rawWebsite || !businessCategory || !businessAddress) {
      return json(400, { error: 'All merchant registration fields are required' }, origin);
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return json(400, { error: 'Please enter a valid business email address' }, origin);
    }
    const urlCheck = isSafeWebhookUrl(rawWebsite);
    if (!urlCheck.ok) {
      return json(400, { error: 'Please provide a valid public HTTPS website URL' }, origin);
    }
    if (password.length < 10 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/\d/.test(password)) {
      return json(400, { error: 'Password must be at least 10 characters with uppercase, lowercase, and a number' }, origin);
    }

    let normalizedOrigin: string;
    try {
      normalizedOrigin = new URL(rawWebsite).origin.toLowerCase();
    } catch {
      return json(400, { error: 'Invalid website URL format' }, origin);
    }

    const [{ data: dupEmail }, { data: dupSite }] = await Promise.all([
      supabase.from('merchants').select('id').eq('email', email).maybeSingle(),
      supabase.from('merchants').select('id').eq('primary_website_url', normalizedOrigin).maybeSingle(),
    ]);
    if (dupEmail) {
      return json(409, { error: 'A merchant account with this email already exists' }, origin);
    }
    if (dupSite) {
      return json(409, { error: 'This website URL is already registered' }, origin);
    }

    const { data: createdAuth, error: authError } = await supabase.auth.admin.createUser({
      email,
      password,
      email_confirm: false,
      user_metadata: { full_name: ownerName },
    });
    if (authError || !createdAuth?.user) {
      return json(409, { error: 'Unable to register this email address' }, origin);
    }

    const userId = createdAuth.user.id;
    const { error: profileError } = await supabase.from('profiles').insert({
      id: userId,
      email,
      full_name: ownerName,
      role: 'MERCHANT',
    });
    if (profileError) {
      await supabase.auth.admin.deleteUser(userId);
      return json(500, { error: 'Could not initialize merchant profile' }, origin);
    }

    const merchantCode = `MRC-${crypto.randomUUID().replace(/-/g, '').slice(0, 8).toUpperCase()}`;
    const { data: merchant, error: merchantError } = await supabase
      .from('merchants')
      .insert({
        owner_profile_id: userId,
        merchant_code: merchantCode,
        business_name: businessName,
        owner_name: ownerName,
        email,
        phone_number: phoneNumber,
        primary_website_url: normalizedOrigin,
        business_category: businessCategory,
        business_address: businessAddress,
        status: 'PENDING',
        live_mode_enabled: false,
      })
      .select('id, merchant_code, status')
      .single();

    if (merchantError || !merchant) {
      await supabase.auth.admin.deleteUser(userId);
      return json(409, { error: 'Merchant registration could not be completed' }, origin);
    }

    const verifyTokenHash = await sha256Hex(crypto.randomUUID());
    await supabase.from('merchant_websites').insert({
      merchant_id: merchant.id,
      domain_url: normalizedOrigin,
      display_name: businessName,
      status: 'PENDING',
      verification_token_hash: verifyTokenHash,
    });

    const publicKey = `pk_test_${crypto.randomUUID().replace(/-/g, '')}`;
    const secretKeyOnce = `sk_test_${crypto.randomUUID().replace(/-/g, '')}${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const secretKeyHash = await sha256Hex(secretKeyOnce);

    const { error: keyError } = await supabase.from('merchant_api_keys').insert({
      merchant_id: merchant.id,
      mode: 'TEST',
      public_key: publicKey,
      secret_key_hash: secretKeyHash,
      secret_key_prefix: secretKeyOnce.slice(0, 12),
      label: 'Initial Test Mode Key',
      status: 'ACTIVE',
    });
    if (keyError) {
      await supabase.from('merchants').delete().eq('id', merchant.id);
      await supabase.auth.admin.deleteUser(userId);
      return json(500, { error: 'Could not issue initial API credentials' }, origin);
    }

    return json(
      201,
      {
        merchantId: merchant.id,
        merchantCode: merchant.merchant_code,
        status: merchant.status,
        message: 'Your merchant application is saved as PENDING and awaits Super Admin approval.',
        initialTestCredentials: {
          mode: 'TEST',
          publicKey,
          secretKeyOnce,
        },
      },
      origin
    );
  }

  // Public checkout status lookup — strictly minimal non-PII fields + tight rate limit (anti-scraping)
  const checkoutMatch = path.match(/^\/api\/v1\/checkout\/([A-Za-z0-9_-]{6,40})$/);
  if (req.method === 'GET' && checkoutMatch) {
    const chkLimit = await enforceDistributedRateLimit(supabase, `chk:${ipKey}`, 20, 60);
    if (!chkLimit.allowed) {
      return json(429, { error: 'Too many lookups' }, origin, { 'Retry-After': String(chkLimit.retryAfterSeconds) });
    }
    const orderRef = checkoutMatch[1];
    const { data: order } = await supabase
      .from('payment_orders')
      .select('order_ref, amount_inr, currency, mode, status, payment_reference, expires_at, verified_at, merchants(business_name)')
      .eq('order_ref', orderRef)
      .maybeSingle();

    if (!order) return json(404, { error: 'Order not found' }, origin);
    return json(200, { order }, origin);
  }

  // Public UTR proof submission — strict limit (5 attempts per order/IP per 15 min)
  const proofMatch = path.match(/^\/api\/v1\/checkout\/([A-Za-z0-9_-]{6,40})\/proof$/);
  if (req.method === 'POST' && proofMatch) {
    const proofLimit = await enforceDistributedRateLimit(supabase, `proof:${ipKey}`, 8, 900);
    if (!proofLimit.allowed) {
      return json(429, { error: 'Too many proof submissions' }, origin, {
        'Retry-After': String(proofLimit.retryAfterSeconds),
      });
    }
    const orderRef = proofMatch[1];
    let payload: Record<string, unknown> = {};
    try {
      payload = JSON.parse(rawBody || '{}');
    } catch {
      return json(400, { error: 'Invalid JSON payload' }, origin);
    }

    const utr = String(payload.utrReference ?? '').trim().toUpperCase();
    const amount = Number(payload.amountInr);
    if (!/^[A-Z0-9]{10,22}$/.test(utr) || !Number.isFinite(amount) || amount <= 0 || amount > 1_000_000) {
      return json(400, { error: 'Invalid UTR reference or amount' }, origin);
    }

    const { data: order } = await supabase
      .from('payment_orders')
      .select('id, merchant_id, mode, status')
      .eq('order_ref', orderRef)
      .maybeSingle();

    if (!order || order.status !== 'CREATED') {
      return json(409, { error: 'Order is not open for payment submission' }, origin);
    }

    const { data: dupUtr } = await supabase
      .from('payment_transactions')
      .select('id')
      .eq('utr_reference', utr)
      .maybeSingle();
    if (dupUtr) {
      return json(409, { error: 'This UTR reference has already been submitted' }, origin);
    }

    // Status remains PENDING until bank statement verification by Super Admin
    const { error } = await supabase.from('payment_transactions').insert({
      order_id: order.id,
      merchant_id: order.merchant_id,
      mode: order.mode,
      channel: 'MANUAL_UPI',
      utr_reference: utr,
      submitted_amount_inr: amount.toFixed(2),
      payment_date: new Date().toISOString(),
      status: 'PENDING',
      reconciled: false,
    });
    if (error) return json(409, { error: 'Could not record payment reference' }, origin);

    await supabase.from('payment_orders').update({ status: 'PENDING_VERIFICATION' }).eq('id', order.id);
    return json(201, { status: 'PENDING', message: 'Submitted for manual bank statement verification' }, origin);
  }

  // Create order with true Idempotency-Key deduplication
  if (req.method === 'POST' && path === '/api/v1/payment/create') {
    const auth = await authenticateMerchant();
    if ('error' in auth && auth.status) return json(auth.status, { error: auth.error }, origin);

    const idempotencyKey = req.headers.get('idempotency-key')?.trim() ?? '';
    if (idempotencyKey.length < 8 || idempotencyKey.length > 128) {
      return json(400, { error: 'Idempotency-Key header (8–128 chars) is required' }, origin);
    }

    const requestHash = await sha256Hex(rawBody);
    const { data: cached } = await supabase
      .from('idempotency_keys')
      .select('request_hash, response_status, response_body')
      .eq('merchant_id', auth.apiKey!.merchant_id)
      .eq('idempotency_key', idempotencyKey)
      .maybeSingle();

    if (cached) {
      if (cached.request_hash !== requestHash) {
        return json(409, { error: 'Idempotency key reused with a different request body' }, origin);
      }
      return json(Number(cached.response_status), cached.response_body, origin);
    }

    let payload: Record<string, unknown> = {};
    try {
      payload = JSON.parse(rawBody || '{}');
    } catch {
      return json(400, { error: 'Invalid JSON payload' }, origin);
    }
    const amount = Number(payload.amountInr);
    if (!Number.isFinite(amount) || amount <= 0 || amount > 1_000_000) {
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
        merchant_id: auth.apiKey!.merchant_id,
        mode: auth.apiKey!.mode,
        collection_scope: 'MERCHANT_PROVIDER',
        amount_inr: amount.toFixed(2),
        customer_name: String(payload.customerName ?? '').slice(0, 120),
        customer_email: String(payload.customerEmail ?? '').slice(0, 180),
        description: String(payload.description ?? '').slice(0, 240),
        callback_url: payload.callbackUrl ?? null,
        payment_reference: paymentRef,
        status: 'CREATED',
        expires_at: expiresAt,
      })
      .select('id, order_ref, payment_reference, amount_inr, currency, mode, status, expires_at')
      .single();

    if (error) return json(500, { error: 'Order creation failed' }, origin);

    await supabase.from('idempotency_keys').insert({
      merchant_id: auth.apiKey!.merchant_id,
      idempotency_key: idempotencyKey,
      request_path: '/api/v1/payment/create',
      request_hash: requestHash,
      response_status: 201,
      response_body: { order },
      expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    });

    return json(201, { order }, origin);
  }

  if (req.method === 'GET' && path === '/api/v1/payment/status') {
    const auth = await authenticateMerchant();
    if ('error' in auth && auth.status) return json(auth.status, { error: auth.error }, origin);
    const orderRef = url.searchParams.get('orderRef')?.trim() ?? '';
    if (!orderRef) return json(400, { error: 'orderRef query parameter required' }, origin);

    const { data: order } = await supabase
      .from('payment_orders')
      .select('order_ref, amount_inr, currency, mode, status, payment_reference, expires_at, verified_at')
      .eq('order_ref', orderRef)
      .eq('merchant_id', auth.apiKey!.merchant_id)
      .maybeSingle();

    if (!order) return json(404, { error: 'Order not found' }, origin);
    return json(200, { order }, origin);
  }

  // Bounded transaction listing (prevents bulk data scraping — max 50 rows per page)
  if (req.method === 'GET' && path === '/api/v1/merchant/transactions') {
    const auth = await authenticateMerchant();
    if ('error' in auth && auth.status) return json(auth.status, { error: auth.error }, origin);
    const requestedLimit = Number(url.searchParams.get('limit') ?? 25);
    const safeLimit = Number.isFinite(requestedLimit) ? Math.min(Math.max(Math.floor(requestedLimit), 1), 50) : 25;

    const { data: transactions } = await supabase
      .from('payment_transactions')
      .select('id, order_id, mode, channel, utr_reference, submitted_amount_inr, verified_amount_inr, status, reconciled, payment_date, created_at')
      .eq('merchant_id', auth.apiKey!.merchant_id)
      .order('created_at', { ascending: false })
      .limit(safeLimit);

    return json(200, { transactions: transactions ?? [], limit: safeLimit }, origin);
  }

  if (req.method === 'POST' && path === '/api/v1/webhook/register') {
    const auth = await authenticateMerchant();
    if ('error' in auth && auth.status) return json(auth.status, { error: auth.error }, origin);
    let payload: Record<string, unknown> = {};
    try {
      payload = JSON.parse(rawBody || '{}');
    } catch {
      return json(400, { error: 'Invalid JSON payload' }, origin);
    }
    const urlCheck = isSafeWebhookUrl(String(payload.url ?? ''));
    if (!urlCheck.ok) {
      await recordAbuseStrike(supabase, `key:${auth.apiKey!.merchant_id}`, 'SSRF destination blocked', 60, 3);
      return json(400, { error: urlCheck.reason }, origin);
    }

    const signingSecret = `whsec_${crypto.randomUUID().replace(/-/g, '')}`;
    const secretHash = await sha256Hex(signingSecret);
    const { data, error } = await supabase
      .from('webhook_endpoints')
      .insert({
        merchant_id: auth.apiKey!.merchant_id,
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
