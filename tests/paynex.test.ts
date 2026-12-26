import assert from 'node:assert/strict';
import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, it } from 'node:test';
import { createPaynexApp } from '../server/app.ts';
import { getDb, resetDbForTests } from '../server/db.ts';
import {
  computeTotpCode,
  hmacSha256Hex,
  sanitizeCsvCell,
  sha256Hex,
  validateHttpsDestinationUrl,
  validateScreenshotDataUrl,
} from '../server/security.ts';

let server: http.Server;
let baseUrl = '';
let adminToken = '';
let merchantAToken = '';
let merchantBToken = '';
let merchantAKeys = { publicKey: '', secretKey: '' };
let merchantBKeys = { publicKey: '', secretKey: '' };
let merchantAId = '';
let orderRefA = '';
let txIdA = '';

function signApiHeaders(publicKey: string, secretKey: string, bodyString: string, timestampOffsetSec = 0) {
  const timestamp = String(Math.floor(Date.now() / 1000) + timestampOffsetSec);
  const secretHash = sha256Hex(secretKey);
  const signature = hmacSha256Hex(secretHash, `${timestamp}.${bodyString}`);
  return {
    'X-PAYNEX-Public-Key': publicKey,
    'X-PAYNEX-Timestamp': timestamp,
    'X-PAYNEX-Signature': signature,
  };
}

async function reqJson(
  path: string,
  options: { method?: string; headers?: Record<string, string>; body?: unknown } = {}
) {
  const bodyString = options.body !== undefined ? JSON.stringify(options.body) : undefined;
  const res = await fetch(`${baseUrl}${path}`, {
    method: options.method ?? 'GET',
    headers: {
      ...(bodyString !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers ?? {}),
    },
    body: bodyString,
  });
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = { raw: text };
  }
  return { status: res.status, headers: res.headers, json };
}

before(async () => {
  delete process.env.PAYNEX_ADMIN_PASSCODE;
  delete process.env.PAYMENT_PROVIDER_KEY_ID;
  delete process.env.PAYMENT_PROVIDER_KEY_SECRET;
  const memDb = new DatabaseSync(':memory:');
  resetDbForTests(memDb);
  // Re-initialize schema via getDb on a dedicated temp path isn't needed; call createPaynexApp with fresh file
  const dbPath = `/tmp/paynex-test-${Date.now()}.sqlite`;
  const realDb = getDb(dbPath);
  const app = createPaynexApp(realDb);
  server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
});

describe('PAYNEX Security & Functional Test Suite', () => {
  it('sets security headers on responses', async () => {
    const res = await reqJson('/api/internal/health');
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.ok(res.headers.get('content-security-policy')?.includes("default-src 'self'"));
  });

  it('allows one-time Super Admin bootstrap and locks itself afterwards', async () => {
    const first = await reqJson('/api/internal/auth/setup-admin', {
      method: 'POST',
      body: { fullName: 'Admin One', email: 'admin@paynex.test', password: 'StrongPassword123' },
    });
    assert.equal(first.status, 201);
    adminToken = String(first.json.token);
    assert.ok(adminToken.length > 20);

    const second = await reqJson('/api/internal/auth/setup-admin', {
      method: 'POST',
      body: { fullName: 'Attacker', email: 'evil@paynex.test', password: 'StrongPassword123' },
    });
    assert.equal(second.status, 409);
  });

  it('supports Super Admin TOTP authenticator enrollment and verification', async () => {
    const enroll = await reqJson('/api/internal/auth/mfa/enroll', {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(enroll.status, 200);
    const secret = String(enroll.json.secret);
    const code = computeTotpCode(secret);

    const verify = await reqJson('/api/internal/auth/mfa/verify', {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { code },
    });
    assert.equal(verify.status, 200);
    assert.equal(verify.json.mfaEnabled, true);
  });

  it('registers two merchants in PENDING status and blocks duplicate registration', async () => {
    const regA = await reqJson('/api/v1/merchant/register', {
      method: 'POST',
      body: {
        businessName: 'Merchant Alpha',
        ownerName: 'Alice Shah',
        email: 'alpha@example.in',
        phoneNumber: '+919820011111',
        websiteUrl: 'https://alpha-store.example.in',
        businessCategory: 'SaaS',
        businessAddress: 'Bandra Kurla Complex, Mumbai 400051',
        password: 'AlphaPassword123',
        role: 'SUPER_ADMIN', // attempt role escalation — must be ignored!
      },
    });
    assert.equal(regA.status, 201);
    assert.equal(regA.json.status, 'PENDING');
    merchantAId = String(regA.json.merchantId);
    const credsA = regA.json.initialTestCredentials as { publicKey: string; secretKeyOnce: string };
    merchantAKeys = { publicKey: credsA.publicKey, secretKey: credsA.secretKeyOnce };

    const dup = await reqJson('/api/v1/merchant/register', {
      method: 'POST',
      body: {
        businessName: 'Duplicate Alpha',
        ownerName: 'Alice Clone',
        email: 'alpha@example.in',
        phoneNumber: '+919820011111',
        websiteUrl: 'https://alpha-store.example.in',
        businessCategory: 'SaaS',
        businessAddress: 'Bandra Kurla Complex, Mumbai 400051',
        password: 'AlphaPassword123',
      },
    });
    assert.equal(dup.status, 409);

    const regB = await reqJson('/api/v1/merchant/register', {
      method: 'POST',
      body: {
        businessName: 'Merchant Beta',
        ownerName: 'Bob Rao',
        email: 'beta@example.in',
        phoneNumber: '+919820022222',
        websiteUrl: 'https://beta-shop.example.in',
        businessCategory: 'Retail',
        businessAddress: 'Indiranagar, Bengaluru 560038',
        password: 'BetaPassword123',
      },
    });
    assert.equal(regB.status, 201);
    const credsB = regB.json.initialTestCredentials as { publicKey: string; secretKeyOnce: string };
    merchantBKeys = { publicKey: credsB.publicKey, secretKey: credsB.secretKeyOnce };

    const loginA = await reqJson('/api/internal/auth/login', {
      method: 'POST',
      body: { email: 'alpha@example.in', password: 'AlphaPassword123' },
    });
    assert.equal(loginA.status, 200);
    assert.equal((loginA.json.user as { role: string }).role, 'MERCHANT');
    merchantAToken = String(loginA.json.token);

    const loginB = await reqJson('/api/internal/auth/login', {
      method: 'POST',
      body: { email: 'beta@example.in', password: 'BetaPassword123' },
    });
    assert.equal(loginB.status, 200);
    merchantBToken = String(loginB.json.token);
  });

  it('prevents merchants from accessing admin routes or enabling Live Mode without KYC/provider', async () => {
    const adminAttempt = await reqJson('/api/internal/admin/overview', {
      headers: { Authorization: `Bearer ${merchantAToken}` },
    });
    assert.equal(adminAttempt.status, 403);

    const prematureLive = await reqJson(`/api/internal/admin/merchants/${merchantAId}/action`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: { action: 'ENABLE_LIVE_MODE' },
    });
    assert.equal(prematureLive.status, 400);
  });

  it('validates API HMAC signature, replay timestamp window, and idempotency', async () => {
    const payload = {
      amountInr: 1250.5,
      customerName: 'Vikram Patel',
      customerEmail: 'vikram@example.in',
      description: 'Order #1',
    };
    const bodyString = JSON.stringify(payload);

    // Expired timestamp rejected (replay protection)
    const replay = await reqJson('/api/v1/payment/create', {
      method: 'POST',
      headers: {
        ...signApiHeaders(merchantAKeys.publicKey, merchantAKeys.secretKey, bodyString, -600),
        'Idempotency-Key': 'idem-key-123456',
      },
      body: payload,
    });
    assert.equal(replay.status, 401);

    // Invalid signature rejected
    const badSig = await reqJson('/api/v1/payment/create', {
      method: 'POST',
      headers: {
        'X-PAYNEX-Public-Key': merchantAKeys.publicKey,
        'X-PAYNEX-Timestamp': String(Math.floor(Date.now() / 1000)),
        'X-PAYNEX-Signature': 'deadbeef',
        'Idempotency-Key': 'idem-key-123456',
      },
      body: payload,
    });
    assert.equal(badSig.status, 401);

    // Valid signed call succeeds
    const valid = await reqJson('/api/v1/payment/create', {
      method: 'POST',
      headers: {
        ...signApiHeaders(merchantAKeys.publicKey, merchantAKeys.secretKey, bodyString),
        'Idempotency-Key': 'idem-key-123456',
      },
      body: payload,
    });
    assert.equal(valid.status, 201);
    orderRefA = String(valid.json.orderRef);

    // Repeating with same idempotency key returns identical orderRef
    const repeat = await reqJson('/api/v1/payment/create', {
      method: 'POST',
      headers: {
        ...signApiHeaders(merchantAKeys.publicKey, merchantAKeys.secretKey, bodyString),
        'Idempotency-Key': 'idem-key-123456',
      },
      body: payload,
    });
    assert.equal(repeat.status, 201);
    assert.equal(repeat.json.orderRef, orderRefA);

    // Merchant B cannot read Merchant A order status (strict isolation)
    const crossRead = await reqJson(`/api/v1/payment/status?orderRef=${encodeURIComponent(orderRefA)}`, {
      headers: signApiHeaders(merchantBKeys.publicKey, merchantBKeys.secretKey, ''),
    });
    assert.equal(crossRead.status, 404);
  });

  it('keeps automatic verification disabled when no authorized provider credentials exist', async () => {
    const res = await reqJson('/api/v1/payment/verify', {
      method: 'POST',
      headers: signApiHeaders(merchantAKeys.publicKey, merchantAKeys.secretKey, JSON.stringify({ orderRef: orderRefA })),
      body: { orderRef: orderRefA },
    });
    assert.equal(res.status, 503);
    assert.equal(res.json.verified, false);
  });

  it('blocks invalid/duplicate UTRs and requires admin bank verification before success', async () => {
    const badUtr = await reqJson(`/api/internal/checkout/${orderRefA}/submit-proof`, {
      method: 'POST',
      body: { utrReference: '123', amountInr: 1250.5, paymentDate: new Date().toISOString() },
    });
    assert.equal(badUtr.status, 400);

    const submitOk = await reqJson(`/api/internal/checkout/${orderRefA}/submit-proof`, {
      method: 'POST',
      body: { utrReference: 'UTR12345678901', amountInr: 1250.5, paymentDate: new Date().toISOString() },
    });
    assert.equal(submitOk.status, 201);
    assert.equal(submitOk.json.status, 'PENDING');
    txIdA = String(submitOk.json.transactionId);

    const dupUtr = await reqJson(`/api/internal/checkout/${orderRefA}/submit-proof`, {
      method: 'POST',
      body: { utrReference: 'UTR12345678901', amountInr: 1250.5, paymentDate: new Date().toISOString() },
    });
    assert.equal(dupUtr.status, 409);

    // Super Admin verifies against bank statement
    const verify = await reqJson('/api/internal/admin/verifications/manual', {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: {
        transactionId: txIdA,
        decision: 'VERIFIED_MATCH',
        amountMatched: true,
        orderRefMatched: true,
        bankStatementRef: 'HDFC-STMT-990011',
      },
    });
    assert.equal(verify.status, 200);
    assert.equal(verify.json.status, 'SUCCESSFUL');
  });

  it('blocks refunds exceeding verified transaction amount', async () => {
    const tooLarge = await reqJson('/api/internal/merchant/refunds', {
      method: 'POST',
      headers: { Authorization: `Bearer ${merchantAToken}` },
      body: { transactionId: txIdA, amountInr: 5000, reason: 'Over-refund attempt' },
    });
    assert.equal(tooLarge.status, 400);

    // Merchant B cannot refund Merchant A transaction
    const crossRefund = await reqJson('/api/internal/merchant/refunds', {
      method: 'POST',
      headers: { Authorization: `Bearer ${merchantBToken}` },
      body: { transactionId: txIdA, amountInr: 100, reason: 'Cross-merchant refund' },
    });
    assert.equal(crossRefund.status, 400);

    const validRefund = await reqJson('/api/internal/merchant/refunds', {
      method: 'POST',
      headers: { Authorization: `Bearer ${merchantAToken}` },
      body: { transactionId: txIdA, amountInr: 250.5, reason: 'Partial customer refund' },
    });
    assert.equal(validRefund.status, 201);
  });

  it('blocks SSRF webhook targets, spoofed uploads, and CSV formula injection', () => {
    assert.equal(validateHttpsDestinationUrl('http://example.com/hook').ok, false);
    assert.equal(validateHttpsDestinationUrl('https://localhost/hook').ok, false);
    assert.equal(validateHttpsDestinationUrl('https://127.0.0.1/hook').ok, false);
    assert.equal(validateHttpsDestinationUrl('https://169.254.169.254/latest/meta-data').ok, false);
    assert.equal(validateHttpsDestinationUrl('https://10.0.0.1/internal').ok, false);
    assert.equal(validateHttpsDestinationUrl('https://192.168.1.10/hook').ok, false);
    assert.equal(validateHttpsDestinationUrl('https://merchant-api.example.in/webhook').ok, true);

    const fakePng = `data:image/png;base64,${Buffer.from('not-a-real-png').toString('base64')}`;
    assert.equal(validateScreenshotDataUrl(fakePng).ok, false);

    assert.equal(sanitizeCsvCell('=CMD|calc'), `"'=CMD|calc"`);
  });
});
