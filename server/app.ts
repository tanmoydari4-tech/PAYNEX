import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import express, { type NextFunction, type Request, type Response } from 'express';
import QRCode from 'qrcode';
import { z } from 'zod';
import { logAuditEvent, logSecurityEvent } from './db.ts';
import {
  buildTotpUri,
  buildUpiPaymentUri,
  constantTimeEqual,
  generateApiKeyPair,
  generateId,
  generateMerchantCode,
  generateOrderRef,
  generatePaymentReference,
  generateTotpSecret,
  hashPassword,
  hmacSha256Hex,
  isTimestampFresh,
  sanitizeCsvCell,
  sha256Hex,
  signSessionToken,
  validateHttpsDestinationUrl,
  validatePasswordStrength,
  validateScreenshotDataUrl,
  verifyPassword,
  verifySessionToken,
  verifyTotpCode,
} from './security.ts';

interface AuthedRequest extends Request {
  auth?: {
    profileId: string;
    email: string;
    fullName: string;
    role: 'SUPER_ADMIN' | 'MERCHANT' | 'CUSTOMER';
    jti: string;
    merchantId: string | null;
  };
  apiMerchant?: {
    id: string;
    mode: 'TEST' | 'LIVE';
    keyId: string;
    publicKey: string;
    secretKeyHash: string;
    status: string;
  };
  rawBody?: string;
}

const VALID_REFUND_TOTAL_STATUSES = new Set(['REQUESTED', 'APPROVED', 'PROCESSING', 'COMPLETED']);

// Simple in-memory sliding window rate limiter keyed by IP + route bucket
function createRateLimiter(maxRequests: number, windowMs: number) {
  const hits = new Map<string, number[]>();
  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    const key = `${req.ip || 'unknown'}:${req.baseUrl}`;
    const recent = (hits.get(key) ?? []).filter((ts) => now - ts < windowMs);
    if (recent.length >= maxRequests) {
      res.status(429).json({ error: 'Too many requests. Please wait before retrying.' });
      return;
    }
    recent.push(now);
    hits.set(key, recent);
    if (hits.size > 2000) {
      hits.clear();
    }
    next();
  };
}

function getAllowedOrigins(): Set<string> {
  const origins = new Set<string>();
  const appUrl = process.env.APP_URL;
  if (appUrl) {
    try {
      origins.add(new URL(appUrl).origin);
    } catch {
      // ignore invalid URL
    }
  }
  const extra = process.env.PAYNEX_ALLOWED_ORIGINS ?? '';
  for (const item of extra.split(',')) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    try {
      origins.add(new URL(trimmed).origin);
    } catch {
      // ignore invalid URL
    }
  }
  origins.add('http://localhost:3000');
  origins.add('http://127.0.0.1:3000');
  return origins;
}

function getSettingNumber(db: DatabaseSync, key: string, fallback: number): number {
  const row = db.prepare(`SELECT value FROM platform_settings WHERE key = ?`).get(key) as { value: string } | undefined;
  if (!row) return fallback;
  const num = Number(row.value);
  return Number.isFinite(num) && num > 0 ? num : fallback;
}

function expireStaleOrders(db: DatabaseSync) {
  const nowIso = new Date().toISOString();
  db.prepare(
    `UPDATE payment_orders SET status = 'EXPIRED', updated_at = ?
     WHERE status = 'CREATED' AND expires_at < ?`
  ).run(nowIso, nowIso);
}

function enqueueSignedWebhook(
  db: DatabaseSync,
  params: {
    merchantId: string;
    eventType: 'payment.pending' | 'payment.success' | 'payment.failed' | 'payment.cancelled' | 'refund.completed';
    data: Record<string, unknown>;
  }
) {
  const endpoints = db
    .prepare(
      `SELECT id, url, signing_secret_hash, subscribed_events
       FROM webhook_endpoints
       WHERE merchant_id = ? AND is_active = 1`
    )
    .all(params.merchantId) as Array<{
    id: string;
    url: string;
    signing_secret_hash: string;
    subscribed_events: string;
  }>;

  const now = new Date();
  const timestampSec = Math.floor(now.getTime() / 1000);

  for (const endpoint of endpoints) {
    let subscribed: string[] = [];
    try {
      subscribed = JSON.parse(endpoint.subscribed_events);
    } catch {
      subscribed = [];
    }
    if (!subscribed.includes(params.eventType)) continue;

    const eventId = `evt_${crypto.randomBytes(12).toString('hex')}`;
    const payloadObj = {
      id: eventId,
      type: params.eventType,
      createdAt: now.toISOString(),
      data: params.data,
    };
    const payloadString = JSON.stringify(payloadObj);
    const sig = hmacSha256Hex(endpoint.signing_secret_hash, `${timestampSec}.${payloadString}`);

    db.prepare(
      `INSERT INTO webhook_events (id, event_id, endpoint_id, merchant_id, event_type, payload, signature_header, event_timestamp, delivery_status, attempts, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, ?)`
    ).run(
      generateId('whe'),
      eventId,
      endpoint.id,
      params.merchantId,
      params.eventType,
      payloadString,
      `t=${timestampSec},v1=${sig}`,
      timestampSec,
      now.toISOString()
    );
  }
}

export function createPaynexApp(db: DatabaseSync) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  const allowedOrigins = getAllowedOrigins();

  // Security Headers (iframe-safe for AI Studio preview: no X-Frame-Options: DENY)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self' https:; frame-ancestors 'self' https://*.google.com https://*.googleapis.com https://*.run.app https://aistudio.google.com;"
    );
    next();
  });

  // Strict CORS allowlist (never wildcard on authenticated routes)
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin && allowedOrigins.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Authorization, Content-Type, X-PAYNEX-Public-Key, X-PAYNEX-Timestamp, X-PAYNEX-Signature, Idempotency-Key'
      );
    }
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  // Capture raw body strictly for /api/v1 HMAC verification (64kb limit)
  app.use(
    '/api/v1',
    express.json({
      limit: '64kb',
      verify: (req, _res, buf) => {
        (req as AuthedRequest).rawBody = buf.toString('utf8');
      },
    })
  );
  app.use('/api/internal', express.json({ limit: '3mb' }));

  const authRateLimit = createRateLimiter(30, 60_000);
  const publicApiRateLimit = createRateLimiter(60, 60_000);

  // ============================================================================
  // Middleware: Bearer Session Auth & Role Enforcement
  // ============================================================================
  function requireSession(req: AuthedRequest, res: Response, next: NextFunction) {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const token = header.slice(7).trim();
    const payload = verifySessionToken(token);
    if (!payload) {
      res.status(401).json({ error: 'Session token is invalid or expired.' });
      return;
    }
    const session = db
      .prepare(`SELECT jti, expires_at, revoked_at FROM user_sessions WHERE jti = ?`)
      .get(payload.jti) as { jti: string; expires_at: string; revoked_at: string | null } | undefined;

    if (!session || session.revoked_at || new Date(session.expires_at).getTime() < Date.now()) {
      res.status(401).json({ error: 'Session has expired or been revoked.' });
      return;
    }

    const profile = db
      .prepare(`SELECT id, email, full_name, role FROM profiles WHERE id = ?`)
      .get(payload.sub) as
      | { id: string; email: string; full_name: string; role: 'SUPER_ADMIN' | 'MERCHANT' | 'CUSTOMER' }
      | undefined;

    if (!profile) {
      res.status(401).json({ error: 'Account not found.' });
      return;
    }

    const merchant = db
      .prepare(`SELECT id FROM merchants WHERE owner_profile_id = ?`)
      .get(profile.id) as { id: string } | undefined;

    req.auth = {
      profileId: profile.id,
      email: profile.email,
      fullName: profile.full_name,
      role: profile.role,
      jti: payload.jti,
      merchantId: merchant?.id ?? null,
    };
    next();
  }

  function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
    requireSession(req, res, () => {
      if (req.auth?.role !== 'SUPER_ADMIN') {
        logSecurityEvent(db, {
          profileId: req.auth?.profileId,
          email: req.auth?.email ?? 'unknown',
          eventType: 'UNAUTHORIZED_ADMIN_ACCESS',
          severity: 'HIGH',
          ipAddress: req.ip,
          details: { path: req.originalUrl },
        });
        res.status(403).json({ error: 'Super Admin privileges are required.' });
        return;
      }
      next();
    });
  }

  function requireMerchant(req: AuthedRequest, res: Response, next: NextFunction) {
    requireSession(req, res, () => {
      if (req.auth?.role !== 'MERCHANT' || !req.auth.merchantId) {
        res.status(403).json({ error: 'Active merchant account required.' });
        return;
      }
      next();
    });
  }

  // Middleware: Universal API Key + Timestamp + HMAC Signature Verification
  function requireMerchantApiKey(req: AuthedRequest, res: Response, next: NextFunction) {
    const publicKey = String(req.headers['x-paynex-public-key'] ?? '').trim();
    const timestampHeader = String(req.headers['x-paynex-timestamp'] ?? '').trim();
    const signatureHeader = String(req.headers['x-paynex-signature'] ?? '').trim();

    if (!publicKey || !timestampHeader || !signatureHeader) {
      logSecurityEvent(db, {
        email: publicKey || 'anonymous-api',
        eventType: 'API_AUTH_FAILED',
        severity: 'WARN',
        ipAddress: req.ip,
        details: { path: req.originalUrl, reason: 'Missing auth headers' },
      });
      res.status(401).json({ error: 'Missing required API authentication headers.' });
      return;
    }

    const timestampSec = Number(timestampHeader);
    if (!isTimestampFresh(timestampSec, 300)) {
      logSecurityEvent(db, {
        email: publicKey,
        eventType: 'REPLAY_BLOCKED',
        severity: 'HIGH',
        ipAddress: req.ip,
        details: { path: req.originalUrl, timestampHeader },
      });
      res.status(401).json({ error: 'Request timestamp outside allowed 5-minute window.' });
      return;
    }

    const keyRow = db
      .prepare(
        `SELECT k.id, k.merchant_id, k.mode, k.public_key, k.secret_key_hash, k.status, m.status AS merchant_status
         FROM merchant_api_keys k
         JOIN merchants m ON m.id = k.merchant_id
         WHERE k.public_key = ?`
      )
      .get(publicKey) as
      | {
          id: string;
          merchant_id: string;
          mode: 'TEST' | 'LIVE';
          public_key: string;
          secret_key_hash: string;
          status: string;
          merchant_status: string;
        }
      | undefined;

    if (!keyRow || keyRow.status !== 'ACTIVE') {
      logSecurityEvent(db, {
        email: publicKey,
        eventType: 'API_AUTH_FAILED',
        severity: 'WARN',
        ipAddress: req.ip,
        details: { path: req.originalUrl, reason: 'Key not found or inactive' },
      });
      res.status(401).json({ error: 'Invalid or revoked API key.' });
      return;
    }

    if (keyRow.merchant_status === 'SUSPENDED' || keyRow.merchant_status === 'REJECTED') {
      res.status(403).json({ error: 'Merchant account is not authorized to make API calls.' });
      return;
    }

    const rawBody = req.rawBody ?? '';
    const canonical = `${timestampHeader}.${rawBody}`;
    const expectedSig = hmacSha256Hex(keyRow.secret_key_hash, canonical);

    if (!constantTimeEqual(signatureHeader, expectedSig)) {
      logSecurityEvent(db, {
        email: publicKey,
        eventType: 'API_AUTH_FAILED',
        severity: 'HIGH',
        ipAddress: req.ip,
        details: { path: req.originalUrl, reason: 'Signature mismatch' },
      });
      res.status(401).json({ error: 'Invalid HMAC request signature.' });
      return;
    }

    db.prepare(`UPDATE merchant_api_keys SET last_used_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      keyRow.id
    );

    req.apiMerchant = {
      id: keyRow.merchant_id,
      mode: keyRow.mode,
      keyId: keyRow.id,
      publicKey: keyRow.public_key,
      secretKeyHash: keyRow.secret_key_hash,
      status: keyRow.merchant_status,
    };
    next();
  }

  function createSessionForUser(profileId: string, role: 'SUPER_ADMIN' | 'MERCHANT' | 'CUSTOMER', req: Request) {
    const jti = generateId('ses');
    const expSec = Math.floor(Date.now() / 1000) + 60 * 60 * 4; // 4 hour expiration
    const now = new Date().toISOString();
    const expiresAt = new Date(expSec * 1000).toISOString();

    db.prepare(
      `INSERT INTO user_sessions (jti, profile_id, expires_at, ip_address, user_agent, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(jti, profileId, expiresAt, req.ip ?? null, String(req.headers['user-agent'] ?? '').slice(0, 200), now);

    const token = signSessionToken({ sub: profileId, jti, role, exp: expSec });
    return { token, expiresAt };
  }

  // ============================================================================
  // Health & Auth Routes
  // ============================================================================
  app.get('/api/internal/health', (_req, res) => {
    res.json({ status: 'ok', service: 'PAYNEX' });
  });

  app.get('/api/internal/auth/status', (_req, res) => {
    const adminRow = db
      .prepare(`SELECT id, email, mfa_enabled FROM profiles WHERE role = 'SUPER_ADMIN' LIMIT 1`)
      .get() as { id: string; email: string; mfa_enabled: number } | undefined;
    const envAdminConfigured = Boolean(process.env.PAYNEX_ADMIN_PASSCODE && process.env.PAYNEX_ADMIN_PASSCODE.length > 0);
    const providerConfigured = Boolean(
      process.env.PAYMENT_PROVIDER_KEY_ID && process.env.PAYMENT_PROVIDER_KEY_SECRET
    );
    res.json({
      adminSetupRequired: !adminRow && !envAdminConfigured,
      adminEmailHint: adminRow ? null : process.env.PAYNEX_ADMIN_EMAIL ?? null,
      providerConfigured,
    });
  });

  const setupAdminSchema = z.object({
    fullName: z.string().trim().min(2).max(120),
    email: z.string().trim().email().max(180),
    password: z.string().min(10).max(128),
  });

  // One-time first-run Super Admin claim route (locks permanently once claimed or env secret exists)
  app.post('/api/internal/auth/setup-admin', authRateLimit, (req, res) => {
    const envPasscode = process.env.PAYNEX_ADMIN_PASSCODE;
    if (envPasscode && envPasscode.length > 0) {
      res.status(409).json({ error: 'Super Admin is already configured via environment secret.' });
      return;
    }
    const existingAdmin = db.prepare(`SELECT id FROM profiles WHERE role = 'SUPER_ADMIN' LIMIT 1`).get();
    if (existingAdmin) {
      res.status(409).json({ error: 'Super Admin account has already been initialized.' });
      return;
    }
    const parsed = setupAdminSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please provide a valid name, email, and strong password.' });
      return;
    }
    const strength = validatePasswordStrength(parsed.data.password);
    if (!strength.ok) {
      res.status(400).json({ error: strength.reason });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const existingEmail = db.prepare(`SELECT id FROM profiles WHERE email = ?`).get(email);
    if (existingEmail) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const id = generateId('adm');
    const now = new Date().toISOString();
    const pwHash = hashPassword(parsed.data.password);
    db.prepare(
      `INSERT INTO profiles (id, email, full_name, password_hash, role, mfa_enabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'SUPER_ADMIN', 0, ?, ?)`
    ).run(id, email, parsed.data.fullName, pwHash, now, now);

    const session = createSessionForUser(id, 'SUPER_ADMIN', req);
    logAuditEvent(db, {
      actorProfileId: id,
      actorRole: 'SUPER_ADMIN',
      action: 'ADMIN_INITIALIZED',
      entityType: 'profile',
      entityId: id,
      summary: `Initial Super Admin account claimed by ${email}.`,
    });
    logSecurityEvent(db, {
      profileId: id,
      email,
      eventType: 'LOGIN_SUCCESS',
      severity: 'INFO',
      ipAddress: req.ip,
      details: { initialSetup: true },
    });

    res.status(201).json({
      token: session.token,
      expiresAt: session.expiresAt,
      user: {
        id,
        email,
        fullName: parsed.data.fullName,
        role: 'SUPER_ADMIN',
        mfaEnabled: false,
        merchantId: null,
      },
    });
  });

  const loginSchema = z.object({
    email: z.string().trim().email(),
    password: z.string().min(1).max(128),
    mfaCode: z.string().trim().optional(),
  });

  app.post('/api/internal/auth/login', authRateLimit, (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please enter a valid email and password.' });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const envAdminPasscode = process.env.PAYNEX_ADMIN_PASSCODE;
    const envAdminEmail = (process.env.PAYNEX_ADMIN_EMAIL || 'admin@paynex.local').toLowerCase();

    // Environment-configured admin passcode always overrides fallback hash
    if (envAdminPasscode && envAdminPasscode.length > 0 && email === envAdminEmail) {
      if (!constantTimeEqual(parsed.data.password, envAdminPasscode)) {
        logSecurityEvent(db, {
          email,
          eventType: 'LOGIN_FAILED',
          severity: 'HIGH',
          ipAddress: req.ip,
          details: { target: 'env_admin' },
        });
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }
      let adminRow = db.prepare(`SELECT id, full_name, mfa_enabled, mfa_secret FROM profiles WHERE email = ?`).get(email) as
        | { id: string; full_name: string; mfa_enabled: number; mfa_secret: string | null }
        | undefined;
      if (!adminRow) {
        const id = generateId('adm');
        const now = new Date().toISOString();
        db.prepare(
          `INSERT INTO profiles (id, email, full_name, password_hash, role, mfa_enabled, created_at, updated_at)
           VALUES (?, ?, 'PAYNEX Super Admin', ?, 'SUPER_ADMIN', 0, ?, ?)`
        ).run(id, email, hashPassword(crypto.randomBytes(24).toString('hex')), now, now);
        adminRow = { id, full_name: 'PAYNEX Super Admin', mfa_enabled: 0, mfa_secret: null };
      }
      if (adminRow.mfa_enabled && adminRow.mfa_secret) {
        if (!parsed.data.mfaCode || !verifyTotpCode(adminRow.mfa_secret, parsed.data.mfaCode)) {
          res.status(401).json({ error: 'Valid 6-digit authenticator code required.', mfaRequired: true });
          return;
        }
      }
      const session = createSessionForUser(adminRow.id, 'SUPER_ADMIN', req);
      res.json({
        token: session.token,
        expiresAt: session.expiresAt,
        user: {
          id: adminRow.id,
          email,
          fullName: adminRow.full_name,
          role: 'SUPER_ADMIN',
          mfaEnabled: Boolean(adminRow.mfa_enabled),
          merchantId: null,
        },
      });
      return;
    }

    const user = db
      .prepare(
        `SELECT id, email, full_name, password_hash, role, mfa_enabled, mfa_secret, failed_login_attempts, locked_until
         FROM profiles WHERE email = ?`
      )
      .get(email) as
      | {
          id: string;
          email: string;
          full_name: string;
          password_hash: string;
          role: 'SUPER_ADMIN' | 'MERCHANT' | 'CUSTOMER';
          mfa_enabled: number;
          mfa_secret: string | null;
          failed_login_attempts: number;
          locked_until: string | null;
        }
      | undefined;

    if (!user) {
      logSecurityEvent(db, {
        email,
        eventType: 'LOGIN_FAILED',
        severity: 'WARN',
        ipAddress: req.ip,
        details: { reason: 'Unknown account' },
      });
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
      res.status(423).json({ error: 'Account temporarily locked due to repeated failed attempts.' });
      return;
    }

    if (!verifyPassword(parsed.data.password, user.password_hash)) {
      const maxAttempts = getSettingNumber(db, 'max_login_attempts', 5);
      const lockoutMin = getSettingNumber(db, 'lockout_minutes', 15);
      const attempts = user.failed_login_attempts + 1;
      const shouldLock = attempts >= maxAttempts;
      const lockedUntil = shouldLock ? new Date(Date.now() + lockoutMin * 60_000).toISOString() : null;

      db.prepare(`UPDATE profiles SET failed_login_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?`).run(
        attempts,
        lockedUntil,
        new Date().toISOString(),
        user.id
      );

      logSecurityEvent(db, {
        profileId: user.id,
        email,
        eventType: shouldLock ? 'ACCOUNT_LOCKED' : 'LOGIN_FAILED',
        severity: shouldLock ? 'HIGH' : 'WARN',
        ipAddress: req.ip,
        details: { attempts },
      });

      res.status(shouldLock ? 423 : 401).json({
        error: shouldLock
          ? `Account locked for ${lockoutMin} minutes after too many failed attempts.`
          : 'Invalid email or password.',
      });
      return;
    }

    if (user.mfa_enabled && user.mfa_secret) {
      if (!parsed.data.mfaCode) {
        res.status(401).json({ error: 'Authenticator verification code required.', mfaRequired: true });
        return;
      }
      if (!verifyTotpCode(user.mfa_secret, parsed.data.mfaCode)) {
        logSecurityEvent(db, {
          profileId: user.id,
          email,
          eventType: 'MFA_FAILED',
          severity: 'HIGH',
          ipAddress: req.ip,
        });
        res.status(401).json({ error: 'Invalid authenticator code.', mfaRequired: true });
        return;
      }
      logSecurityEvent(db, {
        profileId: user.id,
        email,
        eventType: 'MFA_VERIFIED',
        severity: 'INFO',
        ipAddress: req.ip,
      });
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE profiles SET failed_login_attempts = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?`
    ).run(now, now, user.id);

    const merchant = db
      .prepare(`SELECT id FROM merchants WHERE owner_profile_id = ?`)
      .get(user.id) as { id: string } | undefined;

    const session = createSessionForUser(user.id, user.role, req);
    logSecurityEvent(db, {
      profileId: user.id,
      email,
      eventType: 'LOGIN_SUCCESS',
      severity: 'INFO',
      ipAddress: req.ip,
    });

    res.json({
      token: session.token,
      expiresAt: session.expiresAt,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name,
        role: user.role,
        mfaEnabled: Boolean(user.mfa_enabled),
        merchantId: merchant?.id ?? null,
      },
    });
  });

  app.get('/api/internal/auth/me', requireSession, (req: AuthedRequest, res) => {
    const profile = db
      .prepare(`SELECT mfa_enabled FROM profiles WHERE id = ?`)
      .get(req.auth!.profileId) as { mfa_enabled: number } | undefined;
    res.json({
      user: {
        id: req.auth!.profileId,
        email: req.auth!.email,
        fullName: req.auth!.fullName,
        role: req.auth!.role,
        mfaEnabled: Boolean(profile?.mfa_enabled),
        merchantId: req.auth!.merchantId,
      },
    });
  });

  app.post('/api/internal/auth/logout', requireSession, (req: AuthedRequest, res) => {
    db.prepare(`UPDATE user_sessions SET revoked_at = ? WHERE jti = ?`).run(new Date().toISOString(), req.auth!.jti);
    res.json({ ok: true });
  });

  app.post('/api/internal/auth/logout-all', requireSession, (req: AuthedRequest, res) => {
    db.prepare(`UPDATE user_sessions SET revoked_at = ? WHERE profile_id = ? AND revoked_at IS NULL`).run(
      new Date().toISOString(),
      req.auth!.profileId
    );
    logSecurityEvent(db, {
      profileId: req.auth!.profileId,
      email: req.auth!.email,
      eventType: 'LOGOUT_ALL',
      severity: 'INFO',
      ipAddress: req.ip,
    });
    res.json({ ok: true });
  });

  // Authenticator MFA Enrollment (TOTP RFC 6238)
  app.post('/api/internal/auth/mfa/enroll', requireSession, async (req: AuthedRequest, res) => {
    const secret = generateTotpSecret();
    const otpauthUri = buildTotpUri(secret, req.auth!.email, 'PAYNEX');
    db.prepare(`UPDATE profiles SET mfa_secret = ?, updated_at = ? WHERE id = ?`).run(
      secret,
      new Date().toISOString(),
      req.auth!.profileId
    );
    const qrDataUrl = await QRCode.toDataURL(otpauthUri, { width: 220, margin: 1 });
    res.json({ secret, otpauthUri, qrDataUrl });
  });

  app.post('/api/internal/auth/mfa/verify', requireSession, (req: AuthedRequest, res) => {
    const code = String(req.body?.code ?? '').trim();
    const row = db
      .prepare(`SELECT mfa_secret FROM profiles WHERE id = ?`)
      .get(req.auth!.profileId) as { mfa_secret: string | null } | undefined;
    if (!row?.mfa_secret) {
      res.status(400).json({ error: 'Enroll authenticator secret first.' });
      return;
    }
    if (!verifyTotpCode(row.mfa_secret, code)) {
      res.status(400).json({ error: 'Verification code did not match.' });
      return;
    }
    db.prepare(`UPDATE profiles SET mfa_enabled = 1, updated_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      req.auth!.profileId
    );
    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: req.auth!.role,
      action: 'MFA_ENABLED',
      entityType: 'profile',
      entityId: req.auth!.profileId,
      summary: `Authenticator MFA enabled for ${req.auth!.email}.`,
    });
    res.json({ ok: true, mfaEnabled: true });
  });

  // ============================================================================
  // Public Merchant Registration (Universal API endpoint + UI form)
  // ============================================================================
  const merchantRegisterSchema = z.object({
    businessName: z.string().trim().min(2).max(140),
    ownerName: z.string().trim().min(2).max(120),
    email: z.string().trim().email().max(180),
    phoneNumber: z.string().trim().min(8).max(20),
    websiteUrl: z.string().trim().url().max(260),
    businessCategory: z.string().trim().min(2).max(80),
    businessAddress: z.string().trim().min(8).max(320),
    password: z.string().min(10).max(128),
  });

  app.post('/api/v1/merchant/register', publicApiRateLimit, (req, res) => {
    const parsed = merchantRegisterSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Please complete all required merchant fields with valid values.' });
      return;
    }
    const strength = validatePasswordStrength(parsed.data.password);
    if (!strength.ok) {
      res.status(400).json({ error: strength.reason });
      return;
    }

    const urlCheck = validateHttpsDestinationUrl(parsed.data.websiteUrl);
    if (!urlCheck.ok || !urlCheck.normalizedUrl) {
      res.status(400).json({ error: `Website URL rejected: ${urlCheck.reason}` });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const dupEmail = db.prepare(`SELECT id FROM profiles WHERE email = ?`).get(email);
    const dupMerchant = db
      .prepare(`SELECT id FROM merchants WHERE email = ? OR primary_website_url = ?`)
      .get(email, urlCheck.normalizedUrl);

    if (dupEmail || dupMerchant) {
      logSecurityEvent(db, {
        email,
        eventType: 'DUPLICATE_REGISTRATION_BLOCKED',
        severity: 'WARN',
        ipAddress: req.ip,
        details: { website: urlCheck.normalizedUrl },
      });
      res.status(409).json({ error: 'A merchant or account with this email or website already exists.' });
      return;
    }

    const now = new Date().toISOString();
    const profileId = generateId('usr');
    const merchantId = generateId('mch');
    const merchantCode = generateMerchantCode();
    const pwHash = hashPassword(parsed.data.password);
    const testKeys = generateApiKeyPair('TEST');

    // Enforce MERCHANT role server-side (ignore any client-supplied role field)
    db.prepare(
      `INSERT INTO profiles (id, email, full_name, password_hash, role, mfa_enabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'MERCHANT', 0, ?, ?)`
    ).run(profileId, email, parsed.data.ownerName, pwHash, now, now);

    db.prepare(
      `INSERT INTO merchants (
        id, owner_profile_id, merchant_code, business_name, owner_name, email, phone_number,
        primary_website_url, business_category, business_address, status, kyc_verified,
        provider_onboarding_complete, live_mode_requested, live_mode_enabled, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, 0, 0, 0, ?, ?)`
    ).run(
      merchantId,
      profileId,
      merchantCode,
      parsed.data.businessName,
      parsed.data.ownerName,
      email,
      parsed.data.phoneNumber,
      urlCheck.normalizedUrl,
      parsed.data.businessCategory,
      parsed.data.businessAddress,
      now,
      now
    );

    db.prepare(
      `INSERT INTO merchant_websites (id, merchant_id, domain_url, display_name, status, verification_token_hash, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'PENDING', ?, ?, ?)`
    ).run(
      generateId('web'),
      merchantId,
      urlCheck.normalizedUrl,
      parsed.data.businessName,
      sha256Hex(crypto.randomBytes(16).toString('hex')),
      now,
      now
    );

    db.prepare(
      `INSERT INTO merchant_api_keys (id, merchant_id, mode, public_key, secret_key_hash, secret_key_prefix, label, status, created_at)
       VALUES (?, ?, 'TEST', ?, ?, ?, 'Initial Test Key', 'ACTIVE', ?)`
    ).run(generateId('key'), merchantId, testKeys.publicKey, testKeys.secretHash, testKeys.secretPrefix, now);

    logAuditEvent(db, {
      actorProfileId: profileId,
      actorRole: 'MERCHANT',
      action: 'MERCHANT_REGISTERED',
      entityType: 'merchant',
      entityId: merchantId,
      summary: `Merchant "${parsed.data.businessName}" registered with PENDING status.`,
    });

    res.status(201).json({
      merchantId,
      merchantCode,
      status: 'PENDING',
      message: 'Registration submitted and pending Super Admin approval.',
      initialTestCredentials: {
        mode: 'TEST',
        publicKey: testKeys.publicKey,
        secretKeyOnce: testKeys.secretKey,
      },
    });
  });

  // ============================================================================
  // Universal REST API (/api/v1/*) — Signed API Key + Idempotency + Replay Guard
  // ============================================================================
  const createOrderSchema = z.object({
    amountInr: z.number().positive().max(1_000_000),
    customerName: z.string().trim().min(1).max(120),
    customerEmail: z.string().trim().email().max(180),
    customerPhone: z.string().trim().max(24).optional(),
    description: z.string().trim().max(240).optional(),
    callbackUrl: z.string().trim().url().optional(),
    collectionScope: z.enum(['PAYNEX_OWN_BUSINESS', 'MERCHANT_PROVIDER']).optional(),
  });

  app.post('/api/v1/payment/create', publicApiRateLimit, requireMerchantApiKey, (req: AuthedRequest, res) => {
    const idempotencyKey = String(req.headers['idempotency-key'] ?? '').trim();
    if (idempotencyKey.length < 8 || idempotencyKey.length > 128) {
      res.status(400).json({ error: 'Idempotency-Key header (8–128 chars) is required.' });
      return;
    }

    const requestHash = sha256Hex(req.rawBody ?? '');
    const cached = db
      .prepare(
        `SELECT request_hash, response_status, response_body FROM idempotency_keys
         WHERE merchant_id = ? AND idempotency_key = ?`
      )
      .get(req.apiMerchant!.id, idempotencyKey) as
      | { request_hash: string; response_status: number; response_body: string }
      | undefined;

    if (cached) {
      if (cached.request_hash !== requestHash) {
        res.status(409).json({ error: 'Idempotency key already used with different request payload.' });
        return;
      }
      res.status(cached.response_status).json(JSON.parse(cached.response_body));
      return;
    }

    const parsed = createOrderSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid payment order payload.' });
      return;
    }

    if (parsed.data.callbackUrl) {
      const cbCheck = validateHttpsDestinationUrl(parsed.data.callbackUrl);
      if (!cbCheck.ok) {
        res.status(400).json({ error: `Callback URL rejected: ${cbCheck.reason}` });
        return;
      }
    }

    const now = new Date();
    const expiryMin = getSettingNumber(db, 'order_expiry_minutes', 15);
    const expiresAt = new Date(now.getTime() + expiryMin * 60_000).toISOString();
    const orderId = generateId('ord');
    const orderRef = generateOrderRef();
    const paymentReference = generatePaymentReference();

    // Independent merchants never use central pooled collection via public API
    const scope = 'MERCHANT_PROVIDER';
    db.prepare(
      `INSERT INTO payment_orders (
        id, order_ref, merchant_id, mode, collection_scope, amount_inr, currency,
        customer_name, customer_email, customer_phone, description, callback_url,
        payment_reference, status, expires_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'INR', ?, ?, ?, ?, ?, ?, 'CREATED', ?, ?, ?)`
    ).run(
      orderId,
      orderRef,
      req.apiMerchant!.id,
      req.apiMerchant!.mode,
      scope,
      Number(parsed.data.amountInr.toFixed(2)),
      parsed.data.customerName,
      parsed.data.customerEmail,
      parsed.data.customerPhone ?? null,
      parsed.data.description ?? null,
      parsed.data.callbackUrl ?? null,
      paymentReference,
      expiresAt,
      now.toISOString(),
      now.toISOString()
    );

    const responseBody = {
      orderId,
      orderRef,
      paymentReference,
      amountInr: Number(parsed.data.amountInr.toFixed(2)),
      currency: 'INR',
      mode: req.apiMerchant!.mode,
      status: 'CREATED',
      expiresAt,
      checkoutPath: `/checkout/${orderRef}`,
    };

    db.prepare(
      `INSERT INTO idempotency_keys (id, merchant_id, idempotency_key, request_path, request_hash, response_status, response_body, expires_at, created_at)
       VALUES (?, ?, ?, '/api/v1/payment/create', ?, 201, ?, ?, ?)`
    ).run(
      generateId('idem'),
      req.apiMerchant!.id,
      idempotencyKey,
      requestHash,
      JSON.stringify(responseBody),
      new Date(now.getTime() + 24 * 60 * 60_000).toISOString(),
      now.toISOString()
    );

    res.status(201).json(responseBody);
  });

  app.get('/api/v1/payment/status', publicApiRateLimit, requireMerchantApiKey, (req: AuthedRequest, res) => {
    expireStaleOrders(db);
    const orderRef = String(req.query.orderRef ?? '').trim();
    if (!orderRef) {
      res.status(400).json({ error: 'orderRef query parameter is required.' });
      return;
    }
    const order = db
      .prepare(
        `SELECT order_ref, amount_inr, currency, mode, status, payment_reference, expires_at, verified_at
         FROM payment_orders WHERE order_ref = ? AND merchant_id = ?`
      )
      .get(orderRef, req.apiMerchant!.id);

    if (!order) {
      res.status(404).json({ error: 'Order not found for this merchant.' });
      return;
    }
    res.json({ order });
  });

  app.post('/api/v1/payment/verify', publicApiRateLimit, requireMerchantApiKey, (req: AuthedRequest, res) => {
    const providerConfigured = Boolean(
      process.env.PAYMENT_PROVIDER_KEY_ID && process.env.PAYMENT_PROVIDER_KEY_SECRET
    );
    if (!providerConfigured) {
      res.status(503).json({
        verified: false,
        status: 'AUTOMATIC_VERIFICATION_DISABLED',
        error:
          'No authorized payment provider credentials are configured. Automatic verification is disabled; payments must be verified manually against actual bank statements by Super Admin.',
      });
      return;
    }
    res.status(501).json({
      verified: false,
      error: 'Provider-specific server-side reconciliation adapter must be bound to your licensed provider credentials.',
    });
  });

  app.post('/api/v1/payment/cancel', publicApiRateLimit, requireMerchantApiKey, (req: AuthedRequest, res) => {
    const orderRef = String(req.body?.orderRef ?? '').trim();
    if (!orderRef) {
      res.status(400).json({ error: 'orderRef is required.' });
      return;
    }
    const order = db
      .prepare(`SELECT id, status FROM payment_orders WHERE order_ref = ? AND merchant_id = ?`)
      .get(orderRef, req.apiMerchant!.id) as { id: string; status: string } | undefined;

    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    if (order.status === 'SUCCESSFUL') {
      res.status(409).json({ error: 'Verified successful orders cannot be cancelled; request a refund instead.' });
      return;
    }
    if (order.status === 'CANCELLED') {
      res.json({ orderRef, status: 'CANCELLED' });
      return;
    }

    db.prepare(`UPDATE payment_orders SET status = 'CANCELLED', updated_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      order.id
    );
    enqueueSignedWebhook(db, {
      merchantId: req.apiMerchant!.id,
      eventType: 'payment.cancelled',
      data: { orderRef, status: 'CANCELLED' },
    });
    res.json({ orderRef, status: 'CANCELLED' });
  });

  app.post('/api/v1/webhook/register', publicApiRateLimit, requireMerchantApiKey, (req: AuthedRequest, res) => {
    const url = String(req.body?.url ?? '').trim();
    const check = validateHttpsDestinationUrl(url);
    if (!check.ok || !check.normalizedUrl) {
      logSecurityEvent(db, {
        email: req.apiMerchant!.publicKey,
        eventType: 'SSRF_BLOCKED',
        severity: 'HIGH',
        ipAddress: req.ip,
        details: { url, reason: check.reason },
      });
      res.status(400).json({ error: check.reason });
      return;
    }

    const allowedEvents = ['payment.pending', 'payment.success', 'payment.failed', 'payment.cancelled', 'refund.completed'];
    const requestedEvents = Array.isArray(req.body?.events)
      ? req.body.events.filter((e: unknown) => typeof e === 'string' && allowedEvents.includes(e))
      : allowedEvents;

    const secret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
    const id = generateId('wh');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO webhook_endpoints (id, merchant_id, url, signing_secret_hash, signing_secret_prefix, subscribed_events, is_active, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(id, req.apiMerchant!.id, check.normalizedUrl, sha256Hex(secret), secret.slice(0, 12), JSON.stringify(requestedEvents), now, now);

    res.status(201).json({
      endpointId: id,
      url: check.normalizedUrl,
      subscribedEvents: requestedEvents,
      signingSecretOnce: secret,
    });
  });

  app.post('/api/v1/refund/request', publicApiRateLimit, requireMerchantApiKey, (req: AuthedRequest, res) => {
    const transactionId = String(req.body?.transactionId ?? '').trim();
    const amountInr = Number(req.body?.amountInr);
    const reason = String(req.body?.reason ?? '').trim();
    if (!transactionId || !Number.isFinite(amountInr) || amountInr <= 0 || reason.length < 5) {
      res.status(400).json({ error: 'Valid transactionId, positive amountInr, and reason are required.' });
      return;
    }

    const tx = db
      .prepare(
        `SELECT id, order_id, status, verified_amount_inr FROM payment_transactions
         WHERE id = ? AND merchant_id = ?`
      )
      .get(transactionId, req.apiMerchant!.id) as
      | { id: string; order_id: string; status: string; verified_amount_inr: number | null }
      | undefined;

    if (!tx || tx.status !== 'SUCCESSFUL' || !tx.verified_amount_inr) {
      res.status(400).json({ error: 'Refunds are only allowed for verified SUCCESSFUL transactions.' });
      return;
    }

    const existingRows = db
      .prepare(`SELECT amount_inr, status FROM refund_requests WHERE transaction_id = ?`)
      .all(tx.id) as Array<{ amount_inr: number; status: string }>;
    const existingSum = existingRows
      .filter((r) => VALID_REFUND_TOTAL_STATUSES.has(r.status))
      .reduce((acc, r) => acc + r.amount_inr, 0);

    if (existingSum + amountInr > tx.verified_amount_inr + 0.001) {
      res.status(400).json({
        error: `Refund exceeds remaining refundable balance (INR ${(tx.verified_amount_inr - existingSum).toFixed(2)}).`,
      });
      return;
    }

    const owner = db
      .prepare(`SELECT owner_profile_id FROM merchants WHERE id = ?`)
      .get(req.apiMerchant!.id) as { owner_profile_id: string };

    const id = generateId('ref');
    const refundRef = `RFD${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO refund_requests (id, refund_ref, transaction_id, order_id, merchant_id, requested_by, amount_inr, reason, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'REQUESTED', ?, ?)`
    ).run(id, refundRef, tx.id, tx.order_id, req.apiMerchant!.id, owner.owner_profile_id, Number(amountInr.toFixed(2)), reason, now, now);

    res.status(201).json({ refundId: id, refundRef, status: 'REQUESTED', amountInr: Number(amountInr.toFixed(2)) });
  });

  app.get('/api/v1/merchant/transactions', publicApiRateLimit, requireMerchantApiKey, (req: AuthedRequest, res) => {
    const requestedLimit = Number(req.query.limit ?? 25);
    const safeLimit = Number.isFinite(requestedLimit) ? Math.min(Math.max(Math.floor(requestedLimit), 1), 50) : 25;
    const rows = db
      .prepare(
        `SELECT t.id, o.order_ref, t.mode, t.channel, t.utr_reference, t.submitted_amount_inr, t.verified_amount_inr, t.status, t.reconciled, t.payment_date, t.created_at
         FROM payment_transactions t
         JOIN payment_orders o ON o.id = t.order_id
         WHERE t.merchant_id = ?
         ORDER BY t.created_at DESC
         LIMIT ?`
      )
      .all(req.apiMerchant!.id, safeLimit);
    res.json({ transactions: rows, limit: safeLimit });
  });

  // ============================================================================
  // Customer Checkout Endpoints
  // ============================================================================
  app.get('/api/internal/checkout/:orderRef', async (req, res) => {
    expireStaleOrders(db);
    const orderRef = String(req.params.orderRef ?? '').trim();
    const order = db
      .prepare(
        `SELECT o.*, m.business_name AS merchant_name
         FROM payment_orders o
         JOIN merchants m ON m.id = o.merchant_id
         WHERE o.order_ref = ?`
      )
      .get(orderRef) as Record<string, unknown> | undefined;

    if (!order) {
      res.status(404).json({ error: 'Payment order not found.' });
      return;
    }

    const centralConfig = db
      .prepare(
        `SELECT upi_id, display_name, instructions, min_amount_inr, max_amount_inr, qr_image_data_url
         FROM payment_methods WHERE scope = 'PAYNEX_CENTRAL_UPI' AND is_active = 1 LIMIT 1`
      )
      .get() as
      | {
          upi_id: string;
          display_name: string;
          instructions: string;
          min_amount_inr: number;
          max_amount_inr: number;
          qr_image_data_url: string | null;
        }
      | undefined;

    const latestTx = db
      .prepare(
        `SELECT utr_reference, submitted_amount_inr, payment_date, status
         FROM payment_transactions WHERE order_id = ? ORDER BY created_at DESC LIMIT 1`
      )
      .get(String(order.id));

    const isPaynexOwn = order.collection_scope === 'PAYNEX_OWN_BUSINESS';
    let upiUri: string | null = null;
    let qrCodeDataUrl: string | null = null;

    if (centralConfig && (isPaynexOwn || order.mode === 'TEST')) {
      upiUri = buildUpiPaymentUri({
        upiId: centralConfig.upi_id,
        displayName: isPaynexOwn ? centralConfig.display_name : `${String(order.merchant_name)} (Test Mode)`,
        amountInr: Number(order.amount_inr),
        orderRef: String(order.order_ref),
        paymentReference: String(order.payment_reference),
      });
      qrCodeDataUrl = await QRCode.toDataURL(upiUri, {
        width: 240,
        margin: 1,
        color: { dark: '#0A1628', light: '#FFFFFF' },
      });
    }

    res.json({
      order,
      merchantDisplayName: String(order.merchant_name),
      centralUpi: centralConfig
        ? {
            upiId: centralConfig.upi_id,
            displayName: centralConfig.display_name,
            instructions: centralConfig.instructions,
            minAmountInr: centralConfig.min_amount_inr,
            maxAmountInr: centralConfig.max_amount_inr,
            customQrDataUrl: centralConfig.qr_image_data_url,
          }
        : null,
      upiUri,
      qrCodeDataUrl,
      autoVerificationEnabled: Boolean(
        process.env.PAYMENT_PROVIDER_KEY_ID && process.env.PAYMENT_PROVIDER_KEY_SECRET
      ),
      latestTransaction: latestTx ?? null,
    });
  });

  const submitProofSchema = z.object({
    utrReference: z
      .string()
      .trim()
      .regex(/^[A-Za-z0-9]{10,22}$/, 'Enter a valid 10–22 character alphanumeric UTR / transaction reference.'),
    amountInr: z.number().positive().max(1_000_000),
    paymentDate: z.string().trim().min(4).max(40),
    screenshotDataUrl: z.string().optional().nullable(),
  });

  app.post('/api/internal/checkout/:orderRef/submit-proof', authRateLimit, (req, res) => {
    expireStaleOrders(db);
    const orderRef = String(req.params.orderRef ?? '').trim();
    const order = db
      .prepare(`SELECT id, merchant_id, mode, amount_inr, status FROM payment_orders WHERE order_ref = ?`)
      .get(orderRef) as
      | { id: string; merchant_id: string; mode: 'TEST' | 'LIVE'; amount_inr: number; status: string }
      | undefined;

    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    if (order.status === 'EXPIRED' || order.status === 'CANCELLED') {
      res.status(409).json({ error: `This order is ${order.status.toLowerCase()} and cannot accept payment proof.` });
      return;
    }
    if (order.status === 'SUCCESSFUL') {
      res.status(409).json({ error: 'This order has already been verified as successful.' });
      return;
    }

    const parsed = submitProofSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid transaction reference details.' });
      return;
    }

    const utr = parsed.data.utrReference.toUpperCase();
    const dupUtr = db.prepare(`SELECT id FROM payment_transactions WHERE utr_reference = ?`).get(utr);
    if (dupUtr) {
      logSecurityEvent(db, {
        email: 'customer-checkout',
        eventType: 'DUPLICATE_UTR_BLOCKED',
        severity: 'WARN',
        ipAddress: req.ip,
        details: { orderRef, utr },
      });
      res.status(409).json({ error: 'This UTR / transaction reference has already been submitted for another order.' });
      return;
    }

    let screenshotMime: string | null = null;
    let screenshotData: string | null = null;
    if (parsed.data.screenshotDataUrl) {
      const check = validateScreenshotDataUrl(parsed.data.screenshotDataUrl);
      if (!check.ok) {
        res.status(400).json({ error: check.reason });
        return;
      }
      screenshotMime = check.mime ?? null;
      screenshotData = parsed.data.screenshotDataUrl;
    }

    const txId = generateId('tx');
    const now = new Date().toISOString();

    // Status ALWAYS remains PENDING until bank statement verification by Super Admin
    db.prepare(
      `INSERT INTO payment_transactions (
        id, order_id, merchant_id, mode, channel, utr_reference, submitted_amount_inr,
        payment_date, screenshot_data_url, screenshot_mime, status, reconciled, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'MANUAL_UPI', ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?)`
    ).run(
      txId,
      order.id,
      order.merchant_id,
      order.mode,
      utr,
      Number(parsed.data.amountInr.toFixed(2)),
      parsed.data.paymentDate,
      screenshotData,
      screenshotMime,
      now,
      now
    );

    db.prepare(`UPDATE payment_orders SET status = 'PENDING_VERIFICATION', updated_at = ? WHERE id = ?`).run(
      now,
      order.id
    );

    enqueueSignedWebhook(db, {
      merchantId: order.merchant_id,
      eventType: 'payment.pending',
      data: {
        orderRef,
        transactionId: txId,
        utrReference: utr,
        submittedAmountInr: Number(parsed.data.amountInr.toFixed(2)),
        status: 'PENDING',
      },
    });

    res.status(201).json({
      transactionId: txId,
      status: 'PENDING',
      message: 'Payment reference recorded. Status will remain Pending until verified against the actual bank statement.',
    });
  });

  // ============================================================================
  // Super Admin Protected Routes
  // ============================================================================
  app.get('/api/internal/admin/overview', requireAdmin, (_req, res) => {
    expireStaleOrders(db);
    const totalMerchants = (db.prepare(`SELECT COUNT(*) AS c FROM merchants`).get() as { c: number }).c;
    const pendingMerchants = (
      db.prepare(`SELECT COUNT(*) AS c FROM merchants WHERE status = 'PENDING'`).get() as { c: number }
    ).c;
    const activeMerchants = (
      db.prepare(`SELECT COUNT(*) AS c FROM merchants WHERE status = 'APPROVED'`).get() as { c: number }
    ).c;
    const totalOrders = (db.prepare(`SELECT COUNT(*) AS c FROM payment_orders`).get() as { c: number }).c;
    const successfulTransactions = (
      db.prepare(`SELECT COUNT(*) AS c FROM payment_transactions WHERE status = 'SUCCESSFUL'`).get() as { c: number }
    ).c;
    const pendingTransactions = (
      db.prepare(`SELECT COUNT(*) AS c FROM payment_transactions WHERE status = 'PENDING'`).get() as { c: number }
    ).c;
    const failedTransactions = (
      db.prepare(`SELECT COUNT(*) AS c FROM payment_transactions WHERE status = 'FAILED'`).get() as { c: number }
    ).c;
    const verifiedCollectionInr = (
      db
        .prepare(`SELECT COALESCE(SUM(verified_amount_inr), 0) AS s FROM payment_transactions WHERE status = 'SUCCESSFUL'`)
        .get() as { s: number }
    ).s;

    // 7-day rolling series built strictly from persisted orders/transactions
    const dailySeries: Array<{ date: string; verifiedInr: number; pendingCount: number; orderCount: number }> = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const dayKey = d.toISOString().slice(0, 10);
      const verifiedInr = (
        db
          .prepare(
            `SELECT COALESCE(SUM(verified_amount_inr), 0) AS s FROM payment_transactions
             WHERE status = 'SUCCESSFUL' AND substr(created_at, 1, 10) = ?`
          )
          .get(dayKey) as { s: number }
      ).s;
      const pendingCount = (
        db
          .prepare(
            `SELECT COUNT(*) AS c FROM payment_transactions
             WHERE status = 'PENDING' AND substr(created_at, 1, 10) = ?`
          )
          .get(dayKey) as { c: number }
      ).c;
      const orderCount = (
        db
          .prepare(`SELECT COUNT(*) AS c FROM payment_orders WHERE substr(created_at, 1, 10) = ?`)
          .get(dayKey) as { c: number }
      ).c;
      dailySeries.push({ date: dayKey.slice(5), verifiedInr, pendingCount, orderCount });
    }

    res.json({
      totalMerchants,
      pendingMerchants,
      activeMerchants,
      totalOrders,
      successfulTransactions,
      pendingTransactions,
      failedTransactions,
      verifiedCollectionInr,
      dailySeries,
    });
  });

  app.get('/api/internal/admin/merchants', requireAdmin, (_req, res) => {
    const merchants = db.prepare(`SELECT * FROM merchants ORDER BY created_at DESC`).all();
    res.json({ merchants });
  });

  app.post('/api/internal/admin/merchants/:id/action', requireAdmin, (req: AuthedRequest, res) => {
    const merchantId = String(req.params.id);
    const action = String(req.body?.action ?? '');
    const reason = String(req.body?.reason ?? '').trim().slice(0, 280);
    const merchant = db.prepare(`SELECT * FROM merchants WHERE id = ?`).get(merchantId) as Record<string, unknown> | undefined;
    if (!merchant) {
      res.status(404).json({ error: 'Merchant not found.' });
      return;
    }

    const now = new Date().toISOString();
    if (action === 'APPROVE') {
      db.prepare(
        `UPDATE merchants SET status = 'APPROVED', approved_by = ?, approved_at = ?, rejection_reason = NULL, suspension_reason = NULL, updated_at = ? WHERE id = ?`
      ).run(req.auth!.profileId, now, now, merchantId);
    } else if (action === 'REJECT') {
      db.prepare(`UPDATE merchants SET status = 'REJECTED', rejection_reason = ?, live_mode_enabled = 0, updated_at = ? WHERE id = ?`).run(
        reason || 'Rejected during compliance review.',
        now,
        merchantId
      );
    } else if (action === 'SUSPEND') {
      db.prepare(`UPDATE merchants SET status = 'SUSPENDED', suspension_reason = ?, live_mode_enabled = 0, updated_at = ? WHERE id = ?`).run(
        reason || 'Suspended by Super Admin.',
        now,
        merchantId
      );
    } else if (action === 'VERIFY_KYC') {
      db.prepare(`UPDATE merchants SET kyc_verified = 1, updated_at = ? WHERE id = ?`).run(now, merchantId);
    } else if (action === 'COMPLETE_PROVIDER_ONBOARDING') {
      db.prepare(`UPDATE merchants SET provider_onboarding_complete = 1, updated_at = ? WHERE id = ?`).run(now, merchantId);
    } else if (action === 'ENABLE_LIVE_MODE') {
      if (merchant.status !== 'APPROVED' || !merchant.kyc_verified || !merchant.provider_onboarding_complete) {
        res.status(400).json({
          error: 'Live Mode requires merchant approval, verified KYC, and authorized provider onboarding.',
        });
        return;
      }
      db.prepare(`UPDATE merchants SET live_mode_enabled = 1, updated_at = ? WHERE id = ?`).run(now, merchantId);
      const livePair = generateApiKeyPair('LIVE');
      db.prepare(
        `INSERT INTO merchant_api_keys (id, merchant_id, mode, public_key, secret_key_hash, secret_key_prefix, label, status, created_at)
         VALUES (?, ?, 'LIVE', ?, ?, ?, 'Live Mode Key', 'ACTIVE', ?)`
      ).run(generateId('key'), merchantId, livePair.publicKey, livePair.secretHash, livePair.secretPrefix, now);
      logAuditEvent(db, {
        actorProfileId: req.auth!.profileId,
        actorRole: 'SUPER_ADMIN',
        action: 'MERCHANT_LIVE_ENABLED',
        entityType: 'merchant',
        entityId: merchantId,
        summary: `Enabled Live Mode for merchant ${String(merchant.business_name)}.`,
      });
      res.json({ ok: true, liveKeyOnce: { publicKey: livePair.publicKey, secretKey: livePair.secretKey } });
      return;
    } else if (action === 'DISABLE_LIVE_MODE') {
      db.prepare(`UPDATE merchants SET live_mode_enabled = 0, updated_at = ? WHERE id = ?`).run(now, merchantId);
    } else {
      res.status(400).json({ error: 'Unsupported merchant action.' });
      return;
    }

    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'SUPER_ADMIN',
      action: `MERCHANT_${action}`,
      entityType: 'merchant',
      entityId: merchantId,
      summary: `Executed ${action} on merchant ${String(merchant.business_name)}.`,
      metadata: { reason },
    });

    res.json({ ok: true });
  });

  app.get('/api/internal/admin/orders', requireAdmin, (_req, res) => {
    expireStaleOrders(db);
    const orders = db
      .prepare(
        `SELECT o.*, m.business_name AS merchant_name
         FROM payment_orders o
         JOIN merchants m ON m.id = o.merchant_id
         ORDER BY o.created_at DESC
         LIMIT 500`
      )
      .all();
    res.json({ orders });
  });

  app.get('/api/internal/admin/transactions', requireAdmin, (_req, res) => {
    const transactions = db
      .prepare(
        `SELECT t.id, t.order_id, o.order_ref, o.amount_inr AS order_amount_inr, o.customer_name,
                t.merchant_id, m.business_name AS merchant_name, t.mode, t.channel, t.utr_reference,
                t.provider_transaction_id, t.submitted_amount_inr, t.verified_amount_inr,
                t.payment_date, CASE WHEN t.screenshot_data_url IS NOT NULL THEN 1 ELSE 0 END AS has_screenshot,
                t.screenshot_mime, t.status, t.reconciled, t.created_at
         FROM payment_transactions t
         JOIN payment_orders o ON o.id = t.order_id
         JOIN merchants m ON m.id = t.merchant_id
         ORDER BY t.created_at DESC
         LIMIT 500`
      )
      .all();
    res.json({ transactions });
  });

  app.get('/api/internal/admin/transactions/:id/screenshot', requireAdmin, (req, res) => {
    const row = db
      .prepare(`SELECT screenshot_data_url, screenshot_mime FROM payment_transactions WHERE id = ?`)
      .get(String(req.params.id)) as { screenshot_data_url: string | null; screenshot_mime: string | null } | undefined;
    if (!row?.screenshot_data_url) {
      res.status(404).json({ error: 'No screenshot attached.' });
      return;
    }
    res.json({ dataUrl: row.screenshot_data_url, mime: row.screenshot_mime });
  });

  app.post('/api/internal/admin/verifications/manual', requireAdmin, (req: AuthedRequest, res) => {
    const schema = z.object({
      transactionId: z.string().min(1),
      decision: z.enum(['VERIFIED_MATCH', 'REJECTED_MISMATCH', 'REJECTED_NOT_FOUND', 'REJECTED_DUPLICATE']),
      amountMatched: z.boolean(),
      orderRefMatched: z.boolean(),
      bankStatementRef: z.string().trim().max(120).optional(),
      notes: z.string().trim().max(400).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid manual verification payload.' });
      return;
    }

    const tx = db
      .prepare(
        `SELECT t.*, o.order_ref, o.amount_inr AS order_amount_inr
         FROM payment_transactions t
         JOIN payment_orders o ON o.id = t.order_id
         WHERE t.id = ?`
      )
      .get(parsed.data.transactionId) as Record<string, unknown> | undefined;

    if (!tx) {
      res.status(404).json({ error: 'Transaction not found.' });
      return;
    }
    if (tx.status === 'SUCCESSFUL') {
      res.status(409).json({ error: 'Transaction is already verified as successful.' });
      return;
    }

    const isSuccess = parsed.data.decision === 'VERIFIED_MATCH';
    if (isSuccess) {
      if (!parsed.data.amountMatched || !parsed.data.orderRefMatched || !parsed.data.bankStatementRef) {
        res.status(400).json({
          error: 'Confirm exact amount match, order reference match, and bank statement reference before approving.',
        });
        return;
      }
      if (Math.abs(Number(tx.submitted_amount_inr) - Number(tx.order_amount_inr)) > 0.01) {
        res.status(400).json({ error: 'Submitted amount does not match order amount. Reject as mismatch instead.' });
        return;
      }
    }

    const now = new Date().toISOString();
    const verId = generateId('ver');
    db.prepare(
      `INSERT INTO payment_verifications (
        id, transaction_id, order_id, verification_method, decision, amount_matched,
        order_ref_matched, signature_verified, verified_by, bank_statement_ref, notes, created_at
      ) VALUES (?, ?, ?, 'MANUAL_BANK_CHECK', ?, ?, ?, 0, ?, ?, ?, ?)`
    ).run(
      verId,
      String(tx.id),
      String(tx.order_id),
      parsed.data.decision,
      parsed.data.amountMatched ? 1 : 0,
      parsed.data.orderRefMatched ? 1 : 0,
      req.auth!.profileId,
      parsed.data.bankStatementRef ?? null,
      parsed.data.notes ?? null,
      now
    );

    if (isSuccess) {
      db.prepare(
        `UPDATE payment_transactions SET status = 'SUCCESSFUL', verified_amount_inr = ?, reconciled = 1, updated_at = ? WHERE id = ?`
      ).run(Number(tx.order_amount_inr), now, String(tx.id));
      db.prepare(
        `UPDATE payment_orders SET status = 'SUCCESSFUL', verified_at = ?, updated_at = ? WHERE id = ?`
      ).run(now, now, String(tx.order_id));
      enqueueSignedWebhook(db, {
        merchantId: String(tx.merchant_id),
        eventType: 'payment.success',
        data: {
          orderRef: String(tx.order_ref),
          transactionId: String(tx.id),
          utrReference: tx.utr_reference,
          verifiedAmountInr: Number(tx.order_amount_inr),
          bankStatementRef: parsed.data.bankStatementRef,
        },
      });
    } else {
      db.prepare(`UPDATE payment_transactions SET status = 'FAILED', updated_at = ? WHERE id = ?`).run(
        now,
        String(tx.id)
      );
      db.prepare(`UPDATE payment_orders SET status = 'FAILED', updated_at = ? WHERE id = ?`).run(
        now,
        String(tx.order_id)
      );
      enqueueSignedWebhook(db, {
        merchantId: String(tx.merchant_id),
        eventType: 'payment.failed',
        data: {
          orderRef: String(tx.order_ref),
          transactionId: String(tx.id),
          reason: parsed.data.decision,
        },
      });
    }

    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'SUPER_ADMIN',
      action: isSuccess ? 'MANUAL_PAYMENT_VERIFIED' : 'MANUAL_PAYMENT_REJECTED',
      entityType: 'transaction',
      entityId: String(tx.id),
      summary: `${parsed.data.decision} for order ${String(tx.order_ref)} (UTR ${String(tx.utr_reference ?? 'N/A')}).`,
      metadata: { bankStatementRef: parsed.data.bankStatementRef },
    });

    res.json({ ok: true, verificationId: verId, status: isSuccess ? 'SUCCESSFUL' : 'FAILED' });
  });

  app.get('/api/internal/admin/upi-config', requireAdmin, (_req, res) => {
    const config = db
      .prepare(`SELECT * FROM payment_methods WHERE scope = 'PAYNEX_CENTRAL_UPI' LIMIT 1`)
      .get();
    res.json({ config });
  });

  app.put('/api/internal/admin/upi-config', requireAdmin, (req: AuthedRequest, res) => {
    const schema = z.object({
      upiId: z.string().trim().regex(/^[a-zA-Z0-9._-]{2,256}@[a-zA-Z]{2,64}$/, 'Enter a valid UPI ID (e.g. name@bank).'),
      displayName: z.string().trim().min(2).max(120),
      instructions: z.string().trim().min(10).max(600),
      minAmountInr: z.number().positive(),
      maxAmountInr: z.number().positive(),
      isActive: z.boolean(),
      qrImageDataUrl: z.string().nullable().optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid UPI configuration.' });
      return;
    }
    if (parsed.data.maxAmountInr < parsed.data.minAmountInr) {
      res.status(400).json({ error: 'Maximum amount must be greater than or equal to minimum amount.' });
      return;
    }

    let qrData: string | null | undefined = parsed.data.qrImageDataUrl;
    if (qrData) {
      const check = validateScreenshotDataUrl(qrData);
      if (!check.ok) {
        res.status(400).json({ error: check.reason });
        return;
      }
    }

    const now = new Date().toISOString();
    if (qrData !== undefined) {
      db.prepare(
        `UPDATE payment_methods
         SET upi_id = ?, display_name = ?, instructions = ?, min_amount_inr = ?, max_amount_inr = ?,
             is_active = ?, qr_image_data_url = ?, updated_by = ?, updated_at = ?
         WHERE scope = 'PAYNEX_CENTRAL_UPI'`
      ).run(
        parsed.data.upiId,
        parsed.data.displayName,
        parsed.data.instructions,
        parsed.data.minAmountInr,
        parsed.data.maxAmountInr,
        parsed.data.isActive ? 1 : 0,
        qrData,
        req.auth!.profileId,
        now
      );
    } else {
      db.prepare(
        `UPDATE payment_methods
         SET upi_id = ?, display_name = ?, instructions = ?, min_amount_inr = ?, max_amount_inr = ?,
             is_active = ?, updated_by = ?, updated_at = ?
         WHERE scope = 'PAYNEX_CENTRAL_UPI'`
      ).run(
        parsed.data.upiId,
        parsed.data.displayName,
        parsed.data.instructions,
        parsed.data.minAmountInr,
        parsed.data.maxAmountInr,
        parsed.data.isActive ? 1 : 0,
        req.auth!.profileId,
        now
      );
    }

    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'SUPER_ADMIN',
      action: 'CENTRAL_UPI_UPDATED',
      entityType: 'payment_method',
      entityId: 'pm_central_upi',
      summary: `Updated central PAYNEX UPI configuration (${parsed.data.upiId}).`,
    });
    res.json({ ok: true });
  });

  app.get('/api/internal/admin/providers', requireAdmin, (_req, res) => {
    const providers = db.prepare(`SELECT * FROM payment_providers ORDER BY created_at DESC`).all();
    res.json({
      providers,
      envReady: {
        credentialsConfigured: Boolean(process.env.PAYMENT_PROVIDER_KEY_ID && process.env.PAYMENT_PROVIDER_KEY_SECRET),
        webhookSecretConfigured: Boolean(process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET),
      },
    });
  });

  app.get('/api/internal/admin/api-keys', requireAdmin, (_req, res) => {
    const keys = db
      .prepare(
        `SELECT k.id, k.merchant_id, m.business_name AS merchant_name, k.mode, k.public_key,
                k.secret_key_prefix, k.label, k.status, k.last_used_at, k.rotated_at, k.revoked_at, k.created_at
         FROM merchant_api_keys k
         JOIN merchants m ON m.id = k.merchant_id
         ORDER BY k.created_at DESC`
      )
      .all();
    res.json({ keys });
  });

  app.post('/api/internal/admin/api-keys/:id/revoke', requireAdmin, (req: AuthedRequest, res) => {
    const id = String(req.params.id);
    const now = new Date().toISOString();
    db.prepare(`UPDATE merchant_api_keys SET status = 'REVOKED', revoked_at = ? WHERE id = ?`).run(now, id);
    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'SUPER_ADMIN',
      action: 'API_KEY_REVOKED',
      entityType: 'api_key',
      entityId: id,
      summary: `Revoked API key ${id}.`,
    });
    res.json({ ok: true });
  });

  app.get('/api/internal/admin/webhooks', requireAdmin, (_req, res) => {
    const endpoints = db
      .prepare(
        `SELECT w.id, w.merchant_id, m.business_name AS merchant_name, w.url, w.signing_secret_prefix,
                w.subscribed_events, w.is_active, w.last_delivery_status, w.last_delivery_at, w.created_at
         FROM webhook_endpoints w
         JOIN merchants m ON m.id = w.merchant_id
         ORDER BY w.created_at DESC`
      )
      .all()
      .map((row) => ({
        ...(row as Record<string, unknown>),
        subscribed_events: JSON.parse(String((row as Record<string, unknown>).subscribed_events || '[]')),
      }));
    const events = db
      .prepare(
        `SELECT e.*, w.url AS endpoint_url, m.business_name AS merchant_name
         FROM webhook_events e
         JOIN webhook_endpoints w ON w.id = e.endpoint_id
         JOIN merchants m ON m.id = e.merchant_id
         ORDER BY e.created_at DESC
         LIMIT 150`
      )
      .all();
    res.json({ endpoints, events });
  });

  app.get('/api/internal/admin/refunds', requireAdmin, (_req, res) => {
    const refunds = db
      .prepare(
        `SELECT r.*, o.order_ref, t.utr_reference, t.verified_amount_inr, m.business_name AS merchant_name
         FROM refund_requests r
         JOIN payment_orders o ON o.id = r.order_id
         JOIN payment_transactions t ON t.id = r.transaction_id
         JOIN merchants m ON m.id = r.merchant_id
         ORDER BY r.created_at DESC`
      )
      .all();
    res.json({ refunds });
  });

  app.post('/api/internal/admin/refunds/:id/status', requireAdmin, (req: AuthedRequest, res) => {
    const schema = z.object({
      status: z.enum(['APPROVED', 'REJECTED', 'PROCESSING', 'COMPLETED', 'FAILED']),
      providerRefundRef: z.string().trim().max(120).optional(),
      reviewNotes: z.string().trim().max(400).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid refund status update.' });
      return;
    }

    const refund = db
      .prepare(`SELECT r.*, o.order_ref FROM refund_requests r JOIN payment_orders o ON o.id = r.order_id WHERE r.id = ?`)
      .get(String(req.params.id)) as Record<string, unknown> | undefined;
    if (!refund) {
      res.status(404).json({ error: 'Refund request not found.' });
      return;
    }

    if (parsed.data.status === 'COMPLETED' && !parsed.data.providerRefundRef) {
      res.status(400).json({
        error: 'A confirmed bank or payment provider refund reference is required before marking Completed.',
      });
      return;
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE refund_requests
       SET status = ?, provider_refund_ref = COALESCE(?, provider_refund_ref),
           reviewed_by = ?, review_notes = ?, completed_at = CASE WHEN ? = 'COMPLETED' THEN ? ELSE completed_at END, updated_at = ?
       WHERE id = ?`
    ).run(
      parsed.data.status,
      parsed.data.providerRefundRef ?? null,
      req.auth!.profileId,
      parsed.data.reviewNotes ?? null,
      parsed.data.status,
      now,
      now,
      String(refund.id)
    );

    if (parsed.data.status === 'COMPLETED') {
      enqueueSignedWebhook(db, {
        merchantId: String(refund.merchant_id),
        eventType: 'refund.completed',
        data: {
          refundRef: String(refund.refund_ref),
          orderRef: String(refund.order_ref),
          amountInr: Number(refund.amount_inr),
          providerRefundRef: parsed.data.providerRefundRef,
        },
      });
    }

    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'SUPER_ADMIN',
      action: `REFUND_${parsed.data.status}`,
      entityType: 'refund',
      entityId: String(refund.id),
      summary: `Refund ${String(refund.refund_ref)} updated to ${parsed.data.status}.`,
    });

    res.json({ ok: true });
  });

  app.get('/api/internal/admin/security', requireAdmin, (_req, res) => {
    const events = db
      .prepare(`SELECT id, email, event_type, severity, ip_address, details, created_at FROM login_security_events ORDER BY created_at DESC LIMIT 200`)
      .all();
    res.json({ events });
  });

  app.get('/api/internal/admin/audit-logs', requireAdmin, (_req, res) => {
    const logs = db
      .prepare(`SELECT id, actor_role, action, entity_type, entity_id, summary, created_at FROM audit_logs ORDER BY created_at DESC LIMIT 250`)
      .all();
    res.json({ logs });
  });

  app.get('/api/internal/admin/settings', requireAdmin, (_req, res) => {
    const settings = db.prepare(`SELECT * FROM platform_settings ORDER BY key ASC`).all();
    res.json({ settings });
  });

  app.put('/api/internal/admin/settings', requireAdmin, (req: AuthedRequest, res) => {
    const key = String(req.body?.key ?? '').trim();
    const value = String(req.body?.value ?? '').trim();
    const allowedKeys = new Set([
      'order_expiry_minutes',
      'max_login_attempts',
      'lockout_minutes',
      'enforce_admin_mfa',
      'require_kyc_for_live_mode',
    ]);
    if (!allowedKeys.has(key) || !value) {
      res.status(400).json({ error: 'This platform setting cannot be modified or is invalid.' });
      return;
    }
    const now = new Date().toISOString();
    db.prepare(`UPDATE platform_settings SET value = ?, updated_by = ?, updated_at = ? WHERE key = ?`).run(
      value,
      req.auth!.profileId,
      now,
      key
    );
    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'SUPER_ADMIN',
      action: 'SETTING_UPDATED',
      entityType: 'setting',
      entityId: key,
      summary: `Updated platform setting ${key} to ${value}.`,
    });
    res.json({ ok: true });
  });

  app.get('/api/internal/admin/export/transactions.csv', requireAdmin, (_req, res) => {
    const rows = db
      .prepare(
        `SELECT t.id, o.order_ref, m.business_name, t.mode, t.channel, t.utr_reference,
                t.submitted_amount_inr, t.verified_amount_inr, t.status, t.payment_date, t.created_at
         FROM payment_transactions t
         JOIN payment_orders o ON o.id = t.order_id
         JOIN merchants m ON m.id = t.merchant_id
         ORDER BY t.created_at DESC`
      )
      .all() as Array<Record<string, unknown>>;

    const headers = [
      'Transaction ID',
      'Order Ref',
      'Merchant',
      'Mode',
      'Channel',
      'UTR Reference',
      'Submitted INR',
      'Verified INR',
      'Status',
      'Payment Date',
      'Created At',
    ];
    const lines = [headers.map(sanitizeCsvCell).join(',')];
    for (const r of rows) {
      lines.push(
        [
          r.id,
          r.order_ref,
          r.business_name,
          r.mode,
          r.channel,
          r.utr_reference ?? '',
          r.submitted_amount_inr,
          r.verified_amount_inr ?? '',
          r.status,
          r.payment_date,
          r.created_at,
        ]
          .map(sanitizeCsvCell)
          .join(',')
      );
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="paynex-transactions.csv"');
    res.send(lines.join('\n'));
  });

  // ============================================================================
  // Merchant Private Dashboard Routes (strictly isolated to req.auth.merchantId)
  // ============================================================================
  app.get('/api/internal/merchant/dashboard', requireMerchant, (req: AuthedRequest, res) => {
    expireStaleOrders(db);
    const merchantId = req.auth!.merchantId!;
    const merchant = db.prepare(`SELECT * FROM merchants WHERE id = ?`).get(merchantId);
    const websites = db
      .prepare(`SELECT id, merchant_id, domain_url, display_name, callback_url, status, created_at FROM merchant_websites WHERE merchant_id = ? ORDER BY created_at DESC`)
      .all(merchantId);
    const apiKeys = db
      .prepare(
        `SELECT id, merchant_id, mode, public_key, secret_key_prefix, label, status, last_used_at, rotated_at, revoked_at, created_at
         FROM merchant_api_keys WHERE merchant_id = ? ORDER BY created_at DESC`
      )
      .all(merchantId);
    const orders = db
      .prepare(`SELECT * FROM payment_orders WHERE merchant_id = ? ORDER BY created_at DESC LIMIT 200`)
      .all(merchantId);
    const transactions = db
      .prepare(
        `SELECT t.id, t.order_id, o.order_ref, o.customer_name, t.merchant_id, t.mode, t.channel,
                t.utr_reference, t.submitted_amount_inr, t.verified_amount_inr, t.payment_date,
                CASE WHEN t.screenshot_data_url IS NOT NULL THEN 1 ELSE 0 END AS has_screenshot,
                t.screenshot_mime, t.status, t.reconciled, t.created_at
         FROM payment_transactions t
         JOIN payment_orders o ON o.id = t.order_id
         WHERE t.merchant_id = ?
         ORDER BY t.created_at DESC LIMIT 200`
      )
      .all(merchantId);
    const webhooks = db
      .prepare(
        `SELECT id, merchant_id, url, signing_secret_prefix, subscribed_events, is_active, last_delivery_status, last_delivery_at, created_at
         FROM webhook_endpoints WHERE merchant_id = ? ORDER BY created_at DESC`
      )
      .all(merchantId)
      .map((row) => ({
        ...(row as Record<string, unknown>),
        subscribed_events: JSON.parse(String((row as Record<string, unknown>).subscribed_events || '[]')),
      }));
    const webhookEvents = db
      .prepare(`SELECT * FROM webhook_events WHERE merchant_id = ? ORDER BY created_at DESC LIMIT 100`)
      .all(merchantId);
    const refunds = db
      .prepare(
        `SELECT r.*, o.order_ref, t.utr_reference, t.verified_amount_inr
         FROM refund_requests r
         JOIN payment_orders o ON o.id = r.order_id
         JOIN payment_transactions t ON t.id = r.transaction_id
         WHERE r.merchant_id = ?
         ORDER BY r.created_at DESC`
      )
      .all(merchantId);

    const verifiedTotalInr = (
      db
        .prepare(`SELECT COALESCE(SUM(verified_amount_inr), 0) AS s FROM payment_transactions WHERE merchant_id = ? AND status = 'SUCCESSFUL'`)
        .get(merchantId) as { s: number }
    ).s;
    const pendingCount = (
      db
        .prepare(`SELECT COUNT(*) AS c FROM payment_transactions WHERE merchant_id = ? AND status = 'PENDING'`)
        .get(merchantId) as { c: number }
    ).c;

    res.json({
      merchant,
      stats: {
        totalOrders: orders.length,
        verifiedTotalInr,
        pendingCount,
        activeWebhooks: webhooks.length,
      },
      websites,
      apiKeys,
      orders,
      transactions,
      webhooks,
      webhookEvents,
      refunds,
    });
  });

  app.post('/api/internal/merchant/websites', requireMerchant, (req: AuthedRequest, res) => {
    const schema = z.object({
      domainUrl: z.string().trim().url(),
      displayName: z.string().trim().min(2).max(120),
      callbackUrl: z.string().trim().url().optional().or(z.literal('')),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid HTTPS website URL and display name.' });
      return;
    }
    const urlCheck = validateHttpsDestinationUrl(parsed.data.domainUrl);
    if (!urlCheck.ok || !urlCheck.normalizedUrl) {
      res.status(400).json({ error: urlCheck.reason });
      return;
    }
    let callbackUrl: string | null = null;
    if (parsed.data.callbackUrl) {
      const cbCheck = validateHttpsDestinationUrl(parsed.data.callbackUrl);
      if (!cbCheck.ok || !cbCheck.normalizedUrl) {
        res.status(400).json({ error: `Callback URL rejected: ${cbCheck.reason}` });
        return;
      }
      callbackUrl = cbCheck.normalizedUrl;
    }

    const now = new Date().toISOString();
    const id = generateId('web');
    try {
      db.prepare(
        `INSERT INTO merchant_websites (id, merchant_id, domain_url, display_name, callback_url, status, verification_token_hash, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)`
      ).run(
        id,
        req.auth!.merchantId!,
        urlCheck.normalizedUrl,
        parsed.data.displayName,
        callbackUrl,
        sha256Hex(crypto.randomBytes(16).toString('hex')),
        now,
        now
      );
    } catch {
      res.status(409).json({ error: 'This website URL is already registered on your account.' });
      return;
    }
    res.status(201).json({ id, status: 'PENDING' });
  });

  app.post('/api/internal/merchant/api-keys/rotate', requireMerchant, (req: AuthedRequest, res) => {
    const mode = req.body?.mode === 'LIVE' ? 'LIVE' : 'TEST';
    const merchant = db
      .prepare(`SELECT live_mode_enabled FROM merchants WHERE id = ?`)
      .get(req.auth!.merchantId!) as { live_mode_enabled: number };

    if (mode === 'LIVE' && !merchant.live_mode_enabled) {
      res.status(403).json({ error: 'Live Mode keys require Super Admin approval, KYC, and provider onboarding.' });
      return;
    }

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE merchant_api_keys SET status = 'ROTATED', rotated_at = ?
       WHERE merchant_id = ? AND mode = ? AND status = 'ACTIVE'`
    ).run(now, req.auth!.merchantId!, mode);

    const nextPair = generateApiKeyPair(mode);
    const id = generateId('key');
    db.prepare(
      `INSERT INTO merchant_api_keys (id, merchant_id, mode, public_key, secret_key_hash, secret_key_prefix, label, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)`
    ).run(
      id,
      req.auth!.merchantId!,
      mode,
      nextPair.publicKey,
      nextPair.secretHash,
      nextPair.secretPrefix,
      `${mode === 'LIVE' ? 'Live' : 'Test'} Key (Rotated)`,
      now
    );

    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'MERCHANT',
      action: 'API_KEY_ROTATED',
      entityType: 'api_key',
      entityId: id,
      summary: `Rotated ${mode} API key for merchant ${req.auth!.merchantId!}.`,
    });

    res.status(201).json({
      id,
      mode,
      publicKey: nextPair.publicKey,
      secretKeyOnce: nextPair.secretKey,
    });
  });

  app.post('/api/internal/merchant/orders', requireMerchant, (req: AuthedRequest, res) => {
    const parsed = createOrderSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Provide a valid INR amount, customer name, and customer email.' });
      return;
    }

    const merchant = db
      .prepare(`SELECT status, live_mode_enabled FROM merchants WHERE id = ?`)
      .get(req.auth!.merchantId!) as { status: string; live_mode_enabled: number };

    if (merchant.status === 'SUSPENDED' || merchant.status === 'REJECTED') {
      res.status(403).json({ error: 'Account cannot create payment orders while suspended or rejected.' });
      return;
    }

    const requestedMode = req.body?.mode === 'LIVE' ? 'LIVE' : 'TEST';
    if (requestedMode === 'LIVE' && !merchant.live_mode_enabled) {
      res.status(403).json({ error: 'Live Mode is not enabled for your merchant account yet.' });
      return;
    }

    const now = new Date();
    const expiryMin = getSettingNumber(db, 'order_expiry_minutes', 15);
    const expiresAt = new Date(now.getTime() + expiryMin * 60_000).toISOString();
    const orderId = generateId('ord');
    const orderRef = generateOrderRef();
    const paymentReference = generatePaymentReference();

    db.prepare(
      `INSERT INTO payment_orders (
        id, order_ref, merchant_id, mode, collection_scope, amount_inr, currency,
        customer_name, customer_email, customer_phone, description, payment_reference,
        status, expires_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'MERCHANT_PROVIDER', ?, 'INR', ?, ?, ?, ?, ?, 'CREATED', ?, ?, ?)`
    ).run(
      orderId,
      orderRef,
      req.auth!.merchantId!,
      requestedMode,
      Number(parsed.data.amountInr.toFixed(2)),
      parsed.data.customerName,
      parsed.data.customerEmail,
      parsed.data.customerPhone ?? null,
      parsed.data.description ?? null,
      paymentReference,
      expiresAt,
      now.toISOString(),
      now.toISOString()
    );

    res.status(201).json({ orderId, orderRef, paymentReference, expiresAt, mode: requestedMode });
  });

  app.post('/api/internal/merchant/webhooks', requireMerchant, (req: AuthedRequest, res) => {
    const url = String(req.body?.url ?? '').trim();
    const check = validateHttpsDestinationUrl(url);
    if (!check.ok || !check.normalizedUrl) {
      logSecurityEvent(db, {
        profileId: req.auth!.profileId,
        email: req.auth!.email,
        eventType: 'SSRF_BLOCKED',
        severity: 'HIGH',
        ipAddress: req.ip,
        details: { url, reason: check.reason },
      });
      res.status(400).json({ error: check.reason });
      return;
    }
    const allowedEvents = ['payment.pending', 'payment.success', 'payment.failed', 'payment.cancelled', 'refund.completed'];
    const events = Array.isArray(req.body?.events)
      ? req.body.events.filter((e: unknown) => typeof e === 'string' && allowedEvents.includes(e))
      : allowedEvents;

    const secret = `whsec_${crypto.randomBytes(20).toString('hex')}`;
    const id = generateId('wh');
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO webhook_endpoints (id, merchant_id, url, signing_secret_hash, signing_secret_prefix, subscribed_events, is_active, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(id, req.auth!.merchantId!, check.normalizedUrl, sha256Hex(secret), secret.slice(0, 12), JSON.stringify(events), now, now);

    res.status(201).json({ id, url: check.normalizedUrl, signingSecretOnce: secret });
  });

  app.post('/api/internal/merchant/refunds', requireMerchant, (req: AuthedRequest, res) => {
    const transactionId = String(req.body?.transactionId ?? '').trim();
    const amountInr = Number(req.body?.amountInr);
    const reason = String(req.body?.reason ?? '').trim();
    if (!transactionId || !Number.isFinite(amountInr) || amountInr <= 0 || reason.length < 5) {
      res.status(400).json({ error: 'Select a verified transaction, positive amount, and reason (min 5 characters).' });
      return;
    }

    const tx = db
      .prepare(`SELECT id, order_id, status, verified_amount_inr FROM payment_transactions WHERE id = ? AND merchant_id = ?`)
      .get(transactionId, req.auth!.merchantId!) as
      | { id: string; order_id: string; status: string; verified_amount_inr: number | null }
      | undefined;

    if (!tx || tx.status !== 'SUCCESSFUL' || !tx.verified_amount_inr) {
      res.status(400).json({ error: 'Only verified successful transactions are eligible for refunds.' });
      return;
    }

    const existingRows = db
      .prepare(`SELECT amount_inr, status FROM refund_requests WHERE transaction_id = ?`)
      .all(tx.id) as Array<{ amount_inr: number; status: string }>;
    const existingSum = existingRows
      .filter((r) => VALID_REFUND_TOTAL_STATUSES.has(r.status))
      .reduce((acc, r) => acc + r.amount_inr, 0);

    if (existingSum + amountInr > tx.verified_amount_inr + 0.001) {
      res.status(400).json({
        error: `Amount exceeds refundable balance (INR ${(tx.verified_amount_inr - existingSum).toFixed(2)}).`,
      });
      return;
    }

    const id = generateId('ref');
    const refundRef = `RFD${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const now = new Date().toISOString();
    db.prepare(
      `INSERT INTO refund_requests (id, refund_ref, transaction_id, order_id, merchant_id, requested_by, amount_inr, reason, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'REQUESTED', ?, ?)`
    ).run(id, refundRef, tx.id, tx.order_id, req.auth!.merchantId!, req.auth!.profileId, Number(amountInr.toFixed(2)), reason, now, now);

    res.status(201).json({ id, refundRef, status: 'REQUESTED' });
  });

  app.post('/api/internal/merchant/request-live-mode', requireMerchant, (req: AuthedRequest, res) => {
    const merchant = db
      .prepare(`SELECT status FROM merchants WHERE id = ?`)
      .get(req.auth!.merchantId!) as { status: string };
    if (merchant.status !== 'APPROVED') {
      res.status(400).json({ error: 'Only approved merchants may request Live Mode activation.' });
      return;
    }
    db.prepare(`UPDATE merchants SET live_mode_requested = 1, updated_at = ? WHERE id = ?`).run(
      new Date().toISOString(),
      req.auth!.merchantId!
    );
    logAuditEvent(db, {
      actorProfileId: req.auth!.profileId,
      actorRole: 'MERCHANT',
      action: 'LIVE_MODE_REQUESTED',
      entityType: 'merchant',
      entityId: req.auth!.merchantId!,
      summary: `Merchant requested Live Mode activation review.`,
    });
    res.json({ ok: true });
  });

  // Generic error handler — prevents stack traces or internal details from leaking to clients
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err && typeof err === 'object' && 'type' in err && (err as { type?: string }).type === 'entity.parse.failed') {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    res.status(500).json({ error: 'An unexpected server error occurred.' });
  });

  return app;
}
