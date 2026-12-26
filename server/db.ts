import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { generateId } from './security.ts';

let dbInstance: DatabaseSync | null = null;
let currentDbPath = '';

export function getDb(customPath?: string): DatabaseSync {
  const targetPath = customPath ?? process.env.PAYNEX_DB_PATH ?? path.resolve(process.cwd(), '.data', 'paynex.sqlite');
  if (dbInstance && currentDbPath === targetPath) {
    return dbInstance;
  }
  if (targetPath !== ':memory:') {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  }
  const db = new DatabaseSync(targetPath);
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');
  initSchema(db);
  seedDefaults(db);
  dbInstance = db;
  currentDbPath = targetPath;
  return db;
}

export function resetDbForTests(db: DatabaseSync) {
  dbInstance = db;
  currentDbPath = ':memory:';
}

function initSchema(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS profiles (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      full_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('SUPER_ADMIN', 'MERCHANT', 'CUSTOMER')),
      mfa_enabled INTEGER NOT NULL DEFAULT 0,
      mfa_secret TEXT,
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      last_login_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_sessions (
      jti TEXT PRIMARY KEY,
      profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      ip_address TEXT,
      user_agent TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS merchants (
      id TEXT PRIMARY KEY,
      owner_profile_id TEXT NOT NULL UNIQUE REFERENCES profiles(id) ON DELETE RESTRICT,
      merchant_code TEXT NOT NULL UNIQUE,
      business_name TEXT NOT NULL,
      owner_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      phone_number TEXT NOT NULL,
      primary_website_url TEXT NOT NULL,
      business_category TEXT NOT NULL,
      business_address TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'SUSPENDED')),
      kyc_verified INTEGER NOT NULL DEFAULT 0,
      provider_onboarding_complete INTEGER NOT NULL DEFAULT 0,
      live_mode_requested INTEGER NOT NULL DEFAULT 0,
      live_mode_enabled INTEGER NOT NULL DEFAULT 0,
      suspension_reason TEXT,
      rejection_reason TEXT,
      approved_by TEXT REFERENCES profiles(id),
      approved_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      CHECK (live_mode_enabled = 0 OR (status = 'APPROVED' AND kyc_verified = 1 AND provider_onboarding_complete = 1))
    );

    CREATE TABLE IF NOT EXISTS merchant_websites (
      id TEXT PRIMARY KEY,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
      domain_url TEXT NOT NULL,
      display_name TEXT NOT NULL,
      callback_url TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'VERIFIED', 'DISABLED')),
      verification_token_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (merchant_id, domain_url)
    );

    CREATE TABLE IF NOT EXISTS merchant_api_keys (
      id TEXT PRIMARY KEY,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
      mode TEXT NOT NULL CHECK (mode IN ('TEST', 'LIVE')),
      public_key TEXT NOT NULL UNIQUE,
      secret_key_hash TEXT NOT NULL,
      secret_key_prefix TEXT NOT NULL,
      label TEXT NOT NULL DEFAULT 'Default key',
      status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ROTATED', 'REVOKED')),
      last_used_at TEXT,
      rotated_at TEXT,
      revoked_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS payment_methods (
      id TEXT PRIMARY KEY,
      scope TEXT NOT NULL CHECK (scope IN ('PAYNEX_CENTRAL_UPI', 'MERCHANT_PROVIDER')),
      merchant_id TEXT REFERENCES merchants(id) ON DELETE CASCADE,
      upi_id TEXT,
      display_name TEXT NOT NULL,
      qr_image_data_url TEXT,
      instructions TEXT NOT NULL,
      min_amount_inr REAL NOT NULL CHECK (min_amount_inr > 0),
      max_amount_inr REAL NOT NULL CHECK (max_amount_inr >= min_amount_inr),
      is_active INTEGER NOT NULL DEFAULT 1,
      updated_by TEXT REFERENCES profiles(id),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS payment_providers (
      id TEXT PRIMARY KEY,
      provider_code TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      environment TEXT NOT NULL DEFAULT 'TEST' CHECK (environment IN ('TEST', 'LIVE')),
      credentials_configured INTEGER NOT NULL DEFAULT 0,
      webhook_secret_configured INTEGER NOT NULL DEFAULT 0,
      auto_verification_enabled INTEGER NOT NULL DEFAULT 0,
      last_reconciled_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      CHECK (auto_verification_enabled = 0 OR (credentials_configured = 1 AND webhook_secret_configured = 1))
    );

    CREATE TABLE IF NOT EXISTS payment_orders (
      id TEXT PRIMARY KEY,
      order_ref TEXT NOT NULL UNIQUE,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE RESTRICT,
      website_id TEXT REFERENCES merchant_websites(id) ON DELETE SET NULL,
      mode TEXT NOT NULL DEFAULT 'TEST' CHECK (mode IN ('TEST', 'LIVE')),
      collection_scope TEXT NOT NULL DEFAULT 'MERCHANT_PROVIDER' CHECK (collection_scope IN ('PAYNEX_OWN_BUSINESS', 'MERCHANT_PROVIDER')),
      amount_inr REAL NOT NULL CHECK (amount_inr > 0),
      currency TEXT NOT NULL DEFAULT 'INR' CHECK (currency = 'INR'),
      customer_name TEXT NOT NULL,
      customer_email TEXT NOT NULL,
      customer_phone TEXT,
      description TEXT,
      callback_url TEXT,
      payment_reference TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL DEFAULT 'CREATED' CHECK (status IN ('CREATED', 'PENDING_VERIFICATION', 'SUCCESSFUL', 'FAILED', 'CANCELLED', 'EXPIRED')),
      expires_at TEXT NOT NULL,
      verified_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS payment_transactions (
      id TEXT PRIMARY KEY,
      order_id TEXT NOT NULL REFERENCES payment_orders(id) ON DELETE RESTRICT,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE RESTRICT,
      mode TEXT NOT NULL DEFAULT 'TEST' CHECK (mode IN ('TEST', 'LIVE')),
      channel TEXT NOT NULL CHECK (channel IN ('MANUAL_UPI', 'AUTHORIZED_PROVIDER')),
      utr_reference TEXT UNIQUE,
      provider_transaction_id TEXT UNIQUE,
      submitted_amount_inr REAL NOT NULL CHECK (submitted_amount_inr > 0),
      verified_amount_inr REAL CHECK (verified_amount_inr IS NULL OR verified_amount_inr > 0),
      payment_date TEXT NOT NULL,
      screenshot_data_url TEXT,
      screenshot_mime TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SUCCESSFUL', 'FAILED', 'REVERSED')),
      reconciled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS payment_verifications (
      id TEXT PRIMARY KEY,
      transaction_id TEXT NOT NULL REFERENCES payment_transactions(id) ON DELETE RESTRICT,
      order_id TEXT NOT NULL REFERENCES payment_orders(id) ON DELETE RESTRICT,
      verification_method TEXT NOT NULL CHECK (verification_method IN ('MANUAL_BANK_CHECK', 'PROVIDER_API_VERIFY', 'PROVIDER_WEBHOOK')),
      decision TEXT NOT NULL CHECK (decision IN ('VERIFIED_MATCH', 'REJECTED_MISMATCH', 'REJECTED_NOT_FOUND', 'REJECTED_DUPLICATE')),
      amount_matched INTEGER NOT NULL DEFAULT 0,
      order_ref_matched INTEGER NOT NULL DEFAULT 0,
      signature_verified INTEGER NOT NULL DEFAULT 0,
      verified_by TEXT REFERENCES profiles(id),
      bank_statement_ref TEXT,
      notes TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webhook_endpoints (
      id TEXT PRIMARY KEY,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
      url TEXT NOT NULL,
      signing_secret_hash TEXT NOT NULL,
      signing_secret_prefix TEXT NOT NULL,
      subscribed_events TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      last_delivery_status INTEGER,
      last_delivery_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS webhook_events (
      id TEXT PRIMARY KEY,
      event_id TEXT NOT NULL UNIQUE,
      endpoint_id TEXT NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
      event_type TEXT NOT NULL CHECK (event_type IN ('payment.pending','payment.success','payment.failed','payment.cancelled','refund.completed')),
      payload TEXT NOT NULL,
      signature_header TEXT NOT NULL,
      event_timestamp INTEGER NOT NULL,
      delivery_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING', 'DELIVERED', 'RETRYING', 'FAILED')),
      attempts INTEGER NOT NULL DEFAULT 0,
      last_http_status INTEGER,
      last_error TEXT,
      next_retry_at TEXT,
      delivered_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS refund_requests (
      id TEXT PRIMARY KEY,
      refund_ref TEXT NOT NULL UNIQUE,
      transaction_id TEXT NOT NULL REFERENCES payment_transactions(id) ON DELETE RESTRICT,
      order_id TEXT NOT NULL REFERENCES payment_orders(id) ON DELETE RESTRICT,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE RESTRICT,
      requested_by TEXT NOT NULL REFERENCES profiles(id),
      amount_inr REAL NOT NULL CHECK (amount_inr > 0),
      reason TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'REQUESTED' CHECK (status IN ('REQUESTED', 'APPROVED', 'REJECTED', 'PROCESSING', 'COMPLETED', 'FAILED')),
      provider_refund_ref TEXT,
      reviewed_by TEXT REFERENCES profiles(id),
      review_notes TEXT,
      completed_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS idempotency_keys (
      id TEXT PRIMARY KEY,
      merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
      idempotency_key TEXT NOT NULL,
      request_path TEXT NOT NULL,
      request_hash TEXT NOT NULL,
      response_status INTEGER NOT NULL,
      response_body TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      UNIQUE (merchant_id, idempotency_key)
    );

    CREATE TABLE IF NOT EXISTS login_security_events (
      id TEXT PRIMARY KEY,
      profile_id TEXT REFERENCES profiles(id) ON DELETE SET NULL,
      email TEXT NOT NULL,
      event_type TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARN', 'HIGH', 'CRITICAL')),
      ip_address TEXT,
      user_agent TEXT,
      details TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      actor_profile_id TEXT REFERENCES profiles(id) ON DELETE SET NULL,
      actor_role TEXT NOT NULL,
      action TEXT NOT NULL,
      entity_type TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      summary TEXT NOT NULL,
      metadata TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS platform_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      description TEXT NOT NULL,
      updated_by TEXT REFERENCES profiles(id),
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_merchants_status ON merchants(status);
    CREATE INDEX IF NOT EXISTS idx_orders_merchant ON payment_orders(merchant_id, status, created_at);
    CREATE INDEX IF NOT EXISTS idx_tx_merchant ON payment_transactions(merchant_id, status, created_at);
    CREATE INDEX IF NOT EXISTS idx_tx_order ON payment_transactions(order_id);
    CREATE INDEX IF NOT EXISTS idx_refunds_merchant ON refund_requests(merchant_id, status);
    CREATE INDEX IF NOT EXISTS idx_sec_events_created ON login_security_events(created_at);
    CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
  `);
}

function seedDefaults(db: DatabaseSync) {
  const now = new Date().toISOString();

  // Default Central UPI config strictly scoped for PAYNEX own-business payments.
  const existingUpi = db
    .prepare(`SELECT id FROM payment_methods WHERE scope = 'PAYNEX_CENTRAL_UPI' LIMIT 1`)
    .get();
  if (!existingUpi) {
    db.prepare(
      `INSERT INTO payment_methods (id, scope, merchant_id, upi_id, display_name, qr_image_data_url, instructions, min_amount_inr, max_amount_inr, is_active, created_at, updated_at)
       VALUES (?, 'PAYNEX_CENTRAL_UPI', NULL, ?, ?, NULL, ?, ?, ?, 1, ?, ?)`
    ).run(
      'pm_central_upi',
      'paynex.official@upi',
      'PAYNEX Own Business Collection',
      'Pay strictly for PAYNEX direct invoices using the exact INR amount and unique reference shown. After completing the bank transfer, submit your 12-digit UTR for bank statement verification.',
      1,
      100000,
      now,
      now
    );
  }

  // Authorized payment providers reflect real environment configuration only.
  const hasProviderCreds = Boolean(
    process.env.PAYMENT_PROVIDER_KEY_ID && process.env.PAYMENT_PROVIDER_KEY_SECRET
  );
  const hasWebhookSecret = Boolean(process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET);
  const configuredCode = (process.env.PAYMENT_PROVIDER_NAME || 'AUTHORIZED_GATEWAY').toUpperCase();

  const existingProvider = db
    .prepare(`SELECT id FROM payment_providers WHERE provider_code = ?`)
    .get(configuredCode);
  if (!existingProvider) {
    db.prepare(
      `INSERT INTO payment_providers (id, provider_code, display_name, environment, credentials_configured, webhook_secret_configured, auto_verification_enabled, created_at, updated_at)
       VALUES (?, ?, ?, 'TEST', ?, ?, 0, ?, ?)`
    ).run(
      generateId('prov'),
      configuredCode,
      process.env.PAYMENT_PROVIDER_NAME || 'Authorized Payment Provider (Not Configured)',
      hasProviderCreds ? 1 : 0,
      hasWebhookSecret ? 1 : 0,
      now,
      now
    );
  }

  const defaultSettings: Array<[string, string, string]> = [
    ['order_expiry_minutes', '15', 'Default UPI checkout order expiry window in minutes.'],
    ['max_login_attempts', '5', 'Consecutive failed logins before temporary account lockout.'],
    ['lockout_minutes', '15', 'Account lockout duration after exceeding failed login attempts.'],
    ['enforce_admin_mfa', 'true', 'Require authenticator TOTP verification for Super Admin sign-in once configured.'],
    ['allow_pooled_merchant_upi', 'false', 'Always disabled: independent merchants must use authorized provider arrangements.'],
    ['require_kyc_for_live_mode', 'true', 'Block Live Mode activation until KYC and provider onboarding are verified.'],
  ];

  const insertSetting = db.prepare(
    `INSERT OR IGNORE INTO platform_settings (key, value, description, updated_at) VALUES (?, ?, ?, ?)`
  );
  for (const [key, value, description] of defaultSettings) {
    insertSetting.run(key, value, description, now);
  }
}

export function logAuditEvent(
  db: DatabaseSync,
  params: {
    actorProfileId?: string | null;
    actorRole: string;
    action: string;
    entityType: string;
    entityId: string;
    summary: string;
    metadata?: Record<string, unknown>;
  }
) {
  db.prepare(
    `INSERT INTO audit_logs (id, actor_profile_id, actor_role, action, entity_type, entity_id, summary, metadata, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    generateId('aud'),
    params.actorProfileId ?? null,
    params.actorRole,
    params.action,
    params.entityType,
    params.entityId,
    params.summary,
    JSON.stringify(params.metadata ?? {}),
    new Date().toISOString()
  );
}

export function logSecurityEvent(
  db: DatabaseSync,
  params: {
    profileId?: string | null;
    email: string;
    eventType: string;
    severity: 'INFO' | 'WARN' | 'HIGH' | 'CRITICAL';
    ipAddress?: string | null;
    userAgent?: string | null;
    details?: Record<string, unknown>;
  }
) {
  db.prepare(
    `INSERT INTO login_security_events (id, profile_id, email, event_type, severity, ip_address, user_agent, details, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    generateId('sec'),
    params.profileId ?? null,
    params.email,
    params.eventType,
    params.severity,
    params.ipAddress ?? null,
    params.userAgent ?? null,
    JSON.stringify(params.details ?? {}),
    new Date().toISOString()
  );
}
