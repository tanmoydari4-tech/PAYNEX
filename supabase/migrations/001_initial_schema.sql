-- ============================================================================
-- PAYNEX Universal Payment Management Platform
-- Migration 001: Normalized PostgreSQL Schema (16 Core Tables)
-- ============================================================================

create extension if not exists pgcrypto;

-- 1. profiles (linked to auth.users; role changes strictly server-only)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null unique,
  full_name text not null,
  role text not null default 'CUSTOMER' check (role in ('SUPER_ADMIN', 'MERCHANT', 'CUSTOMER')),
  mfa_enabled boolean not null default false,
  failed_login_attempts integer not null default 0 check (failed_login_attempts >= 0),
  locked_until timestamptz,
  last_login_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 2. merchants (public registration starts PENDING; Live Mode strictly gated)
create table if not exists public.merchants (
  id uuid primary key default gen_random_uuid(),
  owner_profile_id uuid not null unique references public.profiles(id) on delete restrict,
  merchant_code text not null unique,
  business_name text not null,
  owner_name text not null,
  email text not null unique,
  phone_number text not null,
  primary_website_url text not null,
  business_category text not null,
  business_address text not null,
  status text not null default 'PENDING' check (status in ('PENDING', 'APPROVED', 'REJECTED', 'SUSPENDED')),
  kyc_verified boolean not null default false,
  provider_onboarding_complete boolean not null default false,
  live_mode_requested boolean not null default false,
  live_mode_enabled boolean not null default false,
  suspension_reason text,
  rejection_reason text,
  approved_by uuid references public.profiles(id),
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint live_mode_requires_approval check (
    live_mode_enabled = false or (status = 'APPROVED' and kyc_verified = true and provider_onboarding_complete = true)
  )
);

-- 3. merchant_websites
create table if not exists public.merchant_websites (
  id uuid primary key default gen_random_uuid(),
  merchant_id uuid not null references public.merchants(id) on delete cascade,
  domain_url text not null,
  display_name text not null,
  callback_url text,
  status text not null default 'PENDING' check (status in ('PENDING', 'VERIFIED', 'DISABLED')),
  verification_token_hash text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (merchant_id, domain_url)
);

-- 4. merchant_api_keys (secret keys stored exclusively as SHA-256 hashes)
create table if not exists public.merchant_api_keys (
  id uuid primary key default gen_random_uuid(),
  merchant_id uuid not null references public.merchants(id) on delete cascade,
  mode text not null check (mode in ('TEST', 'LIVE')),
  public_key text not null unique,
  secret_key_hash text not null,
  secret_key_prefix text not null,
  label text not null default 'Default key',
  status text not null default 'ACTIVE' check (status in ('ACTIVE', 'ROTATED', 'REVOKED')),
  last_used_at timestamptz,
  rotated_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

-- 5. payment_methods (central PAYNEX own-business UPI & authorized merchant methods)
create table if not exists public.payment_methods (
  id uuid primary key default gen_random_uuid(),
  scope text not null check (scope in ('PAYNEX_CENTRAL_UPI', 'MERCHANT_PROVIDER')),
  merchant_id uuid references public.merchants(id) on delete cascade,
  upi_id text,
  display_name text not null,
  qr_image_url text,
  instructions text not null default 'Complete the UPI transfer using the exact amount and order reference, then submit your 12-digit UTR for verification.',
  min_amount_inr numeric(14,2) not null default 1.00 check (min_amount_inr > 0),
  max_amount_inr numeric(14,2) not null default 100000.00 check (max_amount_inr >= min_amount_inr),
  is_active boolean not null default true,
  updated_by uuid references public.profiles(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint central_upi_has_no_merchant check (
    (scope = 'PAYNEX_CENTRAL_UPI' and merchant_id is null) or
    (scope = 'MERCHANT_PROVIDER' and merchant_id is not null)
  )
);

-- 6. payment_providers (authorized automatic verification layer)
create table if not exists public.payment_providers (
  id uuid primary key default gen_random_uuid(),
  provider_code text not null unique,
  display_name text not null,
  environment text not null default 'TEST' check (environment in ('TEST', 'LIVE')),
  credentials_configured boolean not null default false,
  auto_verification_enabled boolean not null default false,
  webhook_secret_configured boolean not null default false,
  last_reconciled_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint auto_verify_requires_creds check (
    auto_verification_enabled = false or (credentials_configured = true and webhook_secret_configured = true)
  )
);

-- 7. payment_orders
create table if not exists public.payment_orders (
  id uuid primary key default gen_random_uuid(),
  order_ref text not null unique,
  merchant_id uuid not null references public.merchants(id) on delete restrict,
  website_id uuid references public.merchant_websites(id) on delete set null,
  mode text not null default 'TEST' check (mode in ('TEST', 'LIVE')),
  collection_scope text not null default 'MERCHANT_PROVIDER' check (collection_scope in ('PAYNEX_OWN_BUSINESS', 'MERCHANT_PROVIDER')),
  amount_inr numeric(14,2) not null check (amount_inr > 0),
  currency text not null default 'INR' check (currency = 'INR'),
  customer_name text not null,
  customer_email text not null,
  customer_phone text,
  description text,
  callback_url text,
  payment_reference text not null unique,
  status text not null default 'CREATED' check (status in ('CREATED', 'PENDING_VERIFICATION', 'SUCCESSFUL', 'FAILED', 'CANCELLED', 'EXPIRED')),
  expires_at timestamptz not null,
  verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 8. payment_transactions (unique UTR enforcement prevents duplicate transaction reuse)
create table if not exists public.payment_transactions (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.payment_orders(id) on delete restrict,
  merchant_id uuid not null references public.merchants(id) on delete restrict,
  mode text not null default 'TEST' check (mode in ('TEST', 'LIVE')),
  channel text not null check (channel in ('MANUAL_UPI', 'AUTHORIZED_PROVIDER')),
  utr_reference text unique,
  provider_transaction_id text unique,
  submitted_amount_inr numeric(14,2) not null check (submitted_amount_inr > 0),
  verified_amount_inr numeric(14,2) check (verified_amount_inr is null or verified_amount_inr > 0),
  payment_date timestamptz not null,
  screenshot_storage_path text,
  status text not null default 'PENDING' check (status in ('PENDING', 'SUCCESSFUL', 'FAILED', 'REVERSED')),
  reconciled boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 9. payment_verifications (explicit audit record of manual or automated verification)
create table if not exists public.payment_verifications (
  id uuid primary key default gen_random_uuid(),
  transaction_id uuid not null references public.payment_transactions(id) on delete restrict,
  order_id uuid not null references public.payment_orders(id) on delete restrict,
  verification_method text not null check (verification_method in ('MANUAL_BANK_CHECK', 'PROVIDER_API_VERIFY', 'PROVIDER_WEBHOOK')),
  decision text not null check (decision in ('VERIFIED_MATCH', 'REJECTED_MISMATCH', 'REJECTED_NOT_FOUND', 'REJECTED_DUPLICATE')),
  amount_matched boolean not null default false,
  order_ref_matched boolean not null default false,
  signature_verified boolean not null default false,
  verified_by uuid references public.profiles(id),
  bank_statement_ref text,
  notes text,
  created_at timestamptz not null default now()
);

-- 10. webhook_endpoints
create table if not exists public.webhook_endpoints (
  id uuid primary key default gen_random_uuid(),
  merchant_id uuid not null references public.merchants(id) on delete cascade,
  url text not null,
  signing_secret_hash text not null,
  signing_secret_prefix text not null,
  subscribed_events text[] not null default array['payment.pending','payment.success','payment.failed','payment.cancelled','refund.completed'],
  is_active boolean not null default true,
  last_delivery_status integer,
  last_delivery_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint webhook_https_only check (url ~* '^https://')
);

-- 11. webhook_events (deduplicated delivery ledger)
create table if not exists public.webhook_events (
  id uuid primary key default gen_random_uuid(),
  event_id text not null unique,
  endpoint_id uuid not null references public.webhook_endpoints(id) on delete cascade,
  merchant_id uuid not null references public.merchants(id) on delete cascade,
  event_type text not null check (event_type in ('payment.pending','payment.success','payment.failed','payment.cancelled','refund.completed')),
  payload jsonb not null,
  signature_header text not null,
  event_timestamp bigint not null,
  delivery_status text not null default 'PENDING' check (delivery_status in ('PENDING', 'DELIVERED', 'RETRYING', 'FAILED')),
  attempts integer not null default 0 check (attempts >= 0),
  last_http_status integer,
  last_error text,
  next_retry_at timestamptz,
  delivered_at timestamptz,
  created_at timestamptz not null default now()
);

-- 12. refund_requests
create table if not exists public.refund_requests (
  id uuid primary key default gen_random_uuid(),
  refund_ref text not null unique,
  transaction_id uuid not null references public.payment_transactions(id) on delete restrict,
  order_id uuid not null references public.payment_orders(id) on delete restrict,
  merchant_id uuid not null references public.merchants(id) on delete restrict,
  requested_by uuid not null references public.profiles(id),
  amount_inr numeric(14,2) not null check (amount_inr > 0),
  reason text not null,
  status text not null default 'REQUESTED' check (status in ('REQUESTED', 'APPROVED', 'REJECTED', 'PROCESSING', 'COMPLETED', 'FAILED')),
  provider_refund_ref text,
  reviewed_by uuid references public.profiles(id),
  review_notes text,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 13. idempotency_keys
create table if not exists public.idempotency_keys (
  id uuid primary key default gen_random_uuid(),
  merchant_id uuid not null references public.merchants(id) on delete cascade,
  idempotency_key text not null,
  request_path text not null,
  request_hash text not null,
  response_status integer not null,
  response_body jsonb not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  unique (merchant_id, idempotency_key)
);

-- 14. login_security_events
create table if not exists public.login_security_events (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid references public.profiles(id) on delete set null,
  email text not null,
  event_type text not null check (event_type in ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'MFA_VERIFIED', 'MFA_FAILED', 'LOGOUT_ALL', 'PASSWORD_RESET_REQUEST', 'API_AUTH_FAILED', 'REPLAY_BLOCKED', 'SSRF_BLOCKED')),
  severity text not null default 'INFO' check (severity in ('INFO', 'WARN', 'HIGH', 'CRITICAL')),
  ip_address text,
  user_agent text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- 15. audit_logs (append-only immutable operational history)
create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_profile_id uuid references public.profiles(id) on delete set null,
  actor_role text not null,
  action text not null,
  entity_type text not null,
  entity_id text not null,
  summary text not null,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- 16. platform_settings
create table if not exists public.platform_settings (
  key text primary key,
  value jsonb not null,
  description text not null,
  updated_by uuid references public.profiles(id),
  updated_at timestamptz not null default now()
);

-- Performance & security lookup indexes
create index if not exists idx_merchants_status on public.merchants(status);
create index if not exists idx_api_keys_merchant on public.merchant_api_keys(merchant_id, mode, status);
create index if not exists idx_orders_merchant_status on public.payment_orders(merchant_id, status, created_at desc);
create index if not exists idx_orders_expires_at on public.payment_orders(expires_at) where status = 'CREATED';
create index if not exists idx_tx_merchant_status on public.payment_transactions(merchant_id, status, created_at desc);
create index if not exists idx_tx_order_id on public.payment_transactions(order_id);
create index if not exists idx_refunds_merchant_status on public.refund_requests(merchant_id, status);
create index if not exists idx_webhook_events_pending on public.webhook_events(delivery_status, next_retry_at) where delivery_status in ('PENDING', 'RETRYING');
create index if not exists idx_security_events_created on public.login_security_events(created_at desc, severity);
create index if not exists idx_audit_logs_created on public.audit_logs(created_at desc, entity_type);

-- Prevent updates or deletes on audit_logs (immutability)
create or replace function public.prevent_audit_log_mutation()
returns trigger language plpgsql as $$
begin
  raise exception 'audit_logs is append-only and cannot be modified or deleted';
end;
$$;

drop trigger if exists trg_audit_logs_immutable on public.audit_logs;
create trigger trg_audit_logs_immutable
  before update or delete on public.audit_logs
  for each row execute function public.prevent_audit_log_mutation();

-- Prevent privilege escalation on profiles.role from client calls
create or replace function public.prevent_role_escalation()
returns trigger language plpgsql as $$
begin
  if new.role is distinct from old.role and current_setting('role', true) <> 'service_role' then
    raise exception 'Role modification is restricted to server-side service_role operations';
  end if;
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists trg_profiles_no_escalation on public.profiles;
create trigger trg_profiles_no_escalation
  before update on public.profiles
  for each row execute function public.prevent_role_escalation();

-- Enforce refund total <= verified transaction amount inside PostgreSQL
create or replace function public.validate_refund_total()
returns trigger language plpgsql as $$
declare
  v_verified numeric(14,2);
  v_existing numeric(14,2);
  v_status text;
begin
  select verified_amount_inr, status into v_verified, v_status
  from public.payment_transactions where id = new.transaction_id for update;

  if v_status <> 'SUCCESSFUL' or v_verified is null then
    raise exception 'Refunds are permitted only on verified SUCCESSFUL transactions';
  end if;

  select coalesce(sum(amount_inr), 0) into v_existing
  from public.refund_requests
  where transaction_id = new.transaction_id
    and id <> coalesce(new.id, '00000000-0000-0000-0000-000000000000'::uuid)
    and status in ('REQUESTED', 'APPROVED', 'PROCESSING', 'COMPLETED');

  if v_existing + new.amount_inr > v_verified then
    raise exception 'Cumulative refund amount exceeds verified transaction amount';
  end if;

  return new;
end;
$$;

drop trigger if exists trg_validate_refund_total on public.refund_requests;
create trigger trg_validate_refund_total
  before insert or update on public.refund_requests
  for each row execute function public.validate_refund_total();
