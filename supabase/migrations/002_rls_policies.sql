-- ============================================================================
-- PAYNEX Universal Payment Management Platform
-- Migration 002: Strict Row Level Security (Deny by Default)
-- ============================================================================

-- Helper functions (SECURITY DEFINER with safe search_path)
create or replace function public.current_user_role()
returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid();
$$;

create or replace function public.is_super_admin()
returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select role = 'SUPER_ADMIN' from public.profiles where id = auth.uid()), false);
$$;

create or replace function public.current_merchant_id()
returns uuid
language sql stable security definer set search_path = public as $$
  select id from public.merchants where owner_profile_id = auth.uid();
$$;

-- Enable RLS across all 16 sensitive tables
alter table public.profiles enable row level security;
alter table public.merchants enable row level security;
alter table public.merchant_websites enable row level security;
alter table public.merchant_api_keys enable row level security;
alter table public.payment_methods enable row level security;
alter table public.payment_providers enable row level security;
alter table public.payment_orders enable row level security;
alter table public.payment_transactions enable row level security;
alter table public.payment_verifications enable row level security;
alter table public.webhook_endpoints enable row level security;
alter table public.webhook_events enable row level security;
alter table public.refund_requests enable row level security;
alter table public.idempotency_keys enable row level security;
alter table public.login_security_events enable row level security;
alter table public.audit_logs enable row level security;
alter table public.platform_settings enable row level security;

-- profiles
create policy profiles_self_read on public.profiles
  for select using (id = auth.uid() or public.is_super_admin());
create policy profiles_self_update_safe on public.profiles
  for update using (id = auth.uid())
  with check (id = auth.uid() and role = public.current_user_role());

-- merchants (strict merchant isolation: Merchant A can never read Merchant B)
create policy merchants_read_own_or_admin on public.merchants
  for select using (owner_profile_id = auth.uid() or public.is_super_admin());
create policy merchants_admin_manage on public.merchants
  for all using (public.is_super_admin()) with check (public.is_super_admin());

-- merchant_websites
create policy websites_own_or_admin_read on public.merchant_websites
  for select using (merchant_id = public.current_merchant_id() or public.is_super_admin());
create policy websites_own_insert on public.merchant_websites
  for insert with check (merchant_id = public.current_merchant_id() and status = 'PENDING');
create policy websites_admin_manage on public.merchant_websites
  for all using (public.is_super_admin()) with check (public.is_super_admin());

-- merchant_api_keys (no client reads of secret hashes; expose metadata via Edge Function only)
create policy api_keys_admin_read on public.merchant_api_keys
  for select using (public.is_super_admin());

-- payment_methods (central PAYNEX config readable for checkout display; writes admin-only)
create policy payment_methods_read_active_central on public.payment_methods
  for select using (
    (scope = 'PAYNEX_CENTRAL_UPI' and is_active = true)
    or merchant_id = public.current_merchant_id()
    or public.is_super_admin()
  );
create policy payment_methods_admin_write on public.payment_methods
  for all using (public.is_super_admin()) with check (public.is_super_admin());

-- payment_providers (admin-only)
create policy providers_admin_all on public.payment_providers
  for all using (public.is_super_admin()) with check (public.is_super_admin());

-- payment_orders (merchant sees strictly own orders; all mutations via Edge Functions)
create policy orders_own_or_admin_read on public.payment_orders
  for select using (merchant_id = public.current_merchant_id() or public.is_super_admin());

-- payment_transactions
create policy transactions_own_or_admin_read on public.payment_transactions
  for select using (merchant_id = public.current_merchant_id() or public.is_super_admin());

-- payment_verifications (admin-only direct view; merchants receive verified outcome via orders)
create policy verifications_admin_read on public.payment_verifications
  for select using (public.is_super_admin());

-- webhook_endpoints
create policy webhooks_own_or_admin_read on public.webhook_endpoints
  for select using (merchant_id = public.current_merchant_id() or public.is_super_admin());

-- webhook_events
create policy webhook_events_own_or_admin_read on public.webhook_events
  for select using (merchant_id = public.current_merchant_id() or public.is_super_admin());

-- refund_requests
create policy refunds_own_or_admin_read on public.refund_requests
  for select using (merchant_id = public.current_merchant_id() or public.is_super_admin());

-- idempotency_keys (server-only via service_role)
create policy idempotency_deny_clients on public.idempotency_keys
  for all using (false) with check (false);

-- login_security_events (admin-only)
create policy security_events_admin_read on public.login_security_events
  for select using (public.is_super_admin());

-- audit_logs (admin-only read; inserts strictly via service_role)
create policy audit_logs_admin_read on public.audit_logs
  for select using (public.is_super_admin());

-- platform_settings (admin-only)
create policy settings_admin_all on public.platform_settings
  for all using (public.is_super_admin()) with check (public.is_super_admin());

-- Storage bucket policy guidance for payment screenshots (private bucket)
-- Bucket: payment-proofs (public = false, max file size 5MB, allowed mime types: image/png, image/jpeg, image/webp)
