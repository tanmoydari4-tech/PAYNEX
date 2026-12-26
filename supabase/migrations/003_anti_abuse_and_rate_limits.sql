-- ============================================================================
-- PAYNEX Universal Payment Management Platform
-- Migration 003: Anti-Abuse, Distributed Rate Limiting & Anti-Scraping Layer
-- ============================================================================

-- 1. Distributed sliding/fixed-window rate limit buckets (works across stateless Edge Functions)
create table if not exists public.api_rate_limits (
  bucket_key text primary key,
  window_start timestamptz not null default now(),
  request_count integer not null default 1 check (request_count >= 0),
  updated_at timestamptz not null default now()
);

-- 2. Temporary IP / API-key / account blocklist triggered by repeated abuse
create table if not exists public.blocked_actors (
  actor_key text primary key,
  reason text not null,
  severity text not null default 'HIGH' check (severity in ('WARN', 'HIGH', 'CRITICAL')),
  hit_count integer not null default 1 check (hit_count >= 1),
  blocked_until timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Enable RLS (strictly server-only; zero client read/write access)
alter table public.api_rate_limits enable row level security;
alter table public.blocked_actors enable row level security;

create policy rate_limits_deny_clients on public.api_rate_limits
  for all using (false) with check (false);
create policy blocked_actors_deny_clients on public.blocked_actors
  for all using (false) with check (false);

-- Revoke ALL direct access from anonymous & public roles across every sensitive table
revoke all on all tables in schema public from anon;
revoke all on all sequences in schema public from anon;
revoke all on all functions in schema public from anon;

-- Atomic rate-limit checker executed by Edge Functions via service_role only
create or replace function public.check_and_increment_rate_limit(
  p_bucket_key text,
  p_max_requests integer,
  p_window_seconds integer
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_now timestamptz := now();
  v_cutoff timestamptz := v_now - make_interval(secs => greatest(p_window_seconds, 1));
  v_count integer;
  v_window_start timestamptz;
begin
  if current_setting('role', true) <> 'service_role' then
    raise exception 'Rate limit RPC is restricted to service_role';
  end if;

  insert into public.api_rate_limits (bucket_key, window_start, request_count, updated_at)
  values (p_bucket_key, v_now, 1, v_now)
  on conflict (bucket_key) do update
  set
    window_start = case
      when public.api_rate_limits.window_start < v_cutoff then v_now
      else public.api_rate_limits.window_start
    end,
    request_count = case
      when public.api_rate_limits.window_start < v_cutoff then 1
      else public.api_rate_limits.request_count + 1
    end,
    updated_at = v_now
  returning request_count, window_start into v_count, v_window_start;

  return jsonb_build_object(
    'allowed', v_count <= p_max_requests,
    'count', v_count,
    'limit', p_max_requests,
    'retry_after_seconds', greatest(
      0,
      extract(epoch from (v_window_start + make_interval(secs => p_window_seconds) - v_now))::integer
    )
  );
end;
$$;

revoke all on function public.check_and_increment_rate_limit(text, integer, integer) from public, anon, authenticated;
grant execute on function public.check_and_increment_rate_limit(text, integer, integer) to service_role;

-- Atomic abuse strike recorder (auto-blocks repeat offenders for p_block_minutes)
create or replace function public.record_abuse_strike(
  p_actor_key text,
  p_reason text,
  p_block_minutes integer default 30,
  p_threshold integer default 10
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_now timestamptz := now();
  v_hits integer;
  v_blocked_until timestamptz;
begin
  if current_setting('role', true) <> 'service_role' then
    raise exception 'Abuse strike RPC is restricted to service_role';
  end if;

  insert into public.blocked_actors (actor_key, reason, severity, hit_count, blocked_until, created_at, updated_at)
  values (
    p_actor_key,
    left(p_reason, 200),
    'WARN',
    1,
    case when 1 >= p_threshold then v_now + make_interval(mins => greatest(p_block_minutes, 1)) else v_now - interval '1 second' end,
    v_now,
    v_now
  )
  on conflict (actor_key) do update
  set
    hit_count = case
      when public.blocked_actors.updated_at < v_now - interval '15 minutes' then 1
      else public.blocked_actors.hit_count + 1
    end,
    reason = left(p_reason, 200),
    severity = case
      when (
        case
          when public.blocked_actors.updated_at < v_now - interval '15 minutes' then 1
          else public.blocked_actors.hit_count + 1
        end
      ) >= p_threshold then 'HIGH'
      else 'WARN'
    end,
    blocked_until = case
      when (
        case
          when public.blocked_actors.updated_at < v_now - interval '15 minutes' then 1
          else public.blocked_actors.hit_count + 1
        end
      ) >= p_threshold
        then greatest(public.blocked_actors.blocked_until, v_now + make_interval(mins => greatest(p_block_minutes, 1)))
      else public.blocked_actors.blocked_until
    end,
    updated_at = v_now
  returning hit_count, blocked_until into v_hits, v_blocked_until;

  return jsonb_build_object(
    'blocked', v_blocked_until > v_now,
    'hit_count', v_hits,
    'blocked_until', v_blocked_until
  );
end;
$$;

revoke all on function public.record_abuse_strike(text, text, integer, integer) from public, anon, authenticated;
grant execute on function public.record_abuse_strike(text, text, integer, integer) to service_role;

-- Prevent modification or deletion of login_security_events (tamper resistance)
create or replace function public.prevent_security_event_mutation()
returns trigger language plpgsql as $$
begin
  raise exception 'login_security_events is append-only and cannot be modified or deleted';
end;
$$;

drop trigger if exists trg_security_events_immutable on public.login_security_events;
create trigger trg_security_events_immutable
  before update or delete on public.login_security_events
  for each row execute function public.prevent_security_event_mutation();

-- Prevent bulk unconstrained updates on payment_orders/transactions from clients
revoke insert, update, delete on public.payment_orders from anon, authenticated;
revoke insert, update, delete on public.payment_transactions from anon, authenticated;
revoke insert, update, delete on public.payment_verifications from anon, authenticated;
revoke insert, update, delete on public.merchant_api_keys from anon, authenticated;
revoke insert, update, delete on public.refund_requests from anon, authenticated;
revoke insert, update, delete on public.webhook_endpoints from anon, authenticated;
revoke insert, update, delete on public.webhook_events from anon, authenticated;
revoke insert, update, delete on public.audit_logs from anon, authenticated;
revoke insert, update, delete on public.login_security_events from anon, authenticated;

-- Scheduled hygiene helper (run hourly via pg_cron or Supabase scheduled job)
create or replace function public.cleanup_expired_security_state()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  delete from public.api_rate_limits where updated_at < now() - interval '24 hours';
  delete from public.idempotency_keys where expires_at < now();
  delete from public.blocked_actors where blocked_until < now() - interval '7 days';
end;
$$;

revoke all on function public.cleanup_expired_security_state() from public, anon, authenticated;
grant execute on function public.cleanup_expired_security_state() to service_role;

-- Private Storage Bucket RLS (payment-proofs)
-- Run after creating private bucket named 'payment-proofs' in Supabase Storage dashboard:
-- create policy "admin_read_payment_proofs" on storage.objects
--   for select to authenticated
--   using (bucket_id = 'payment-proofs' and public.is_super_admin());
