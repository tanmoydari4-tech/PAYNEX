# Supabase Deployment & Anti-Abuse Hardening Guide

## 1. Create a Supabase Project

Create a dedicated PostgreSQL project in the Supabase dashboard and record your Project URL and Anon Key. Never place `SUPABASE_SERVICE_ROLE_KEY` in frontend code, GitHub Actions logs, or GitHub Pages variables.

## 2. Apply Database Migrations (in order)

Run all three SQL migrations in the Supabase SQL Editor or via Supabase CLI:

1. `supabase/migrations/001_initial_schema.sql` — Normalized 16-table schema, `NUMERIC(14,2)` INR precision, unique UTR enforcement, append-only audit log trigger, role-escalation block, and cumulative refund cap trigger.
2. `supabase/migrations/002_rls_policies.sql` — Deny-by-default Row Level Security across all tables enforcing `SUPER_ADMIN` privileges and strict merchant isolation.
3. `supabase/migrations/003_anti_abuse_and_rate_limits.sql` — Distributed PostgreSQL rate-limiting (`api_rate_limits`), automatic temporary abuse banlist (`blocked_actors`), `REVOKE ALL` from `anon`, immutable `login_security_events`, and `cleanup_expired_security_state()`.

## 3. Harden Supabase Auth & Bot Protection

In **Authentication → Settings**:
- Enable **Confirm email**.
- Enable **CAPTCHA protection** (Cloudflare Turnstile or hCaptcha) on sign-up, login, and password reset to block automated bots and credential stuffing.
- Set minimum password length to **10+** with mixed-case and numeric characters.
- Enable **TOTP Authenticator MFA** for all Super Admin accounts.
- Review **Rate Limits** in Auth settings (restrict sign-up/OTP/login attempts per IP).

## 4. Configure Private Storage Bucket

Create a **private** Storage bucket named `payment-proofs`:
- Public access: `false`
- Allowed MIME types: `image/png`, `image/jpeg`, `image/webp`
- Max file size: `5 MB`
- Apply the admin-only `storage.objects` SELECT policy shown at the bottom of `003_anti_abuse_and_rate_limits.sql`.

## 5. Configure Server Secrets & Deploy Edge Functions

```bash
supabase secrets set \
  PAYNEX_ALLOWED_ORIGINS="https://tanmoydari4-tech.github.io" \
  PAYNEX_DISPATCHER_SECRET="$(openssl rand -hex 32)"

supabase functions deploy paynex-api
supabase functions deploy webhook-dispatcher
```

Leave `PAYMENT_PROVIDER_KEY_ID`, `PAYMENT_PROVIDER_KEY_SECRET`, and `PAYMENT_PROVIDER_WEBHOOK_SECRET` unset until contracted with an authorized payment provider.

## 6. Connect GitHub Pages Frontend to Supabase Backend

After deploying `paynex-api`, rebuild `/docs/` with your live Edge Function base URL (never put `SUPABASE_SERVICE_ROLE_KEY` here):

```bash
VITE_API_BASE_URL="https://<YOUR_PROJECT_REF>.supabase.co/functions/v1/paynex-api" npm run build:pages
```

Then commit and push `/docs/` to `main`.

## 7. Periodic Security Hygiene (`pg_cron`)

Schedule `select public.cleanup_expired_security_state();` hourly in Supabase to clear stale rate-limit windows, expired idempotency records, and old temporary bans.
