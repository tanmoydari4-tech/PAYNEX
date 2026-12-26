# Supabase Deployment Instructions

## 1. Create a Supabase Project

Create a dedicated PostgreSQL project in the Supabase dashboard and record your Project Ref, Project URL, and Anon Key. Never place `SUPABASE_SERVICE_ROLE_KEY` in frontend code or GitHub Pages variables.

## 2. Apply Database Migrations

Run the SQL migrations in order using the Supabase CLI or SQL Editor:

1. `supabase/migrations/001_initial_schema.sql` — Creates all 16 normalized PostgreSQL tables with UUID primary keys, `NUMERIC(14,2)` INR precision, `CHECK` constraints, unique UTR protection, append-only audit log trigger, role-escalation trigger, and refund-cap trigger.
2. `supabase/migrations/002_rls_policies.sql` — Enables Row Level Security (deny-by-default) across all 16 tables with strict merchant isolation and admin-only operational policies.

## 3. Configure Private Storage Bucket

Create a **private** Storage bucket named `payment-proofs`:
- Public access: `false`
- Allowed MIME types: `image/png`, `image/jpeg`, `image/webp`
- Max file size: `5 MB`

## 4. Configure Server Secrets

```bash
supabase secrets set \
  PAYNEX_ALLOWED_ORIGINS="https://your-github-username.github.io" \
  PAYNEX_DISPATCHER_SECRET="$(openssl rand -hex 32)"
```

Leave `PAYMENT_PROVIDER_KEY_ID`, `PAYMENT_PROVIDER_KEY_SECRET`, and `PAYMENT_PROVIDER_WEBHOOK_SECRET` unset until you have contracted with a licensed payment provider.

## 5. Deploy Edge Functions

```bash
supabase functions deploy paynex-api
supabase functions deploy webhook-dispatcher
```
