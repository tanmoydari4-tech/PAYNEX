# PAYNEX — Universal Payment Management Platform

PAYNEX is a production-oriented multi-merchant payment management platform built with React, TypeScript, Tailwind CSS, Express (for unified local/container execution), and complete Supabase PostgreSQL migrations, Row Level Security (RLS) policies, and Edge Functions.

## Included Modules

- **Public Landing Page**: Navy, white, and blue fintech identity with light and dark theme support.
- **Role-Based Access Control (3 Roles)**: `SUPER_ADMIN`, `MERCHANT`, and `CUSTOMER` enforced strictly server-side and in PostgreSQL RLS policies.
- **First-Run Admin Setup & TOTP MFA**: Inline one-time Super Admin claim flow when environment passcodes are unset, plus RFC 6238 authenticator MFA enrollment.
- **Public Merchant Registration**: Starts strictly in `PENDING` status with duplicate protection and one-time Test Mode API secret issuance.
- **Central PAYNEX UPI Checkout**: Dynamic UPI QR code generation, copy UPI ID, UPI app launch links, order expiration, and UTR/screenshot proof submission.
- **Manual Bank Reconciliation**: Customer submissions stay `PENDING` until a Super Admin confirms exact amount match, order match, and bank statement reference.
- **Authorized Provider Integration Layer**: Stays strictly disabled until licensed provider credentials and webhook secrets are configured in server secrets.
- **Universal REST API (`/api/v1/*`)**: HMAC-SHA256 request signing, 300s replay window, idempotency keys, rate limiting, and strict merchant ownership isolation.
- **Signed Webhook System**: HTTPS-only destination validation blocking private, loopback, and link-local hosts, plus redirect blocking.
- **Refund Management**: Cumulative refund totals enforced against verified transaction amounts, with bank/provider reference required before marking Completed.
- **Security Center & Audit Logs**: Login lockouts, failed API signature tracking, SSRF alerts, replay blocks, append-only audit logs, and CSV formula-injection sanitization.

## Local Development

1. Copy `.env.example` to `.env` and populate placeholders as needed.
2. Install dependencies: `npm install`
3. Start the full-stack server on port 3000: `npm run dev`
4. Run automated tests: `npm test`
5. Build production frontend: `npm run build`

## Deployment & Architecture Guides

- [Supabase Setup & Migrations](docs/SUPABASE_DEPLOYMENT.md)
- [GitHub Pages & Actions Deployment](docs/GITHUB_DEPLOYMENT.md)
- [Universal API Reference](docs/API_REFERENCE.md)
- [Security Architecture](docs/SECURITY_ARCHITECTURE.md)

## Compliance Notice

No system guarantees 100% security. Do not enable Live Mode before completing legal review, KYC verification, dependency audits, and authorized payment provider onboarding. Never pool unrelated merchants' funds through a personal UPI account.
