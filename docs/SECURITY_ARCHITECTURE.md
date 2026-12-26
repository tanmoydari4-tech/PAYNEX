# Security Architecture Overview

- **Authentication**: Passwords hashed using `scrypt` with random 16-byte salts and constant-time comparison. Sessions use HS256 signed bearer tokens held strictly in JS memory, backed by revocable server-side session records (`jti`), 4-hour expiration, and logout-all support.
- **Admin Protection**: Supports an environment passcode override (`PAYNEX_ADMIN_PASSCODE`), inline one-time first-run claim when unset, account lockout after 5 consecutive failed attempts, and RFC 6238 TOTP authenticator MFA.
- **Authorization & Isolation**: Role enforcement occurs strictly server-side and in PostgreSQL RLS policies. Every merchant endpoint scopes queries to the authenticated user's `merchant_id`.
- **API & Webhook Security**: Merchant REST API requires public key, fresh Unix timestamp (±300s), HMAC-SHA256 signature over `${timestamp}.${rawBody}`, and idempotency keys for order creation. Outbound destinations enforce HTTPS and block private, loopback, and link-local IP ranges; webhook dispatchers disable redirects.
- **File Uploads & Exports**: Payment proof screenshots verify magic bytes, MIME allowlist (`image/png`, `image/jpeg`, `image/webp`), and 2 MB cap. CSV exports neutralize spreadsheet formula injection prefixes.
- **Payment Integrity**: QR generation never marks an order paid. Customer UTRs are unique-constrained and remain `PENDING` until explicit bank statement verification. Automatic verification stays disabled without licensed provider credentials.
