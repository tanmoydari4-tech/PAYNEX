# PAYNEX Universal Payment API Reference

All merchant endpoints require HTTPS in production and authenticate server-to-server requests with:

- `X-PAYNEX-Public-Key`: Merchant public API key (`pk_test_...` or `pk_live_...`)
- `X-PAYNEX-Timestamp`: Current Unix timestamp in seconds (must be within ±300s)
- `X-PAYNEX-Signature`: Hex HMAC-SHA256 of `${timestamp}.${rawBody}` keyed with `sha256(secretKey)`
- `Idempotency-Key`: Required unique string (8–128 chars) on `POST /api/v1/payment/create`

## Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/merchant/register` | Public merchant registration (starts `PENDING`, issues one-time TEST credentials). |
| `POST` | `/api/v1/payment/create` | Creates an expiring INR order and unique payment reference. |
| `GET` | `/api/v1/payment/status?orderRef=...` | Fetches server-verified status for an order owned by the calling merchant. |
| `POST` | `/api/v1/payment/verify` | Authorized provider reconciliation (returns `503` when no provider credentials exist). |
| `POST` | `/api/v1/payment/cancel` | Cancels an unverified order and enqueues a signed `payment.cancelled` event. |
| `POST` | `/api/v1/webhook/register` | Registers a public HTTPS webhook endpoint (blocks private/loopback/link-local hosts). |
| `POST` | `/api/v1/refund/request` | Requests a refund capped against remaining verified INR balance. |
| `GET` | `/api/v1/merchant/transactions` | Lists transactions strictly owned by the authenticated merchant. |

## Webhook Events

- `payment.pending`
- `payment.success`
- `payment.failed`
- `payment.cancelled`
- `refund.completed`
