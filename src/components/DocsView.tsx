const ENDPOINTS = [
  { method: 'POST', path: '/api/v1/merchant/register', auth: 'Public (rate-limited)', desc: 'Registers a business website in PENDING status and issues one-time TEST credentials.' },
  { method: 'POST', path: '/api/v1/payment/create', auth: 'API Key + HMAC + Idempotency-Key', desc: 'Creates an expiring INR payment order with unique payment reference and checkout path.' },
  { method: 'GET', path: '/api/v1/payment/status?orderRef=...', auth: 'API Key + HMAC', desc: 'Returns current verified server-side status for an order owned by the authenticated merchant.' },
  { method: 'POST', path: '/api/v1/payment/verify', auth: 'API Key + HMAC', desc: 'Runs authorized provider reconciliation when credentials exist; returns 503 when disabled.' },
  { method: 'POST', path: '/api/v1/payment/cancel', auth: 'API Key + HMAC', desc: 'Cancels an unverified order and queues a signed payment.cancelled webhook event.' },
  { method: 'POST', path: '/api/v1/webhook/register', auth: 'API Key + HMAC', desc: 'Registers a public HTTPS webhook endpoint (blocks private, loopback, and link-local hosts).' },
  { method: 'POST', path: '/api/v1/refund/request', auth: 'API Key + HMAC', desc: 'Submits a refund request strictly capped by the remaining verified transaction balance.' },
  { method: 'GET', path: '/api/v1/merchant/transactions', auth: 'API Key + HMAC', desc: 'Lists transactions isolated strictly to the calling merchant.' },
];

export function DocsView() {
  return (
    <main className="min-h-[calc(100vh-4rem)] bg-[#F7F9FC] dark:bg-[#07101F] py-12 px-6">
      <div className="max-w-5xl mx-auto space-y-10">
        <div className="max-w-2xl">
          <p className="text-xs text-slate-500 dark:text-slate-400">Integration Documentation</p>
          <h1 className="mt-2 font-display text-3xl font-bold tracking-tight text-[#0A1628] dark:text-white">
            Universal Payment API Reference
          </h1>
          <p className="mt-3 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            Every merchant request must be signed server-side using HMAC-SHA256 with a fresh Unix timestamp (within 300 seconds) and unique Idempotency-Key for mutating payment creation requests. Never place secret API keys in browser code.
          </p>
        </div>

        <section className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <h2 className="font-display text-base font-semibold">REST API Endpoints</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 bg-slate-50 dark:bg-[#0B1526]">
                <tr>
                  <th className="py-3 px-4 font-medium">Method</th>
                  <th className="py-3 px-4 font-medium">Endpoint</th>
                  <th className="py-3 px-4 font-medium">Authentication</th>
                  <th className="py-3 px-4 font-medium">Purpose</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {ENDPOINTS.map((ep) => (
                  <tr key={ep.path}>
                    <td className="py-3 px-4 font-mono text-xs font-semibold text-[#1D4ED8] dark:text-blue-400">{ep.method}</td>
                    <td className="py-3 px-4 font-mono text-xs whitespace-nowrap">{ep.path}</td>
                    <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-300">{ep.auth}</td>
                    <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-300">{ep.desc}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
          <h2 className="font-display text-base font-semibold">Signing Requests (Node.js server-side example)</h2>
          <pre className="p-4 rounded-md bg-[#0A1628] text-slate-100 text-xs overflow-x-auto leading-relaxed font-mono">
{`import crypto from 'node:crypto';

const secretHash = crypto.createHash('sha256').update(process.env.PAYNEX_SECRET_KEY).digest('hex');
const timestamp = Math.floor(Date.now() / 1000).toString();
const body = JSON.stringify({
  amountInr: 1499.0,
  customerName: 'Aarav Mehta',
  customerEmail: 'aarav@example.in',
  description: 'Annual SaaS plan'
});

const signature = crypto
  .createHmac('sha256', secretHash)
  .update(\`\${timestamp}.\${body}\`)
  .digest('hex');

const res = await fetch('https://your-paynex-host/api/v1/payment/create', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'X-PAYNEX-Public-Key': process.env.PAYNEX_PUBLIC_KEY,
    'X-PAYNEX-Timestamp': timestamp,
    'X-PAYNEX-Signature': signature,
    'Idempotency-Key': crypto.randomUUID(),
  },
  body,
});`}
          </pre>
        </section>

        <section className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-3">
          <h2 className="font-display text-base font-semibold">Webhook Events & Verification</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Supported events: <span className="font-mono text-xs">payment.pending · payment.success · payment.failed · payment.cancelled · refund.completed</span>
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Every outbound event includes X-PAYNEX-Event-Id, X-PAYNEX-Timestamp, and X-PAYNEX-Signature (HMAC-SHA256). Always verify signatures using a constant-time comparison, enforce timestamp freshness, and deduplicate by event ID before fulfilling orders.
          </p>
        </section>
      </div>
    </main>
  );
}
