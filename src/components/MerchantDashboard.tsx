import { useCallback, useEffect, useState } from 'react';
import {
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Moon,
  Plus,
  RefreshCw,
  RotateCcw,
  Sun,
  Webhook,
  BookOpen,
  ReceiptIndianRupee,
} from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { formatDateTime, formatInr, humanizeStatus, statusTextClass } from '../lib/format';
import type {
  ApiKeyRecord,
  AppView,
  AuthUser,
  MerchantRecord,
  MerchantWebsite,
  PaymentOrder,
  PaymentTransaction,
  RefundRequest,
  WebhookEndpoint,
  WebhookEvent,
} from '../types';

type MerchantTab = 'overview' | 'websites' | 'orders' | 'keys' | 'webhooks' | 'refunds';

interface MerchantDashboardProps {
  user: AuthUser;
  darkMode: boolean;
  onToggleTheme: () => void;
  onLogout: () => void;
  onOpenCheckout: (orderRef: string) => void;
  onNavigate: (view: AppView) => void;
}

interface DashboardPayload {
  merchant: MerchantRecord;
  stats: {
    totalOrders: number;
    verifiedTotalInr: number;
    pendingCount: number;
    activeWebhooks: number;
  };
  websites: MerchantWebsite[];
  apiKeys: ApiKeyRecord[];
  orders: PaymentOrder[];
  transactions: PaymentTransaction[];
  webhooks: WebhookEndpoint[];
  webhookEvents: WebhookEvent[];
  refunds: RefundRequest[];
}

export function MerchantDashboard({
  user,
  darkMode,
  onToggleTheme,
  onLogout,
  onOpenCheckout,
  onNavigate,
}: MerchantDashboardProps) {
  const [tab, setTab] = useState<MerchantTab>('overview');
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [oneTimeSecret, setOneTimeSecret] = useState<{ label: string; value: string; publicKey?: string } | null>(null);

  // Forms
  const [orderForm, setOrderForm] = useState({
    amountInr: '499',
    customerName: '',
    customerEmail: '',
    description: '',
    mode: 'TEST' as 'TEST' | 'LIVE',
  });
  const [siteForm, setSiteForm] = useState({ domainUrl: 'https://', displayName: '', callbackUrl: '' });
  const [hookUrl, setHookUrl] = useState('https://');
  const [refundForm, setRefundForm] = useState({ transactionId: '', amountInr: '', reason: '' });

  const showToast = (type: 'ok' | 'err', text: string) => {
    setFeedback({ type, text });
    setTimeout(() => setFeedback(null), 5000);
  };

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiRequest<DashboardPayload>('/api/internal/merchant/dashboard');
      setData(res);
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Unable to load merchant dashboard.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreateOrder = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiRequest<{ orderRef: string }>('/api/internal/merchant/orders', {
        method: 'POST',
        body: {
          amountInr: Number(orderForm.amountInr),
          customerName: orderForm.customerName,
          customerEmail: orderForm.customerEmail,
          description: orderForm.description || undefined,
          mode: orderForm.mode,
        },
      });
      setOrderForm({ amountInr: '499', customerName: '', customerEmail: '', description: '', mode: 'TEST' });
      showToast('ok', `Order ${res.orderRef} created.`);
      await loadData();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Could not create order.');
    }
  };

  const handleAddWebsite = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/internal/merchant/websites', { method: 'POST', body: siteForm });
      setSiteForm({ domainUrl: 'https://', displayName: '', callbackUrl: '' });
      showToast('ok', 'Website registered and pending verification.');
      await loadData();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Could not register website.');
    }
  };

  const handleRotateKey = async (mode: 'TEST' | 'LIVE') => {
    try {
      const res = await apiRequest<{ publicKey: string; secretKeyOnce: string }>('/api/internal/merchant/api-keys/rotate', {
        method: 'POST',
        body: { mode },
      });
      setOneTimeSecret({ label: `${mode} Secret API Key`, value: res.secretKeyOnce, publicKey: res.publicKey });
      await loadData();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Could not rotate API key.');
    }
  };

  const handleAddWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiRequest<{ signingSecretOnce: string }>('/api/internal/merchant/webhooks', {
        method: 'POST',
        body: { url: hookUrl },
      });
      setHookUrl('https://');
      setOneTimeSecret({ label: 'Webhook Signing Secret', value: res.signingSecretOnce });
      await loadData();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Webhook endpoint rejected.');
    }
  };

  const handleRequestRefund = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/internal/merchant/refunds', {
        method: 'POST',
        body: {
          transactionId: refundForm.transactionId,
          amountInr: Number(refundForm.amountInr),
          reason: refundForm.reason,
        },
      });
      setRefundForm({ transactionId: '', amountInr: '', reason: '' });
      showToast('ok', 'Refund request submitted for Super Admin review.');
      await loadData();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Refund request failed.');
    }
  };

  const handleRequestLive = async () => {
    try {
      await apiRequest('/api/internal/merchant/request-live-mode', { method: 'POST' });
      showToast('ok', 'Live Mode activation request submitted.');
      await loadData();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Request failed.');
    }
  };

  const navItems: Array<{ id: MerchantTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'orders', label: 'Orders & Payments', icon: ReceiptIndianRupee },
    { id: 'websites', label: 'Websites', icon: Globe },
    { id: 'keys', label: 'API Credentials', icon: KeyRound },
    { id: 'webhooks', label: 'Webhooks', icon: Webhook },
    { id: 'refunds', label: 'Refunds', icon: RotateCcw },
  ];

  const verifiedTxs = data?.transactions.filter((t) => t.status === 'SUCCESSFUL') ?? [];

  return (
    <div className="min-h-screen flex bg-[#F7F9FC] dark:bg-[#07101F] text-[#0A1628] dark:text-[#EEF3FA]">
      <aside className="hidden lg:flex w-60 shrink-0 flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1526]">
        <div className="h-16 px-6 flex items-center border-b border-slate-200 dark:border-slate-800">
          <span className="font-display text-lg font-bold tracking-tight">PAYNEX</span>
        </div>
        <nav className="flex-1 p-3 space-y-0.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2 text-sm rounded-md cursor-pointer whitespace-nowrap ${
                  tab === item.id
                    ? 'bg-[#0A1628] dark:bg-[#1D4ED8] text-white font-medium'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#132238]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => onNavigate('docs')}
            className="w-full flex items-center gap-3 px-3 py-2 text-sm rounded-md text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#132238] cursor-pointer whitespace-nowrap"
          >
            <BookOpen className="w-4 h-4 shrink-0" />
            <span>API Docs</span>
          </button>
        </nav>
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
          <p className="font-medium truncate">{data?.merchant.business_name ?? user.fullName}</p>
          <p className="text-slate-500 truncate">
            {data ? `${humanizeStatus(data.merchant.status)} · ${data.merchant.live_mode_enabled ? 'Live' : 'Test Mode'}` : 'Loading…'}
          </p>
          <div className="pt-2 flex items-center justify-between">
            <button type="button" onClick={onToggleTheme} className="inline-flex items-center gap-1.5 cursor-pointer">
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              <span>{darkMode ? 'Light' : 'Dark'}</span>
            </button>
            <button type="button" onClick={onLogout} className="inline-flex items-center gap-1.5 text-rose-700 dark:text-rose-400 hover:underline cursor-pointer">
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign out</span>
            </button>
          </div>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-6 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1526]">
          <h1 className="font-display text-lg font-semibold truncate">
            Merchant / {navItems.find((n) => n.id === tab)?.label}
          </h1>
          <button type="button" onClick={loadData} disabled={loading} className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 cursor-pointer">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </header>

        <main className="flex-1 p-6 lg:p-8 max-w-6xl w-full mx-auto space-y-6">
          {feedback && (
            <div role="status" className={`text-xs px-4 py-2.5 rounded-md border ${feedback.type === 'ok' ? 'bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900 text-emerald-800 dark:text-emerald-300' : 'bg-rose-50 dark:bg-rose-950/30 border-rose-200 dark:border-rose-900 text-rose-800 dark:text-rose-300'}`}>
              {feedback.text}
            </div>
          )}

          {data && tab === 'overview' && (
            <div className="space-y-6">
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
                  <p className="text-xs text-slate-500">Account Status</p>
                  <p className={`mt-2 text-lg font-semibold ${statusTextClass(data.merchant.status)}`}>{humanizeStatus(data.merchant.status)}</p>
                  <p className="text-xs text-slate-500 mt-1">{data.merchant.live_mode_enabled ? 'Live Mode Active' : 'Test Mode Only'}</p>
                </div>
                <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
                  <p className="text-xs text-slate-500">Payment Orders</p>
                  <p className="mt-2 font-mono tabular-nums text-2xl font-semibold">{data.stats.totalOrders}</p>
                </div>
                <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
                  <p className="text-xs text-slate-500">Pending Verification</p>
                  <p className="mt-2 font-mono tabular-nums text-2xl font-semibold">{data.stats.pendingCount}</p>
                </div>
                <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
                  <p className="text-xs text-slate-500">Verified Collection</p>
                  <p className="mt-2 font-mono tabular-nums text-2xl font-semibold">{formatInr(data.stats.verifiedTotalInr)}</p>
                </div>
              </div>

              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <h2 className="font-display text-base font-semibold">{data.merchant.business_name}</h2>
                  <p className="text-xs text-slate-500 mt-1">
                    {data.merchant.merchant_code} · {data.merchant.primary_website_url} · {data.merchant.business_category}
                  </p>
                  <p className="text-xs text-slate-500 mt-1">
                    KYC: {data.merchant.kyc_verified ? 'Verified' : 'Pending'} · Provider Onboarding: {data.merchant.provider_onboarding_complete ? 'Complete' : 'Pending'}
                  </p>
                </div>
                {data.merchant.status === 'APPROVED' && !data.merchant.live_mode_enabled && !data.merchant.live_mode_requested && (
                  <button type="button" onClick={handleRequestLive} className="px-4 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white cursor-pointer shrink-0">
                    Request Live Mode Activation
                  </button>
                )}
                {Boolean(data.merchant.live_mode_requested) && !data.merchant.live_mode_enabled && (
                  <span className="text-xs text-amber-700 dark:text-amber-400 font-medium">Live Mode request under review</span>
                )}
              </div>
            </div>
          )}

          {data && tab === 'orders' && (
            <div className="space-y-6">
              <form onSubmit={handleCreateOrder} className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
                <h2 className="font-display text-base font-semibold flex items-center gap-2">
                  <Plus className="w-4 h-4" />
                  <span>Create Payment Order</span>
                </h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  <input type="number" step="0.01" min="1" required placeholder="Amount (INR)" value={orderForm.amountInr} onChange={(e) => setOrderForm({ ...orderForm, amountInr: e.target.value })} className="px-3 py-2 text-sm font-mono tabular-nums rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                  <input type="text" required placeholder="Customer Name" value={orderForm.customerName} onChange={(e) => setOrderForm({ ...orderForm, customerName: e.target.value })} className="px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                  <input type="email" required placeholder="Customer Email" value={orderForm.customerEmail} onChange={(e) => setOrderForm({ ...orderForm, customerEmail: e.target.value })} className="px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                  <select value={orderForm.mode} onChange={(e) => setOrderForm({ ...orderForm, mode: e.target.value as 'TEST' | 'LIVE' })} className="px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]">
                    <option value="TEST">Test Mode</option>
                    <option value="LIVE" disabled={!data.merchant.live_mode_enabled}>Live Mode {data.merchant.live_mode_enabled ? '' : '(Locked)'}</option>
                  </select>
                </div>
                <div className="flex flex-col sm:flex-row gap-3">
                  <input type="text" placeholder="Invoice / order description (optional)" value={orderForm.description} onChange={(e) => setOrderForm({ ...orderForm, description: e.target.value })} className="flex-1 px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                  <button type="submit" className="px-5 py-2 text-sm font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer whitespace-nowrap">Generate Checkout Order</button>
                </div>
              </form>

              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="font-display text-base font-semibold">Orders ({data.orders.length})</h2>
                </div>
                {data.orders.length === 0 ? (
                  <p className="p-8 text-sm text-slate-500">Create your first payment order above to test the customer checkout flow.</p>
                ) : (
                  <table className="w-full text-sm text-left">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 bg-slate-50 dark:bg-[#0B1526]">
                      <tr>
                        <th className="py-3 px-4 font-medium">Order Ref</th>
                        <th className="py-3 px-4 font-medium">Customer</th>
                        <th className="py-3 px-4 font-medium text-right">Amount</th>
                        <th className="py-3 px-4 font-medium">Status</th>
                        <th className="py-3 px-4 font-medium text-right">Checkout</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {data.orders.map((ord) => (
                        <tr key={ord.id}>
                          <td className="py-3 px-4 font-mono text-xs">{ord.order_ref}</td>
                          <td className="py-3 px-4 text-xs">{ord.customer_name}</td>
                          <td className="py-3 px-4 font-mono tabular-nums text-right text-xs">{formatInr(ord.amount_inr)}</td>
                          <td className="py-3 px-4 text-xs"><span className={statusTextClass(ord.status)}>{humanizeStatus(ord.status)}</span> · {ord.mode}</td>
                          <td className="py-3 px-4 text-right">
                            <button type="button" onClick={() => onOpenCheckout(ord.order_ref)} className="text-xs text-[#1D4ED8] dark:text-blue-400 hover:underline cursor-pointer">Open Checkout</button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}

          {data && tab === 'websites' && (
            <div className="space-y-6">
              <form onSubmit={handleAddWebsite} className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 grid grid-cols-1 sm:grid-cols-3 gap-3">
                <input type="text" required placeholder="Storefront name" value={siteForm.displayName} onChange={(e) => setSiteForm({ ...siteForm, displayName: e.target.value })} className="px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                <input type="url" required placeholder="https://example.in" value={siteForm.domainUrl} onChange={(e) => setSiteForm({ ...siteForm, domainUrl: e.target.value })} className="px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                <button type="submit" className="px-4 py-2 text-sm font-medium rounded-md bg-[#1D4ED8] text-white cursor-pointer">Add Website</button>
              </form>
              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <table className="w-full text-sm text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                    <tr><th className="py-3 px-4 font-medium">Name</th><th className="py-3 px-4 font-medium">HTTPS Origin</th><th className="py-3 px-4 font-medium">Status</th></tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {data.websites.map((w) => (
                      <tr key={w.id}><td className="py-3 px-4">{w.display_name}</td><td className="py-3 px-4 font-mono text-xs">{w.domain_url}</td><td className="py-3 px-4 text-xs"><span className={statusTextClass(w.status)}>{humanizeStatus(w.status)}</span></td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {data && tab === 'keys' && (
            <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="font-display text-base font-semibold">API Credentials</h2>
                  <p className="text-xs text-slate-500 mt-1">Secret keys are hashed with SHA-256 on storage and shown strictly once during rotation.</p>
                </div>
                <div className="flex items-center gap-2">
                  <button type="button" onClick={() => handleRotateKey('TEST')} className="px-3 py-2 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 cursor-pointer">Rotate Test Key</button>
                  <button type="button" disabled={!data.merchant.live_mode_enabled} onClick={() => handleRotateKey('LIVE')} className="px-3 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white disabled:opacity-40 cursor-pointer">Rotate Live Key</button>
                </div>
              </div>
              <table className="w-full text-sm text-left">
                <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                  <tr><th className="py-2.5 pr-4 font-medium">Mode</th><th className="py-2.5 pr-4 font-medium">Public Key</th><th className="py-2.5 pr-4 font-medium">Secret Prefix</th><th className="py-2.5 font-medium">Status</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.apiKeys.map((k) => (
                    <tr key={k.id}>
                      <td className="py-3 pr-4 font-mono text-xs">{k.mode}</td>
                      <td className="py-3 pr-4 font-mono text-xs">{k.public_key}</td>
                      <td className="py-3 pr-4 font-mono text-xs">{k.secret_key_prefix}…</td>
                      <td className="py-3 text-xs"><span className={statusTextClass(k.status)}>{humanizeStatus(k.status)}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {data && tab === 'webhooks' && (
            <div className="space-y-6">
              <form onSubmit={handleAddWebhook} className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 flex flex-col sm:flex-row gap-3">
                <input type="url" required placeholder="https://your-site.in/api/paynex-webhook" value={hookUrl} onChange={(e) => setHookUrl(e.target.value)} className="flex-1 px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                <button type="submit" className="px-4 py-2 text-sm font-medium rounded-md bg-[#1D4ED8] text-white cursor-pointer whitespace-nowrap">Register Webhook</button>
              </form>
              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
                <h2 className="font-display text-base font-semibold">Registered Endpoints & Delivery History</h2>
                {data.webhooks.length === 0 ? (
                  <p className="text-sm text-slate-500">No webhook endpoints registered yet. Only public HTTPS destinations are accepted.</p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {data.webhooks.map((w) => (
                      <div key={w.id} className="py-3 flex justify-between gap-4">
                        <span className="font-mono">{w.url}</span>
                        <span className="text-slate-500">{w.signing_secret_prefix}…</span>
                      </div>
                    ))}
                  </div>
                )}
                {data.webhookEvents.length > 0 && (
                  <div className="pt-4 border-t border-slate-200 dark:border-slate-800 divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                    {data.webhookEvents.map((e) => (
                      <div key={e.id} className="py-2 flex items-center justify-between gap-4">
                        <span className="font-mono">{e.event_type} · {e.event_id}</span>
                        <span className={statusTextClass(e.delivery_status)}>{humanizeStatus(e.delivery_status)} · {formatDateTime(e.created_at)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {data && tab === 'refunds' && (
            <div className="space-y-6">
              <form onSubmit={handleRequestRefund} className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-3">
                <h2 className="font-display text-base font-semibold">Request Refund</h2>
                {verifiedTxs.length === 0 ? (
                  <p className="text-xs text-slate-500">No verified successful transactions are eligible for refund requests yet.</p>
                ) : (
                  <>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <select required value={refundForm.transactionId} onChange={(e) => setRefundForm({ ...refundForm, transactionId: e.target.value })} className="px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]">
                        <option value="">Select verified transaction…</option>
                        {verifiedTxs.map((t) => (
                          <option key={t.id} value={t.id}>{t.order_ref} · {formatInr(t.verified_amount_inr)}</option>
                        ))}
                      </select>
                      <input type="number" step="0.01" min="1" required placeholder="Refund amount (INR)" value={refundForm.amountInr} onChange={(e) => setRefundForm({ ...refundForm, amountInr: e.target.value })} className="px-3 py-2 text-sm font-mono tabular-nums rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                    </div>
                    <input type="text" required minLength={5} placeholder="Reason for refund" value={refundForm.reason} onChange={(e) => setRefundForm({ ...refundForm, reason: e.target.value })} className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                    <button type="submit" className="px-4 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white cursor-pointer">Submit Refund Request</button>
                  </>
                )}
              </form>
              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <table className="w-full text-sm text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                    <tr><th className="py-3 px-4 font-medium">Ref</th><th className="py-3 px-4 font-medium text-right">Amount</th><th className="py-3 px-4 font-medium">Status</th><th className="py-3 px-4 font-medium">Reason</th></tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {data.refunds.map((r) => (
                      <tr key={r.id}><td className="py-3 px-4 font-mono text-xs">{r.refund_ref}</td><td className="py-3 px-4 font-mono tabular-nums text-right text-xs">{formatInr(r.amount_inr)}</td><td className="py-3 px-4 text-xs"><span className={statusTextClass(r.status)}>{humanizeStatus(r.status)}</span></td><td className="py-3 px-4 text-xs">{r.reason}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </main>
      </div>

      {oneTimeSecret && (
        <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
          <div className="max-w-lg w-full bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
            <h3 className="font-display text-lg font-bold">{oneTimeSecret.label}</h3>
            <p className="text-xs text-slate-500">This secret is shown exactly once. Save it in your server secrets manager now.</p>
            <div className="p-3 rounded bg-slate-50 dark:bg-[#091222] border border-slate-200 dark:border-slate-800 font-mono text-xs break-all space-y-2">
              {oneTimeSecret.publicKey && <p>Public Key: {oneTimeSecret.publicKey}</p>}
              <p className="text-rose-700 dark:text-rose-400">Secret: {oneTimeSecret.value}</p>
            </div>
            <button type="button" onClick={() => setOneTimeSecret(null)} className="px-4 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white cursor-pointer">Done</button>
          </div>
        </div>
      )}
    </div>
  );
}
