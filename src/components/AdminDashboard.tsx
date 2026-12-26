import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  BarChart3,
  CheckCircle2,
  Download,
  FileText,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Moon,
  QrCode,
  RefreshCw,
  RotateCcw,
  ScrollText,
  Settings,
  ShieldAlert,
  Store,
  Sun,
  Webhook,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { apiRequest, ApiError, downloadAuthenticatedCsv } from '../lib/api';
import { formatDateTime, formatInr, humanizeStatus, statusTextClass } from '../lib/format';
import type {
  AdminStats,
  ApiKeyRecord,
  AuditLogEntry,
  AuthUser,
  CentralUpiConfig,
  MerchantRecord,
  PaymentOrder,
  PaymentProviderRecord,
  PaymentTransaction,
  RefundRequest,
  SecurityEvent,
  WebhookEndpoint,
  WebhookEvent,
} from '../types';

type AdminTab =
  | 'dashboard'
  | 'merchants'
  | 'payments'
  | 'upi'
  | 'verification'
  | 'providers'
  | 'refunds'
  | 'apikeys'
  | 'webhooks'
  | 'reports'
  | 'security'
  | 'audit'
  | 'settings';

interface AdminDashboardProps {
  user: AuthUser;
  darkMode: boolean;
  onToggleTheme: () => void;
  onLogout: (allSessions?: boolean) => void;
  onOpenCheckout: (orderRef: string) => void;
  onMfaUpdated: (enabled: boolean) => void;
}

const NAV_ITEMS: Array<{ id: AdminTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'merchants', label: 'Merchants', icon: Store },
  { id: 'payments', label: 'Payments', icon: BarChart3 },
  { id: 'upi', label: 'UPI Config', icon: QrCode },
  { id: 'verification', label: 'Manual Verify', icon: CheckCircle2 },
  { id: 'providers', label: 'Providers', icon: RefreshCw },
  { id: 'refunds', label: 'Refunds', icon: RotateCcw },
  { id: 'apikeys', label: 'API Keys', icon: KeyRound },
  { id: 'webhooks', label: 'Webhooks', icon: Webhook },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'security', label: 'Security Center', icon: ShieldAlert },
  { id: 'audit', label: 'Audit Logs', icon: ScrollText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function AdminDashboard({
  user,
  darkMode,
  onToggleTheme,
  onLogout,
  onOpenCheckout,
  onMfaUpdated,
}: AdminDashboardProps) {
  const [tab, setTab] = useState<AdminTab>('dashboard');
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [stats, setStats] = useState<AdminStats | null>(null);
  const [merchants, setMerchants] = useState<MerchantRecord[]>([]);
  const [orders, setOrders] = useState<PaymentOrder[]>([]);
  const [transactions, setTransactions] = useState<PaymentTransaction[]>([]);
  const [upiConfig, setUpiConfig] = useState<CentralUpiConfig | null>(null);
  const [providers, setProviders] = useState<PaymentProviderRecord[]>([]);
  const [envReady, setEnvReady] = useState({ credentialsConfigured: false, webhookSecretConfigured: false });
  const [apiKeys, setApiKeys] = useState<ApiKeyRecord[]>([]);
  const [webhooks, setWebhooks] = useState<{ endpoints: WebhookEndpoint[]; events: WebhookEvent[] }>({
    endpoints: [],
    events: [],
  });
  const [refunds, setRefunds] = useState<RefundRequest[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEvent[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [settings, setSettings] = useState<Array<{ key: string; value: string; description: string; updated_at: string }>>([]);

  // Filters & Pagination
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [merchantFilter, setMerchantFilter] = useState('ALL');
  const [dateFrom, setDateFrom] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 10;

  // One-time revealed live key modal
  const [revealedLiveKey, setRevealedLiveKey] = useState<{ publicKey: string; secretKey: string } | null>(null);

  // Manual verification form state
  const [verifyTarget, setVerifyTarget] = useState<PaymentTransaction | null>(null);
  const [verifyDecision, setVerifyDecision] = useState<'VERIFIED_MATCH' | 'REJECTED_MISMATCH' | 'REJECTED_NOT_FOUND' | 'REJECTED_DUPLICATE'>('VERIFIED_MATCH');
  const [amountMatched, setAmountMatched] = useState(false);
  const [orderRefMatched, setOrderRefMatched] = useState(false);
  const [bankStatementRef, setBankStatementRef] = useState('');
  const [verifyNotes, setVerifyNotes] = useState('');
  const [screenshotModalUrl, setScreenshotModalUrl] = useState<string | null>(null);

  // UPI form state
  const [upiForm, setUpiForm] = useState({
    upiId: '',
    displayName: '',
    instructions: '',
    minAmountInr: '1',
    maxAmountInr: '100000',
    isActive: true,
  });

  // Refund completion modal
  const [refundTarget, setRefundTarget] = useState<RefundRequest | null>(null);
  const [refundStatusNext, setRefundStatusNext] = useState<'APPROVED' | 'REJECTED' | 'PROCESSING' | 'COMPLETED' | 'FAILED'>('APPROVED');
  const [providerRefundRef, setProviderRefundRef] = useState('');
  const [refundNotes, setRefundNotes] = useState('');

  // MFA enrollment state
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; qrDataUrl: string } | null>(null);
  const [mfaVerifyCode, setMfaVerifyCode] = useState('');

  const showToast = (type: 'ok' | 'err', text: string) => {
    setFeedback({ type, text });
    setTimeout(() => setFeedback(null), 5000);
  };

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [ov, mRes, oRes, tRes, uRes, pRes, kRes, wRes, rRes, sRes, aRes, stRes] = await Promise.all([
        apiRequest<AdminStats>('/api/internal/admin/overview'),
        apiRequest<{ merchants: MerchantRecord[] }>('/api/internal/admin/merchants'),
        apiRequest<{ orders: PaymentOrder[] }>('/api/internal/admin/orders'),
        apiRequest<{ transactions: PaymentTransaction[] }>('/api/internal/admin/transactions'),
        apiRequest<{ config: CentralUpiConfig }>('/api/internal/admin/upi-config'),
        apiRequest<{ providers: PaymentProviderRecord[]; envReady: { credentialsConfigured: boolean; webhookSecretConfigured: boolean } }>('/api/internal/admin/providers'),
        apiRequest<{ keys: ApiKeyRecord[] }>('/api/internal/admin/api-keys'),
        apiRequest<{ endpoints: WebhookEndpoint[]; events: WebhookEvent[] }>('/api/internal/admin/webhooks'),
        apiRequest<{ refunds: RefundRequest[] }>('/api/internal/admin/refunds'),
        apiRequest<{ events: SecurityEvent[] }>('/api/internal/admin/security'),
        apiRequest<{ logs: AuditLogEntry[] }>('/api/internal/admin/audit-logs'),
        apiRequest<{ settings: Array<{ key: string; value: string; description: string; updated_at: string }> }>('/api/internal/admin/settings'),
      ]);
      setStats(ov);
      setMerchants(mRes.merchants);
      setOrders(oRes.orders);
      setTransactions(tRes.transactions);
      setUpiConfig(uRes.config);
      if (uRes.config) {
        setUpiForm({
          upiId: uRes.config.upi_id,
          displayName: uRes.config.display_name,
          instructions: uRes.config.instructions,
          minAmountInr: String(uRes.config.min_amount_inr),
          maxAmountInr: String(uRes.config.max_amount_inr),
          isActive: Boolean(uRes.config.is_active),
        });
      }
      setProviders(pRes.providers);
      setEnvReady(pRes.envReady);
      setApiKeys(kRes.keys);
      setWebhooks(wRes);
      setRefunds(rRes.refunds);
      setSecurityEvents(sRes.events);
      setAuditLogs(aRes.logs);
      setSettings(stRes.settings);
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Failed to refresh admin data.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const filteredTransactions = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return transactions.filter((tx) => {
      if (statusFilter !== 'ALL' && tx.status !== statusFilter) return false;
      if (merchantFilter !== 'ALL' && tx.merchant_id !== merchantFilter) return false;
      if (dateFrom && tx.created_at.slice(0, 10) < dateFrom) return false;
      if (q) {
        const hay = `${tx.order_ref ?? ''} ${tx.utr_reference ?? ''} ${tx.merchant_name ?? ''} ${tx.customer_name ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [transactions, searchTerm, statusFilter, merchantFilter, dateFrom]);

  const totalPages = Math.max(1, Math.ceil(filteredTransactions.length / pageSize));
  const pagedTransactions = filteredTransactions.slice((page - 1) * pageSize, page * pageSize);
  const pendingTransactions = transactions.filter((t) => t.status === 'PENDING');

  const handleMerchantAction = async (id: string, action: string) => {
    try {
      const res = await apiRequest<{ ok: boolean; liveKeyOnce?: { publicKey: string; secretKey: string } }>(
        `/api/internal/admin/merchants/${id}/action`,
        { method: 'POST', body: { action } }
      );
      if (res.liveKeyOnce) {
        setRevealedLiveKey(res.liveKeyOnce);
      }
      showToast('ok', `Merchant updated (${humanizeStatus(action)}).`);
      await loadAll();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Action failed.');
    }
  };

  const handleManualVerificationSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!verifyTarget) return;
    try {
      await apiRequest('/api/internal/admin/verifications/manual', {
        method: 'POST',
        body: {
          transactionId: verifyTarget.id,
          decision: verifyDecision,
          amountMatched,
          orderRefMatched,
          bankStatementRef: bankStatementRef.trim() || undefined,
          notes: verifyNotes.trim() || undefined,
        },
      });
      showToast('ok', `Verification recorded for ${verifyTarget.order_ref}.`);
      setVerifyTarget(null);
      setAmountMatched(false);
      setOrderRefMatched(false);
      setBankStatementRef('');
      setVerifyNotes('');
      await loadAll();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Verification failed.');
    }
  };

  const handleViewScreenshot = async (txId: string) => {
    try {
      const res = await apiRequest<{ dataUrl: string }>(`/api/internal/admin/transactions/${txId}/screenshot`);
      setScreenshotModalUrl(res.dataUrl);
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Could not load attachment.');
    }
  };

  const handleSaveUpi = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/internal/admin/upi-config', {
        method: 'PUT',
        body: {
          upiId: upiForm.upiId,
          displayName: upiForm.displayName,
          instructions: upiForm.instructions,
          minAmountInr: Number(upiForm.minAmountInr),
          maxAmountInr: Number(upiForm.maxAmountInr),
          isActive: upiForm.isActive,
        },
      });
      showToast('ok', 'Central PAYNEX UPI configuration saved.');
      await loadAll();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Failed to update UPI configuration.');
    }
  };

  const handleRevokeKey = async (id: string) => {
    try {
      await apiRequest(`/api/internal/admin/api-keys/${id}/revoke`, { method: 'POST' });
      showToast('ok', 'API key revoked.');
      await loadAll();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Could not revoke key.');
    }
  };

  const handleRefundUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!refundTarget) return;
    try {
      await apiRequest(`/api/internal/admin/refunds/${refundTarget.id}/status`, {
        method: 'POST',
        body: {
          status: refundStatusNext,
          providerRefundRef: providerRefundRef.trim() || undefined,
          reviewNotes: refundNotes.trim() || undefined,
        },
      });
      showToast('ok', `Refund ${refundTarget.refund_ref} updated to ${humanizeStatus(refundStatusNext)}.`);
      setRefundTarget(null);
      setProviderRefundRef('');
      setRefundNotes('');
      await loadAll();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Refund update failed.');
    }
  };

  const handleSettingSave = async (key: string, value: string) => {
    try {
      await apiRequest('/api/internal/admin/settings', { method: 'PUT', body: { key, value } });
      showToast('ok', `Saved setting ${key}.`);
      await loadAll();
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Could not update setting.');
    }
  };

  const handleStartMfaEnroll = async () => {
    try {
      const res = await apiRequest<{ secret: string; qrDataUrl: string }>('/api/internal/auth/mfa/enroll', {
        method: 'POST',
      });
      setMfaSetup({ secret: res.secret, qrDataUrl: res.qrDataUrl });
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Could not initialize MFA enrollment.');
    }
  };

  const handleVerifyMfaEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await apiRequest('/api/internal/auth/mfa/verify', {
        method: 'POST',
        body: { code: mfaVerifyCode },
      });
      setMfaSetup(null);
      setMfaVerifyCode('');
      onMfaUpdated(true);
      showToast('ok', 'Authenticator MFA is now active on your Super Admin account.');
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Verification code did not match.');
    }
  };

  const handleExportCsv = async () => {
    try {
      await downloadAuthenticatedCsv('/api/internal/admin/export/transactions.csv', 'paynex-transactions.csv');
      showToast('ok', 'Exported sanitized transactions CSV.');
    } catch (err) {
      showToast('err', err instanceof ApiError ? err.message : 'Export failed.');
    }
  };

  return (
    <div className="min-h-screen flex bg-[#F7F9FC] dark:bg-[#07101F] text-[#0A1628] dark:text-[#EEF3FA]">
      {/* Sidebar */}
      <aside className="hidden lg:flex w-60 shrink-0 flex-col border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1526]">
        <div className="h-16 px-6 flex items-center border-b border-slate-200 dark:border-slate-800">
          <span className="font-display text-lg font-bold tracking-tight text-[#0A1628] dark:text-white">PAYNEX</span>
        </div>

        <nav className="flex-1 overflow-y-auto p-3 space-y-0.5" aria-label="Admin modules">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2 text-sm rounded-md transition-colors text-left cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-[#0A1628] dark:bg-[#1D4ED8] text-white font-medium'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#132238] hover:text-[#0A1628] dark:hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
          <p className="font-medium text-[#0A1628] dark:text-white truncate">{user.fullName}</p>
          <p className="text-slate-500 dark:text-slate-400 truncate">Super Admin · {user.mfaEnabled ? 'MFA on' : 'MFA off'}</p>
          <div className="pt-2 flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={onToggleTheme}
              className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 hover:text-[#0A1628] dark:hover:text-white cursor-pointer"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              <span>{darkMode ? 'Light' : 'Dark'}</span>
            </button>
            <button
              type="button"
              onClick={() => onLogout(false)}
              className="inline-flex items-center gap-1.5 text-rose-700 dark:text-rose-400 hover:underline cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign out</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 px-6 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1526]">
          <div className="min-w-0 flex items-center gap-3">
            <h1 className="font-display text-lg font-semibold text-[#0A1628] dark:text-white truncate">
              Super Admin / {NAV_ITEMS.find((n) => n.id === tab)?.label}
            </h1>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={loadAll}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-[#132238] cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        </header>

        {/* Mobile navigation strip */}
        <div className="lg:hidden overflow-x-auto border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1526] px-4 py-2 flex gap-1">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`px-3 py-1.5 text-xs rounded-md whitespace-nowrap shrink-0 cursor-pointer ${
                tab === item.id
                  ? 'bg-[#0A1628] dark:bg-[#1D4ED8] text-white font-medium'
                  : 'text-slate-600 dark:text-slate-300'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <main className="flex-1 p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-6">
          {feedback && (
            <div
              role="status"
              className={`text-xs px-4 py-2.5 rounded-md border ${
                feedback.type === 'ok'
                  ? 'bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900 text-emerald-800 dark:text-emerald-300'
                  : 'bg-rose-50 dark:bg-rose-950/30 border-rose-200 dark:border-rose-900 text-rose-800 dark:text-rose-300'
              }`}
            >
              {feedback.text}
            </div>
          )}

          {/* TAB: DASHBOARD */}
          {tab === 'dashboard' && stats && (
            <div className="space-y-8">
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                {[
                  { label: 'Total Merchants', value: String(stats.totalMerchants), sub: `${stats.pendingMerchants} pending · ${stats.activeMerchants} active` },
                  { label: 'Total Orders', value: String(stats.totalOrders), sub: `${stats.successfulTransactions} verified` },
                  { label: 'Pending / Failed', value: `${stats.pendingTransactions} / ${stats.failedTransactions}`, sub: 'Transactions awaiting or failed' },
                  { label: 'Verified Collection', value: formatInr(stats.verifiedCollectionInr), sub: 'Bank-confirmed INR total' },
                ].map((kpi) => (
                  <div key={kpi.label} className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-5">
                    <p className="text-xs text-slate-500 dark:text-slate-400">{kpi.label}</p>
                    <p className="mt-2 font-mono tabular-nums text-2xl font-semibold text-[#0A1628] dark:text-white">{kpi.value}</p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{kpi.sub}</p>
                  </div>
                ))}
              </div>

              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6">
                <div className="flex items-center justify-between mb-6">
                  <div>
                    <h2 className="font-display text-base font-semibold text-[#0A1628] dark:text-white">
                      7-day verified collection activity
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Calculated strictly from bank-verified INR transactions in the database.
                    </p>
                  </div>
                </div>
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={stats.dailySeries}>
                      <CartesianGrid strokeDasharray="3 3" stroke={darkMode ? '#1E293B' : '#E2E8F0'} />
                      <XAxis dataKey="date" tick={{ fontSize: 12, fill: darkMode ? '#94A3B8' : '#64748B' }} />
                      <YAxis tick={{ fontSize: 12, fill: darkMode ? '#94A3B8' : '#64748B' }} />
                      <Tooltip
                        formatter={(val) => [formatInr(Number(val)), 'Verified INR']}
                        contentStyle={{
                          backgroundColor: darkMode ? '#0F1B30' : '#FFFFFF',
                          borderColor: darkMode ? '#1E293B' : '#E2E8F0',
                          fontSize: '12px',
                        }}
                      />
                      <Bar dataKey="verifiedInr" fill="#1D4ED8" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6">
                <h2 className="font-display text-base font-semibold text-[#0A1628] dark:text-white mb-4">
                  Recent verification queue
                </h2>
                {pendingTransactions.length === 0 ? (
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    No transactions are awaiting manual bank-statement verification.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm text-left">
                      <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                        <tr>
                          <th className="py-2.5 pr-4 font-medium">Order Ref</th>
                          <th className="py-2.5 pr-4 font-medium">Merchant</th>
                          <th className="py-2.5 pr-4 font-medium">UTR Reference</th>
                          <th className="py-2.5 pr-4 font-medium text-right">Amount</th>
                          <th className="py-2.5 font-medium text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {pendingTransactions.slice(0, 5).map((tx) => (
                          <tr key={tx.id}>
                            <td className="py-3 pr-4 font-mono text-xs">{tx.order_ref}</td>
                            <td className="py-3 pr-4">{tx.merchant_name}</td>
                            <td className="py-3 pr-4 font-mono text-xs">{tx.utr_reference}</td>
                            <td className="py-3 pr-4 font-mono tabular-nums text-right">{formatInr(tx.submitted_amount_inr)}</td>
                            <td className="py-3 text-right">
                              <button
                                type="button"
                                onClick={() => {
                                  setVerifyTarget(tx);
                                  setTab('verification');
                                }}
                                className="text-xs font-medium text-[#1D4ED8] dark:text-blue-400 hover:underline cursor-pointer"
                              >
                                Review
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB: MERCHANTS */}
          {tab === 'merchants' && (
            <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                <h2 className="font-display text-base font-semibold">Registered Merchants</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Live Mode stays locked until a merchant is Approved, KYC-verified, and onboarded with an authorized provider.
                </p>
              </div>
              {merchants.length === 0 ? (
                <div className="p-8 text-sm text-slate-500 dark:text-slate-400">
                  No merchant websites have registered yet. Public registrations will appear here in Pending status.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm text-left">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-[#0B1526]">
                      <tr>
                        <th className="py-3 px-4 font-medium">Business & Website</th>
                        <th className="py-3 px-4 font-medium">Owner / Email</th>
                        <th className="py-3 px-4 font-medium">Status</th>
                        <th className="py-3 px-4 font-medium">Compliance</th>
                        <th className="py-3 px-4 font-medium text-right">Controls</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {merchants.map((m) => (
                        <tr key={m.id}>
                          <td className="py-3 px-4">
                            <p className="font-medium text-[#0A1628] dark:text-white">{m.business_name}</p>
                            <p className="text-xs font-mono text-slate-500 dark:text-slate-400">{m.primary_website_url}</p>
                          </td>
                          <td className="py-3 px-4">
                            <p className="text-xs font-medium">{m.owner_name}</p>
                            <p className="text-xs text-slate-500 dark:text-slate-400">{m.email}</p>
                          </td>
                          <td className="py-3 px-4 text-xs">
                            <span className={statusTextClass(m.status)}>{humanizeStatus(m.status)}</span>
                            <span className="text-slate-400"> · </span>
                            <span>{m.live_mode_enabled ? 'Live' : 'Test'}</span>
                          </td>
                          <td className="py-3 px-4 text-xs text-slate-600 dark:text-slate-300">
                            KYC: {m.kyc_verified ? 'Verified' : 'Pending'} · Provider: {m.provider_onboarding_complete ? 'Ready' : 'Pending'}
                          </td>
                          <td className="py-3 px-4 text-right">
                            <div className="inline-flex flex-wrap justify-end gap-2 text-xs">
                              {m.status !== 'APPROVED' && (
                                <button type="button" onClick={() => handleMerchantAction(m.id, 'APPROVE')} className="text-emerald-700 dark:text-emerald-400 font-medium hover:underline cursor-pointer">Approve</button>
                              )}
                              {m.status === 'PENDING' && (
                                <button type="button" onClick={() => handleMerchantAction(m.id, 'REJECT')} className="text-rose-700 dark:text-rose-400 font-medium hover:underline cursor-pointer">Reject</button>
                              )}
                              {m.status === 'APPROVED' && (
                                <button type="button" onClick={() => handleMerchantAction(m.id, 'SUSPEND')} className="text-rose-700 dark:text-rose-400 font-medium hover:underline cursor-pointer">Suspend</button>
                              )}
                              {!m.kyc_verified && (
                                <button type="button" onClick={() => handleMerchantAction(m.id, 'VERIFY_KYC')} className="text-[#1D4ED8] dark:text-blue-400 font-medium hover:underline cursor-pointer">Verify KYC</button>
                              )}
                              {!m.provider_onboarding_complete && (
                                <button type="button" onClick={() => handleMerchantAction(m.id, 'COMPLETE_PROVIDER_ONBOARDING')} className="text-[#1D4ED8] dark:text-blue-400 font-medium hover:underline cursor-pointer">Mark Provider Ready</button>
                              )}
                              {m.status === 'APPROVED' && Boolean(m.kyc_verified) && Boolean(m.provider_onboarding_complete) && !m.live_mode_enabled && (
                                <button type="button" onClick={() => handleMerchantAction(m.id, 'ENABLE_LIVE_MODE')} className="text-emerald-700 dark:text-emerald-400 font-medium hover:underline cursor-pointer">Enable Live</button>
                              )}
                              {Boolean(m.live_mode_enabled) && (
                                <button type="button" onClick={() => handleMerchantAction(m.id, 'DISABLE_LIVE_MODE')} className="text-amber-700 dark:text-amber-400 font-medium hover:underline cursor-pointer">Disable Live</button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* TAB: PAYMENTS */}
          {tab === 'payments' && (
            <div className="space-y-6">
              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                <input
                  type="search"
                  placeholder="Search order ref, UTR, merchant…"
                  value={searchTerm}
                  onChange={(e) => {
                    setSearchTerm(e.target.value);
                    setPage(1);
                  }}
                  className="px-3 py-2 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
                />
                <select
                  value={statusFilter}
                  onChange={(e) => {
                    setStatusFilter(e.target.value);
                    setPage(1);
                  }}
                  className="px-3 py-2 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
                >
                  <option value="ALL">All Statuses</option>
                  <option value="PENDING">Pending</option>
                  <option value="SUCCESSFUL">Successful</option>
                  <option value="FAILED">Failed</option>
                </select>
                <select
                  value={merchantFilter}
                  onChange={(e) => {
                    setMerchantFilter(e.target.value);
                    setPage(1);
                  }}
                  className="px-3 py-2 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
                >
                  <option value="ALL">All Merchants</option>
                  {merchants.map((m) => (
                    <option key={m.id} value={m.id}>{m.business_name}</option>
                  ))}
                </select>
                <input
                  type="date"
                  value={dateFrom}
                  onChange={(e) => {
                    setDateFrom(e.target.value);
                    setPage(1);
                  }}
                  className="px-3 py-2 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
                />
              </div>

              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                  <h2 className="font-display text-base font-semibold">Transactions ({filteredTransactions.length})</h2>
                  <div className="text-xs text-slate-500 dark:text-slate-400">Page {page} of {totalPages}</div>
                </div>
                {pagedTransactions.length === 0 ? (
                  <p className="p-8 text-sm text-slate-500 dark:text-slate-400">No matching transactions found.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm text-left">
                      <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-[#0B1526]">
                        <tr>
                          <th className="py-3 px-4 font-medium">Order Ref</th>
                          <th className="py-3 px-4 font-medium">Merchant</th>
                          <th className="py-3 px-4 font-medium">UTR</th>
                          <th className="py-3 px-4 font-medium text-right">Submitted</th>
                          <th className="py-3 px-4 font-medium text-right">Verified</th>
                          <th className="py-3 px-4 font-medium">Status</th>
                          <th className="py-3 px-4 font-medium text-right">Checkout</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {pagedTransactions.map((tx) => (
                          <tr key={tx.id}>
                            <td className="py-3 px-4 font-mono text-xs">{tx.order_ref}</td>
                            <td className="py-3 px-4 text-xs">{tx.merchant_name}</td>
                            <td className="py-3 px-4 font-mono text-xs">{tx.utr_reference ?? '—'}</td>
                            <td className="py-3 px-4 font-mono tabular-nums text-right text-xs">{formatInr(tx.submitted_amount_inr)}</td>
                            <td className="py-3 px-4 font-mono tabular-nums text-right text-xs">{tx.verified_amount_inr ? formatInr(tx.verified_amount_inr) : '—'}</td>
                            <td className="py-3 px-4 text-xs"><span className={statusTextClass(tx.status)}>{humanizeStatus(tx.status)}</span></td>
                            <td className="py-3 px-4 text-right">
                              {tx.order_ref && (
                                <button type="button" onClick={() => onOpenCheckout(tx.order_ref!)} className="text-xs text-[#1D4ED8] dark:text-blue-400 hover:underline cursor-pointer">
                                  Open
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                <div className="px-6 py-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2">
                  <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="px-3 py-1 text-xs border border-slate-300 dark:border-slate-700 rounded disabled:opacity-40 cursor-pointer">Previous</button>
                  <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="px-3 py-1 text-xs border border-slate-300 dark:border-slate-700 rounded disabled:opacity-40 cursor-pointer">Next</button>
                </div>
              </div>

              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="font-display text-base font-semibold">Recent Orders ({orders.length})</h2>
                </div>
                {orders.length === 0 ? (
                  <p className="p-8 text-sm text-slate-500 dark:text-slate-400">No payment orders created yet.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm text-left">
                      <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-[#0B1526]">
                        <tr>
                          <th className="py-3 px-4 font-medium">Order Ref</th>
                          <th className="py-3 px-4 font-medium">Merchant</th>
                          <th className="py-3 px-4 font-medium">Customer</th>
                          <th className="py-3 px-4 font-medium text-right">Amount</th>
                          <th className="py-3 px-4 font-medium">Status</th>
                          <th className="py-3 px-4 font-medium text-right">Checkout</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {orders.slice(0, 20).map((ord) => (
                          <tr key={ord.id}>
                            <td className="py-3 px-4 font-mono text-xs">{ord.order_ref}</td>
                            <td className="py-3 px-4 text-xs">{ord.merchant_name}</td>
                            <td className="py-3 px-4 text-xs">{ord.customer_name}</td>
                            <td className="py-3 px-4 font-mono tabular-nums text-right text-xs">{formatInr(ord.amount_inr)}</td>
                            <td className="py-3 px-4 text-xs"><span className={statusTextClass(ord.status)}>{humanizeStatus(ord.status)}</span> · {ord.mode}</td>
                            <td className="py-3 px-4 text-right">
                              <button type="button" onClick={() => onOpenCheckout(ord.order_ref)} className="text-xs text-[#1D4ED8] dark:text-blue-400 hover:underline cursor-pointer">Open</button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB: UPI CONFIG */}
          {tab === 'upi' && (
            <form onSubmit={handleSaveUpi} className="max-w-2xl bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
              <div>
                <h2 className="font-display text-base font-semibold">Central PAYNEX UPI Configuration</h2>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Restricted strictly to payments PAYNEX is legally authorized to collect for its own business. Never pool unrelated merchants' funds here.
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium mb-1.5">UPI ID</label>
                  <input type="text" required value={upiForm.upiId} onChange={(e) => setUpiForm({ ...upiForm, upiId: e.target.value })} className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1.5">Account Display Name</label>
                  <input type="text" required value={upiForm.displayName} onChange={(e) => setUpiForm({ ...upiForm, displayName: e.target.value })} className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium mb-1.5">Minimum Payment (INR)</label>
                  <input type="number" step="0.01" min="1" required value={upiForm.minAmountInr} onChange={(e) => setUpiForm({ ...upiForm, minAmountInr: e.target.value })} className="w-full px-3 py-2 text-sm font-mono tabular-nums rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1.5">Maximum Payment (INR)</label>
                  <input type="number" step="0.01" min="1" required value={upiForm.maxAmountInr} onChange={(e) => setUpiForm({ ...upiForm, maxAmountInr: e.target.value })} className="w-full px-3 py-2 text-sm font-mono tabular-nums rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium mb-1.5">Customer Payment Instructions</label>
                <textarea rows={3} required value={upiForm.instructions} onChange={(e) => setUpiForm({ ...upiForm, instructions: e.target.value })} className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
              </div>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={upiForm.isActive} onChange={(e) => setUpiForm({ ...upiForm, isActive: e.target.checked })} />
                <span>Central UPI config active for PAYNEX direct invoices</span>
              </label>
              <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-slate-800">
                <span className="text-xs text-slate-500">Last updated: {formatDateTime(upiConfig?.updated_at)}</span>
                <button type="submit" className="px-5 py-2 text-sm font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer">
                  Save Configuration
                </button>
              </div>
            </form>
          )}

          {/* TAB: MANUAL VERIFICATION */}
          {tab === 'verification' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-7 bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="font-display text-base font-semibold">Pending Manual Verification ({pendingTransactions.length})</h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">Never trust customer UTR or screenshot alone; match against actual bank credits.</p>
                </div>
                {pendingTransactions.length === 0 ? (
                  <p className="p-8 text-sm text-slate-500 dark:text-slate-400">Queue is clear. No pending UTR references.</p>
                ) : (
                  <div className="divide-y divide-slate-200 dark:divide-slate-800">
                    {pendingTransactions.map((tx) => (
                      <div key={tx.id} className="p-5 flex items-center justify-between gap-4">
                        <div>
                          <p className="font-mono text-xs text-[#0A1628] dark:text-white">{tx.order_ref} · UTR: {tx.utr_reference}</p>
                          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                            {tx.merchant_name} · Submitted {formatInr(tx.submitted_amount_inr)} vs Order {formatInr(tx.order_amount_inr)}
                          </p>
                        </div>
                        <div className="flex items-center gap-3 shrink-0">
                          {Boolean(tx.has_screenshot) && (
                            <button type="button" onClick={() => handleViewScreenshot(tx.id)} className="text-xs text-slate-600 dark:text-slate-300 hover:underline cursor-pointer">
                              View proof
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => {
                              setVerifyTarget(tx);
                              setVerifyDecision('VERIFIED_MATCH');
                              setAmountMatched(false);
                              setOrderRefMatched(false);
                            }}
                            className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer"
                          >
                            Verify
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="lg:col-span-5 bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6">
                <h2 className="font-display text-base font-semibold">Bank Statement Verification</h2>
                {!verifyTarget ? (
                  <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">Select a pending transaction from the queue to reconcile it against your bank statement.</p>
                ) : (
                  <form onSubmit={handleManualVerificationSubmit} className="mt-4 space-y-4">
                    <div className="text-xs space-y-1 pb-3 border-b border-slate-200 dark:border-slate-800 font-mono">
                      <p>Order: {verifyTarget.order_ref}</p>
                      <p>UTR: {verifyTarget.utr_reference}</p>
                      <p>Order INR: {formatInr(verifyTarget.order_amount_inr)}</p>
                      <p>Submitted INR: {formatInr(verifyTarget.submitted_amount_inr)}</p>
                    </div>
                    <div>
                      <label className="block text-xs font-medium mb-1">Decision</label>
                      <select
                        value={verifyDecision}
                        onChange={(e) => setVerifyDecision(e.target.value as typeof verifyDecision)}
                        className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
                      >
                        <option value="VERIFIED_MATCH">Verified Match (Mark Successful)</option>
                        <option value="REJECTED_MISMATCH">Rejected — Amount Mismatch</option>
                        <option value="REJECTED_NOT_FOUND">Rejected — Not Found in Bank Statement</option>
                        <option value="REJECTED_DUPLICATE">Rejected — Duplicate Entry</option>
                      </select>
                    </div>
                    <label className="flex items-center gap-2 text-xs">
                      <input type="checkbox" checked={amountMatched} onChange={(e) => setAmountMatched(e.target.checked)} />
                      <span>Exact INR credit verified on bank statement</span>
                    </label>
                    <label className="flex items-center gap-2 text-xs">
                      <input type="checkbox" checked={orderRefMatched} onChange={(e) => setOrderRefMatched(e.target.checked)} />
                      <span>Order reference and payer details matched</span>
                    </label>
                    <div>
                      <label className="block text-xs font-medium mb-1">Bank Statement Reference ID</label>
                      <input
                        type="text"
                        required={verifyDecision === 'VERIFIED_MATCH'}
                        value={bankStatementRef}
                        onChange={(e) => setBankStatementRef(e.target.value)}
                        placeholder="STMT-2026-12-25-XXXX"
                        className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium mb-1">Audit Notes</label>
                      <textarea rows={2} value={verifyNotes} onChange={(e) => setVerifyNotes(e.target.value)} className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                    </div>
                    <button type="submit" className="w-full py-2.5 text-sm font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer">
                      Record Verification Decision
                    </button>
                  </form>
                )}
              </div>
            </div>
          )}

          {/* TAB: PROVIDERS */}
          {tab === 'providers' && (
            <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
              <div>
                <h2 className="font-display text-base font-semibold">Authorized Automatic Verification Layer</h2>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Automatic verification remains strictly disabled when server-side provider credentials and webhook secrets are absent.
                </p>
              </div>
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm border-y border-slate-200 dark:border-slate-800 py-4">
                <div>
                  <dt className="text-xs text-slate-500">Provider API Credentials</dt>
                  <dd className={`mt-1 ${envReady.credentialsConfigured ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'} font-medium`}>
                    {envReady.credentialsConfigured ? 'Configured in Server Env' : 'Not Configured — Auto-Verify Disabled'}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Provider Webhook Signing Secret</dt>
                  <dd className={`mt-1 ${envReady.webhookSecretConfigured ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'} font-medium`}>
                    {envReady.webhookSecretConfigured ? 'Configured in Server Env' : 'Not Configured'}
                  </dd>
                </div>
              </dl>
              <table className="w-full text-sm text-left">
                <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Provider</th>
                    <th className="py-2 pr-4 font-medium">Environment</th>
                    <th className="py-2 font-medium">Auto-Verification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {providers.map((p) => (
                    <tr key={p.id}>
                      <td className="py-3 pr-4 font-medium">{p.display_name}</td>
                      <td className="py-3 pr-4 text-xs font-mono">{p.environment}</td>
                      <td className="py-3 text-xs">{p.auto_verification_enabled ? 'Enabled' : 'Disabled'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* TAB: REFUNDS */}
          {tab === 'refunds' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-8 bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="font-display text-base font-semibold">Refund Requests ({refunds.length})</h2>
                </div>
                {refunds.length === 0 ? (
                  <p className="p-8 text-sm text-slate-500">No refund requests submitted.</p>
                ) : (
                  <table className="w-full text-sm text-left">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 bg-slate-50 dark:bg-[#0B1526]">
                      <tr>
                        <th className="py-3 px-4 font-medium">Ref</th>
                        <th className="py-3 px-4 font-medium">Merchant</th>
                        <th className="py-3 px-4 font-medium text-right">Amount</th>
                        <th className="py-3 px-4 font-medium">Status</th>
                        <th className="py-3 px-4 font-medium text-right">Manage</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {refunds.map((r) => (
                        <tr key={r.id}>
                          <td className="py-3 px-4 font-mono text-xs">{r.refund_ref}</td>
                          <td className="py-3 px-4 text-xs">{r.merchant_name}</td>
                          <td className="py-3 px-4 font-mono tabular-nums text-right text-xs">{formatInr(r.amount_inr)}</td>
                          <td className="py-3 px-4 text-xs"><span className={statusTextClass(r.status)}>{humanizeStatus(r.status)}</span></td>
                          <td className="py-3 px-4 text-right">
                            <button type="button" onClick={() => { setRefundTarget(r); setRefundStatusNext('APPROVED'); }} className="text-xs text-[#1D4ED8] dark:text-blue-400 hover:underline cursor-pointer">Review</button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              <div className="lg:col-span-4 bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6">
                <h2 className="font-display text-base font-semibold">Update Refund Status</h2>
                {!refundTarget ? (
                  <p className="mt-3 text-xs text-slate-500">Select a refund request to review or confirm completion.</p>
                ) : (
                  <form onSubmit={handleRefundUpdate} className="mt-4 space-y-3">
                    <p className="text-xs font-mono">{refundTarget.refund_ref} · {formatInr(refundTarget.amount_inr)}</p>
                    <p className="text-xs text-slate-500">Reason: {refundTarget.reason}</p>
                    <select value={refundStatusNext} onChange={(e) => setRefundStatusNext(e.target.value as typeof refundStatusNext)} className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]">
                      <option value="APPROVED">Approved</option>
                      <option value="REJECTED">Rejected</option>
                      <option value="PROCESSING">Processing</option>
                      <option value="COMPLETED">Completed (Requires Bank Ref)</option>
                      <option value="FAILED">Failed</option>
                    </select>
                    <input type="text" placeholder="Bank / Provider Refund Reference" value={providerRefundRef} onChange={(e) => setProviderRefundRef(e.target.value)} required={refundStatusNext === 'COMPLETED'} className="w-full px-3 py-2 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                    <textarea rows={2} placeholder="Review notes" value={refundNotes} onChange={(e) => setRefundNotes(e.target.value)} className="w-full px-3 py-2 text-xs rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                    <button type="submit" className="w-full py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer">Save Decision</button>
                  </form>
                )}
              </div>
            </div>
          )}

          {/* TAB: API KEYS */}
          {tab === 'apikeys' && (
            <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                <h2 className="font-display text-base font-semibold">Merchant API Credentials</h2>
                <p className="text-xs text-slate-500 mt-0.5">Secret keys are stored strictly as SHA-256 hashes and never displayed after issuance.</p>
              </div>
              {apiKeys.length === 0 ? (
                <p className="p-8 text-sm text-slate-500">No API credentials issued yet.</p>
              ) : (
                <table className="w-full text-sm text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 bg-slate-50 dark:bg-[#0B1526]">
                    <tr>
                      <th className="py-3 px-4 font-medium">Merchant</th>
                      <th className="py-3 px-4 font-medium">Mode</th>
                      <th className="py-3 px-4 font-medium">Public Key</th>
                      <th className="py-3 px-4 font-medium">Secret Prefix</th>
                      <th className="py-3 px-4 font-medium">Status</th>
                      <th className="py-3 px-4 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {apiKeys.map((k) => (
                      <tr key={k.id}>
                        <td className="py-3 px-4 text-xs">{k.merchant_name}</td>
                        <td className="py-3 px-4 text-xs font-mono">{k.mode}</td>
                        <td className="py-3 px-4 text-xs font-mono">{k.public_key}</td>
                        <td className="py-3 px-4 text-xs font-mono">{k.secret_key_prefix}…</td>
                        <td className="py-3 px-4 text-xs"><span className={statusTextClass(k.status)}>{humanizeStatus(k.status)}</span></td>
                        <td className="py-3 px-4 text-right">
                          {k.status === 'ACTIVE' && (
                            <button type="button" onClick={() => handleRevokeKey(k.id)} className="text-xs text-rose-700 dark:text-rose-400 hover:underline cursor-pointer">Revoke</button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {/* TAB: WEBHOOKS */}
          {tab === 'webhooks' && (
            <div className="space-y-6">
              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="font-display text-base font-semibold">Webhook Endpoints ({webhooks.endpoints.length})</h2>
                </div>
                {webhooks.endpoints.length === 0 ? (
                  <p className="p-8 text-sm text-slate-500">No webhook endpoints registered yet.</p>
                ) : (
                  <table className="w-full text-sm text-left">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                      <tr>
                        <th className="py-3 px-4 font-medium">Merchant</th>
                        <th className="py-3 px-4 font-medium">Destination URL</th>
                        <th className="py-3 px-4 font-medium">Signing Prefix</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {webhooks.endpoints.map((ep) => (
                        <tr key={ep.id}>
                          <td className="py-3 px-4 text-xs">{ep.merchant_name}</td>
                          <td className="py-3 px-4 font-mono text-xs">{ep.url}</td>
                          <td className="py-3 px-4 font-mono text-xs">{ep.signing_secret_prefix}…</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="font-display text-base font-semibold">Signed Delivery Log ({webhooks.events.length})</h2>
                </div>
                {webhooks.events.length === 0 ? (
                  <p className="p-8 text-sm text-slate-500">No webhook events queued yet.</p>
                ) : (
                  <table className="w-full text-sm text-left">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                      <tr>
                        <th className="py-3 px-4 font-medium">Event ID</th>
                        <th className="py-3 px-4 font-medium">Type</th>
                        <th className="py-3 px-4 font-medium">Status</th>
                        <th className="py-3 px-4 font-medium">Created</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {webhooks.events.map((ev) => (
                        <tr key={ev.id}>
                          <td className="py-3 px-4 font-mono text-xs">{ev.event_id}</td>
                          <td className="py-3 px-4 font-mono text-xs">{ev.event_type}</td>
                          <td className="py-3 px-4 text-xs"><span className={statusTextClass(ev.delivery_status)}>{humanizeStatus(ev.delivery_status)}</span></td>
                          <td className="py-3 px-4 text-xs text-slate-500">{formatDateTime(ev.created_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          )}

          {/* TAB: REPORTS */}
          {tab === 'reports' && stats && (
            <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <h2 className="font-display text-base font-semibold">Reconciliation & Compliance Reports</h2>
                  <p className="text-xs text-slate-500 mt-1">All CSV exports apply formula-injection sanitization before download.</p>
                </div>
                <button type="button" onClick={handleExportCsv} className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer">
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Transactions CSV</span>
                </button>
              </div>
              <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 border-t border-slate-200 dark:border-slate-800 pt-5 text-sm">
                <div><dt className="text-xs text-slate-500">Total Orders</dt><dd className="font-mono tabular-nums text-lg font-semibold mt-1">{stats.totalOrders}</dd></div>
                <div><dt className="text-xs text-slate-500">Verified Payments</dt><dd className="font-mono tabular-nums text-lg font-semibold mt-1">{stats.successfulTransactions}</dd></div>
                <div><dt className="text-xs text-slate-500">Pending Review</dt><dd className="font-mono tabular-nums text-lg font-semibold mt-1">{stats.pendingTransactions}</dd></div>
                <div><dt className="text-xs text-slate-500">Verified Collection</dt><dd className="font-mono tabular-nums text-lg font-semibold mt-1">{formatInr(stats.verifiedCollectionInr)}</dd></div>
              </dl>
            </div>
          )}

          {/* TAB: SECURITY CENTER */}
          {tab === 'security' && (
            <div className="space-y-6">
              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6">
                <div className="flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="font-display text-base font-semibold">Authenticator MFA & Session Control</h2>
                    <p className="text-xs text-slate-500 mt-1">
                      Status: <span className={user.mfaEnabled ? 'text-emerald-700 dark:text-emerald-400 font-medium' : 'text-amber-700 dark:text-amber-400 font-medium'}>{user.mfaEnabled ? 'Authenticator MFA Enabled' : 'Not Enrolled'}</span>
                    </p>
                  </div>
                  <div className="flex items-center gap-3">
                    {!user.mfaEnabled && !mfaSetup && (
                      <button type="button" onClick={handleStartMfaEnroll} className="px-4 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] cursor-pointer">
                        Enable Authenticator MFA
                      </button>
                    )}
                    <button type="button" onClick={() => onLogout(true)} className="px-4 py-2 text-xs font-medium rounded-md border border-rose-300 dark:border-rose-800 text-rose-700 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 cursor-pointer">
                      Log Out All Sessions
                    </button>
                  </div>
                </div>
                {mfaSetup && (
                  <form onSubmit={handleVerifyMfaEnroll} className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row gap-6 items-start">
                    <img src={mfaSetup.qrDataUrl} alt="Authenticator MFA QR code" className="w-40 h-40 rounded border border-slate-200 bg-white p-1" />
                    <div className="space-y-3 max-w-sm">
                      <p className="text-xs text-slate-600 dark:text-slate-300">Scan with Google Authenticator, Authy, or 1Password, or enter this secret key:</p>
                      <p className="font-mono text-xs bg-slate-100 dark:bg-[#091222] px-3 py-2 rounded break-all">{mfaSetup.secret}</p>
                      <input type="text" required maxLength={6} inputMode="numeric" placeholder="Enter 6-digit code" value={mfaVerifyCode} onChange={(e) => setMfaVerifyCode(e.target.value)} className="w-full px-3 py-2 text-sm font-mono tracking-widest rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                      <button type="submit" className="px-4 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white cursor-pointer">Verify & Activate MFA</button>
                    </div>
                  </form>
                )}
              </div>

              <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                  <h2 className="font-display text-base font-semibold">Security Events ({securityEvents.length})</h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm text-left">
                    <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 bg-slate-50 dark:bg-[#0B1526]">
                      <tr>
                        <th className="py-3 px-4 font-medium">Event</th>
                        <th className="py-3 px-4 font-medium">Severity</th>
                        <th className="py-3 px-4 font-medium">Account / Key</th>
                        <th className="py-3 px-4 font-medium">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {securityEvents.map((ev) => (
                        <tr key={ev.id}>
                          <td className="py-3 px-4 font-mono text-xs">{ev.event_type}</td>
                          <td className="py-3 px-4 text-xs"><span className={statusTextClass(ev.severity)}>{ev.severity}</span></td>
                          <td className="py-3 px-4 text-xs font-mono">{ev.email}</td>
                          <td className="py-3 px-4 text-xs text-slate-500">{formatDateTime(ev.created_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* TAB: AUDIT LOGS */}
          {tab === 'audit' && (
            <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
                <h2 className="font-display text-base font-semibold">Append-Only Audit Trail ({auditLogs.length})</h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 bg-slate-50 dark:bg-[#0B1526]">
                    <tr>
                      <th className="py-3 px-4 font-medium">Action</th>
                      <th className="py-3 px-4 font-medium">Role</th>
                      <th className="py-3 px-4 font-medium">Summary</th>
                      <th className="py-3 px-4 font-medium">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {auditLogs.map((log) => (
                      <tr key={log.id}>
                        <td className="py-3 px-4 font-mono text-xs">{log.action}</td>
                        <td className="py-3 px-4 text-xs">{log.actor_role}</td>
                        <td className="py-3 px-4 text-xs">{log.summary}</td>
                        <td className="py-3 px-4 text-xs text-slate-500 whitespace-nowrap">{formatDateTime(log.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB: SETTINGS */}
          {tab === 'settings' && (
            <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
              <h2 className="font-display text-base font-semibold">Platform Security & Operational Settings</h2>
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {settings.map((s) => (
                  <div key={s.key} className="py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                    <div>
                      <p className="font-mono text-xs font-medium">{s.key}</p>
                      <p className="text-xs text-slate-500 mt-0.5">{s.description}</p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <input
                        type="text"
                        defaultValue={s.value}
                        disabled={s.key === 'allow_pooled_merchant_upi'}
                        onBlur={(e) => {
                          if (e.target.value !== s.value) {
                            void handleSettingSave(s.key, e.target.value);
                          }
                        }}
                        className="w-28 px-2.5 py-1.5 text-xs font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] disabled:opacity-50"
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </main>
      </div>

      {/* One-time Live Key Modal */}
      {revealedLiveKey && (
        <div className="fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4">
          <div className="max-w-lg w-full bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-4">
            <h3 className="font-display text-lg font-bold">Live Mode Credentials Issued</h3>
            <p className="text-xs text-slate-600 dark:text-slate-300">Copy this secret key now. Only its SHA-256 hash is stored on the server.</p>
            <div className="space-y-2 text-xs font-mono bg-slate-50 dark:bg-[#091222] p-3 rounded border border-slate-200 dark:border-slate-800 break-all">
              <p>Public: {revealedLiveKey.publicKey}</p>
              <p className="text-rose-700 dark:text-rose-400">Secret: {revealedLiveKey.secretKey}</p>
            </div>
            <button type="button" onClick={() => setRevealedLiveKey(null)} className="px-4 py-2 text-xs font-medium rounded-md bg-[#1D4ED8] text-white cursor-pointer">I have saved this key</button>
          </div>
        </div>
      )}

      {/* Screenshot Attachment Viewer */}
      {screenshotModalUrl && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4" onClick={() => setScreenshotModalUrl(null)}>
          <div className="max-w-xl w-full bg-white dark:bg-[#0F1B30] rounded-lg p-4" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between mb-3">
              <p className="text-sm font-medium">Customer Payment Proof Attachment</p>
              <button type="button" onClick={() => setScreenshotModalUrl(null)} className="text-xs text-slate-500 hover:underline cursor-pointer">Close</button>
            </div>
            <img src={screenshotModalUrl} alt="Submitted payment proof" className="w-full max-h-[70vh] object-contain rounded border border-slate-200 dark:border-slate-800" />
          </div>
        </div>
      )}
    </div>
  );
}
