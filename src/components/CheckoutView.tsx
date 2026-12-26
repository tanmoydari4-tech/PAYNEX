import { useCallback, useEffect, useState } from 'react';
import { Check, CheckCircle2, Clock, Copy, ExternalLink, XCircle } from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import { formatDateTime, formatInr } from '../lib/format';
import type { CheckoutData } from '../types';

interface CheckoutViewProps {
  initialOrderRef: string;
}

export function CheckoutView({ initialOrderRef }: CheckoutViewProps) {
  const [lookupRef, setLookupRef] = useState(initialOrderRef);
  const [data, setData] = useState<CheckoutData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedUpi, setCopiedUpi] = useState(false);

  const [utrReference, setUtrReference] = useState('');
  const [amountInr, setAmountInr] = useState('');
  const [paymentDate, setPaymentDate] = useState(() => new Date().toISOString().slice(0, 16));
  const [screenshotDataUrl, setScreenshotDataUrl] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [submitMsg, setSubmitMsg] = useState<string | null>(null);

  const fetchOrder = useCallback(async (orderRef: string) => {
    const clean = orderRef.trim();
    if (!clean) return;
    setLoading(true);
    setError(null);
    setSubmitMsg(null);
    try {
      const res = await apiRequest<CheckoutData>(`/api/internal/checkout/${encodeURIComponent(clean)}`);
      setData(res);
      setAmountInr(String(res.order.amount_inr));
    } catch (err) {
      setData(null);
      setError(err instanceof ApiError ? err.message : 'Unable to load payment order.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (initialOrderRef) {
      setLookupRef(initialOrderRef);
      void fetchOrder(initialOrderRef);
    }
  }, [initialOrderRef, fetchOrder]);

  const handleCopyUpi = async () => {
    if (!data?.centralUpi?.upiId) return;
    try {
      await navigator.clipboard.writeText(data.centralUpi.upiId);
      setCopiedUpi(true);
      setTimeout(() => setCopiedUpi(false), 1800);
    } catch {
      // ignore clipboard error
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) {
      setScreenshotDataUrl(null);
      return;
    }
    if (!['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      setError('Only PNG, JPEG, or WebP screenshots are accepted.');
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      setError('Screenshot file size must be under 2 MB.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setScreenshotDataUrl(reader.result);
      }
    };
    reader.readAsDataURL(file);
  };

  const handleSubmitProof = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!data) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await apiRequest<{ message: string }>(`/api/internal/checkout/${encodeURIComponent(data.order.order_ref)}/submit-proof`, {
        method: 'POST',
        body: {
          utrReference,
          amountInr: Number(amountInr),
          paymentDate: new Date(paymentDate).toISOString(),
          screenshotDataUrl,
        },
      });
      setSubmitMsg(res.message);
      setUtrReference('');
      setScreenshotDataUrl(null);
      await fetchOrder(data.order.order_ref);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Submission failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="min-h-[calc(100vh-4rem)] bg-[#F7F9FC] dark:bg-[#07101F] py-12 px-6">
      <div className="max-w-3xl mx-auto space-y-6">
        {/* Order Lookup */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void fetchOrder(lookupRef);
          }}
          className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-5 flex flex-col sm:flex-row gap-3 items-stretch sm:items-end"
        >
          <div className="flex-1">
            <label htmlFor="chk-lookup" className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">
              Lookup Payment Order Reference
            </label>
            <input
              id="chk-lookup"
              type="text"
              placeholder="e.g. PNX261225A1B2C3"
              value={lookupRef}
              onChange={(e) => setLookupRef(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2 text-sm font-medium rounded-md bg-[#0A1628] dark:bg-[#1D4ED8] text-white cursor-pointer whitespace-nowrap"
          >
            {loading ? 'Loading…' : 'Open Order'}
          </button>
        </form>

        {error && (
          <p role="alert" className="text-xs text-rose-700 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-900 rounded-md px-4 py-3">
            {error}
          </p>
        )}

        {submitMsg && (
          <p role="status" className="text-xs text-amber-800 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900 rounded-md px-4 py-3">
            {submitMsg}
          </p>
        )}

        {!data && !loading && (
          <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-10 text-center space-y-2">
            <h1 className="font-display text-xl font-bold">PAYNEX Customer Checkout</h1>
            <p className="text-sm text-slate-600 dark:text-slate-300 max-w-md mx-auto">
              Enter a valid order reference generated from the Merchant Dashboard or Universal Payment API to view payment details and submit a UTR reference.
            </p>
          </div>
        )}

        {data && (
          <div className="bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            {/* Checkout Header */}
            <div className="px-6 py-5 bg-[#0A1628] text-white flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <p className="text-xs text-slate-300">PAYNEX Secure Checkout · {data.order.mode} Mode</p>
                <h1 className="mt-1 font-display text-xl font-bold">{data.merchantDisplayName}</h1>
                <p className="mt-1 font-mono text-xs text-slate-300">Order {data.order.order_ref} · Ref {data.order.payment_reference}</p>
              </div>
              <div className="sm:text-right">
                <p className="text-xs text-slate-300">Payable Amount</p>
                <p className="font-mono tabular-nums text-2xl font-semibold">{formatInr(data.order.amount_inr)}</p>
              </div>
            </div>

            {/* Verified Successful State */}
            {data.order.status === 'SUCCESSFUL' && (
              <div className="p-10 text-center space-y-3">
                <CheckCircle2 className="w-10 h-10 text-emerald-600 mx-auto" />
                <h2 className="font-display text-2xl font-bold text-emerald-700 dark:text-emerald-400">Payment Successful</h2>
                <p className="text-sm text-slate-600 dark:text-slate-300">
                  Verified server-side on {formatDateTime(data.order.verified_at)}.
                  {data.latestTransaction?.utr_reference && ` UTR: ${data.latestTransaction.utr_reference}.`}
                </p>
              </div>
            )}

            {/* Failed / Cancelled / Expired States */}
            {(data.order.status === 'FAILED' || data.order.status === 'CANCELLED' || data.order.status === 'EXPIRED') && (
              <div className="p-10 text-center space-y-3">
                <XCircle className="w-10 h-10 text-rose-600 mx-auto" />
                <h2 className="font-display text-2xl font-bold text-rose-700 dark:text-rose-400">
                  Payment {data.order.status === 'EXPIRED' ? 'Expired' : data.order.status === 'CANCELLED' ? 'Cancelled' : 'Failed'}
                </h2>
                <p className="text-sm text-slate-600 dark:text-slate-300">
                  This order can no longer accept payment proof. Request a new checkout order from the merchant if you still wish to pay.
                </p>
              </div>
            )}

            {/* Pending Verification State */}
            {data.order.status === 'PENDING_VERIFICATION' && (
              <div className="p-8 space-y-3 text-center">
                <Clock className="w-10 h-10 text-amber-600 mx-auto" />
                <h2 className="font-display text-xl font-bold text-amber-700 dark:text-amber-400">Payment Pending Verification</h2>
                <p className="text-sm text-slate-600 dark:text-slate-300 max-w-lg mx-auto">
                  Reference <span className="font-mono font-medium">{data.latestTransaction?.utr_reference}</span> for {formatInr(data.latestTransaction?.submitted_amount_inr)} has been submitted. It will only be marked Successful after actual bank statement verification.
                </p>
              </div>
            )}

            {/* Created — Show Dynamic UPI QR + Reference Submission */}
            {data.order.status === 'CREATED' && (
              <div className="p-6 lg:p-8 grid grid-cols-1 md:grid-cols-12 gap-8">
                <div className="md:col-span-5 flex flex-col items-center text-center space-y-4">
                  {data.qrCodeDataUrl ? (
                    <img
                      src={data.qrCodeDataUrl}
                      alt="Dynamic UPI payment QR code"
                      className="w-52 h-52 rounded-md border border-slate-200 dark:border-slate-700 bg-white p-2"
                    />
                  ) : (
                    <div className="w-52 h-52 rounded-md border border-dashed border-slate-300 dark:border-slate-700 flex items-center justify-center p-4 text-xs text-slate-500">
                      Live merchant collection requires an authorized payment provider onboarding configuration.
                    </div>
                  )}

                  {data.centralUpi && (
                    <div className="w-full space-y-2 text-xs">
                      <div className="flex items-center justify-center gap-2 font-mono">
                        <span>{data.centralUpi.upiId}</span>
                        <button type="button" onClick={handleCopyUpi} className="p-1 text-slate-500 hover:text-[#1D4ED8] cursor-pointer" aria-label="Copy UPI ID">
                          {copiedUpi ? <Check className="w-4 h-4 text-emerald-600" /> : <Copy className="w-4 h-4" />}
                        </button>
                      </div>
                      {data.upiUri && (
                        <a
                          href={data.upiUri}
                          className="inline-flex items-center justify-center gap-1.5 w-full py-2 px-4 rounded-md border border-slate-300 dark:border-slate-700 font-medium hover:bg-slate-50 dark:hover:bg-[#132238]"
                        >
                          <span>Open UPI App</span>
                          <ExternalLink className="w-3.5 h-3.5" />
                        </a>
                      )}
                      <p className="text-slate-500 leading-relaxed pt-1">{data.centralUpi.instructions}</p>
                    </div>
                  )}
                  <p className="text-xs text-slate-500">Expires: {formatDateTime(data.order.expires_at)}</p>
                </div>

                <form onSubmit={handleSubmitProof} className="md:col-span-7 space-y-4">
                  <div>
                    <h2 className="font-display text-base font-semibold">Submit Payment Reference</h2>
                    <p className="text-xs text-slate-500 mt-1">
                      Generating a QR code does not confirm payment. Enter your bank UTR after transfer; status remains Pending until verified.
                    </p>
                  </div>
                  <div>
                    <label htmlFor="chk-utr" className="block text-xs font-medium mb-1">UTR / Transaction Reference</label>
                    <input
                      id="chk-utr"
                      type="text"
                      required
                      minLength={10}
                      maxLength={22}
                      placeholder="12-digit alphanumeric UTR"
                      value={utrReference}
                      onChange={(e) => setUtrReference(e.target.value)}
                      className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]"
                    />
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label htmlFor="chk-amt" className="block text-xs font-medium mb-1">Paid Amount (INR)</label>
                      <input id="chk-amt" type="number" step="0.01" required value={amountInr} onChange={(e) => setAmountInr(e.target.value)} className="w-full px-3 py-2 text-sm font-mono tabular-nums rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                    </div>
                    <div>
                      <label htmlFor="chk-date" className="block text-xs font-medium mb-1">Payment Date & Time</label>
                      <input id="chk-date" type="datetime-local" required value={paymentDate} onChange={(e) => setPaymentDate(e.target.value)} className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222]" />
                    </div>
                  </div>
                  <div>
                    <label htmlFor="chk-file" className="block text-xs font-medium mb-1">Optional Screenshot (PNG/JPEG/WebP, max 2 MB)</label>
                    <input id="chk-file" type="file" accept="image/png,image/jpeg,image/webp" onChange={handleFileChange} className="w-full text-xs text-slate-600 dark:text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded file:border-0 file:text-xs file:font-medium file:bg-slate-100 dark:file:bg-[#132238] file:text-[#0A1628] dark:file:text-white" />
                  </div>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full py-2.5 px-4 text-sm font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] disabled:opacity-60 cursor-pointer"
                  >
                    {submitting ? 'Submitting…' : 'Submit Reference for Verification'}
                  </button>
                  <p className="text-xs text-slate-500">
                    Automatic provider verification: {data.autoVerificationEnabled ? 'Enabled' : 'Disabled (Manual Bank Verification)'}
                  </p>
                </form>
              </div>
            )}
          </div>
        )}
      </div>
    </main>
  );
}
