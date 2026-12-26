import { useState } from 'react';
import { Copy, Check } from 'lucide-react';
import { apiRequest, ApiError } from '../lib/api';
import type { AppView } from '../types';

interface RegisterMerchantViewProps {
  onNavigate: (view: AppView) => void;
}

interface RegistrationSuccess {
  merchantId: string;
  merchantCode: string;
  status: string;
  message: string;
  initialTestCredentials: {
    mode: string;
    publicKey: string;
    secretKeyOnce: string;
  };
}

export function RegisterMerchantView({ onNavigate }: RegisterMerchantViewProps) {
  const [form, setForm] = useState({
    businessName: '',
    ownerName: '',
    email: '',
    phoneNumber: '',
    websiteUrl: '',
    businessCategory: 'SaaS & Software',
    businessAddress: '',
    password: '',
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<RegistrationSuccess | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);

  const handleCopy = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(label);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const normalizedWebsiteUrl = form.websiteUrl
        .trim()
        .replace(/^(https?:\/\/)+/i, 'https://');
      const res = await apiRequest<RegistrationSuccess>('/api/v1/merchant/register', {
        method: 'POST',
        body: { ...form, websiteUrl: normalizedWebsiteUrl },
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Registration failed. Please review your details.');
    } finally {
      setSubmitting(false);
    }
  };

  if (result) {
    return (
      <main className="min-h-[calc(100vh-4rem)] bg-[#F7F9FC] dark:bg-[#07101F] py-14 px-6">
        <div className="max-w-2xl mx-auto bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-8">
          <p className="text-xs text-amber-700 dark:text-amber-400 font-medium">
            Status: {result.status} · Awaiting Super Admin review
          </p>
          <h1 className="mt-2 font-display text-2xl font-bold text-[#0A1628] dark:text-white">
            Merchant registration received
          </h1>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            {result.message} Save your one-time Test Mode secret key below — PAYNEX stores only its SHA-256 hash and cannot display it again.
          </p>

          <dl className="mt-6 divide-y divide-slate-200 dark:divide-slate-800 border-y border-slate-200 dark:border-slate-800 text-sm">
            <div className="py-3 flex items-center justify-between gap-4">
              <dt className="text-slate-500 dark:text-slate-400">Merchant Code</dt>
              <dd className="font-mono text-[#0A1628] dark:text-white">{result.merchantCode}</dd>
            </div>
            <div className="py-3 flex items-center justify-between gap-4">
              <dt className="text-slate-500 dark:text-slate-400">Test Public Key</dt>
              <dd className="flex items-center gap-2 font-mono text-xs text-[#0A1628] dark:text-white">
                <span className="break-all">{result.initialTestCredentials.publicKey}</span>
                <button
                  type="button"
                  onClick={() => handleCopy('pk', result.initialTestCredentials.publicKey)}
                  className="p-1 text-slate-500 hover:text-[#1D4ED8] cursor-pointer"
                  aria-label="Copy public key"
                >
                  {copiedField === 'pk' ? <Check className="w-4 h-4 text-emerald-600" /> : <Copy className="w-4 h-4" />}
                </button>
              </dd>
            </div>
            <div className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <dt className="text-slate-500 dark:text-slate-400">Test Secret Key (shown once)</dt>
              <dd className="flex items-center gap-2 font-mono text-xs text-rose-700 dark:text-rose-400">
                <span className="break-all">{result.initialTestCredentials.secretKeyOnce}</span>
                <button
                  type="button"
                  onClick={() => handleCopy('sk', result.initialTestCredentials.secretKeyOnce)}
                  className="p-1 text-slate-500 hover:text-[#1D4ED8] cursor-pointer shrink-0"
                  aria-label="Copy secret key"
                >
                  {copiedField === 'sk' ? <Check className="w-4 h-4 text-emerald-600" /> : <Copy className="w-4 h-4" />}
                </button>
              </dd>
            </div>
          </dl>

          <div className="mt-6 flex items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('login')}
              className="px-5 py-2.5 rounded-md bg-[#1D4ED8] text-white text-sm font-medium hover:bg-[#1E40AF] transition-colors cursor-pointer"
            >
              Sign in to Merchant Console
            </button>
            <button
              type="button"
              onClick={() => onNavigate('docs')}
              className="px-5 py-2.5 rounded-md border border-slate-300 dark:border-slate-700 text-sm font-medium text-[#0A1628] dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#132238] transition-colors cursor-pointer"
            >
              View API Docs
            </button>
          </div>
        </div>
      </main>
    );
  }

  return (
    <main className="min-h-[calc(100vh-4rem)] bg-[#F7F9FC] dark:bg-[#07101F] py-12 px-6">
      <div className="max-w-4xl mx-auto grid grid-cols-1 lg:grid-cols-12 gap-10">
        <div className="lg:col-span-4 space-y-5">
          <p className="text-xs text-slate-500 dark:text-slate-400">Merchant Onboarding</p>
          <h1 className="font-display text-3xl font-bold tracking-tight text-[#0A1628] dark:text-white">
            Register your business website
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            Every registration begins in Pending status until reviewed by a PAYNEX Super Admin. Live Mode activation requires identity verification and authorized payment provider onboarding.
          </p>
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3 text-xs text-slate-600 dark:text-slate-400">
            <p>Duplicate email addresses and website URLs are blocked automatically.</p>
            <p>Independent merchants are never pooled into a shared personal UPI account.</p>
          </div>
        </div>

        <form
          onSubmit={handleSubmit}
          className="lg:col-span-8 bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-8 space-y-5"
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="m-bname" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Business Name
              </label>
              <input
                id="m-bname"
                type="text"
                required
                value={form.businessName}
                onChange={(e) => setForm({ ...form, businessName: e.target.value })}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                placeholder="Vanguard Cloud Services Pvt Ltd"
              />
            </div>
            <div>
              <label htmlFor="m-oname" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Owner Full Name
              </label>
              <input
                id="m-oname"
                type="text"
                required
                value={form.ownerName}
                onChange={(e) => setForm({ ...form, ownerName: e.target.value })}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                placeholder="Rohan Kulkarni"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="m-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Business Email
              </label>
              <input
                id="m-email"
                type="email"
                required
                value={form.email}
                onChange={(e) => setForm({ ...form, email: e.target.value })}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                placeholder="finance@yourbusiness.in"
              />
            </div>
            <div>
              <label htmlFor="m-phone" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Phone Number
              </label>
              <input
                id="m-phone"
                type="tel"
                required
                value={form.phoneNumber}
                onChange={(e) => setForm({ ...form, phoneNumber: e.target.value })}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                placeholder="+91 98200 12345"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="m-url" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Primary Website URL (HTTPS only)
              </label>
              <input
                id="m-url"
                type="url"
                required
                value={form.websiteUrl}
                onChange={(e) => setForm({ ...form, websiteUrl: e.target.value })}
                className="w-full px-3 py-2 text-sm font-mono rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                placeholder="https://store.example.in"
              />
            </div>
            <div>
              <label htmlFor="m-cat" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Business Category
              </label>
              <select
                id="m-cat"
                value={form.businessCategory}
                onChange={(e) => setForm({ ...form, businessCategory: e.target.value })}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              >
                <option>SaaS & Software</option>
                <option>E-Commerce & Retail</option>
                <option>Education & Courses</option>
                <option>Professional Services</option>
                <option>Digital Media</option>
                <option>Healthcare & Wellness</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="m-addr" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Registered Business Address
            </label>
            <textarea
              id="m-addr"
              required
              rows={2}
              value={form.businessAddress}
              onChange={(e) => setForm({ ...form, businessAddress: e.target.value })}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              placeholder="Suite 402, Nariman Point, Mumbai 400021, Maharashtra"
            />
          </div>

          <div>
            <label htmlFor="m-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Account Password
            </label>
            <input
              id="m-pw"
              type="password"
              required
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              placeholder="Min 10 characters with uppercase, lowercase, and number"
            />
          </div>

          {error && (
            <p role="alert" className="text-xs text-rose-700 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900 rounded-md px-3 py-2">
              {error}
            </p>
          )}

          <div className="pt-2 flex flex-wrap items-center justify-between gap-4">
            <button
              type="submit"
              disabled={submitting}
              className="px-6 py-2.5 rounded-md bg-[#1D4ED8] text-white text-sm font-medium hover:bg-[#1E40AF] disabled:opacity-60 transition-colors cursor-pointer"
            >
              {submitting ? 'Submitting…' : 'Submit Registration'}
            </button>
            <button
              type="button"
              onClick={() => onNavigate('login')}
              className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-[#0A1628] dark:hover:text-white cursor-pointer"
            >
              Already registered? Sign in
            </button>
          </div>
        </form>
      </div>
    </main>
  );
}
