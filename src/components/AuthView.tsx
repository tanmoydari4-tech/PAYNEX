import { useEffect, useState } from 'react';
import { apiRequest, ApiError, setAuthToken } from '../lib/api';
import type { AppView, AuthUser } from '../types';

interface AuthViewProps {
  onAuthenticated: (user: AuthUser) => void;
  onNavigate: (view: AppView) => void;
}

export function AuthView({ onAuthenticated, onNavigate }: AuthViewProps) {
  const [adminSetupRequired, setAdminSetupRequired] = useState(false);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [mode, setMode] = useState<'login' | 'setup-admin'>('login');

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaRequired, setMfaRequired] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    apiRequest<{ adminSetupRequired: boolean; adminEmailHint: string | null }>('/api/internal/auth/status')
      .then((res) => {
        if (!active) return;
        setAdminSetupRequired(res.adminSetupRequired);
        if (res.adminSetupRequired) {
          setMode('setup-admin');
        }
        if (res.adminEmailHint) {
          setEmail(res.adminEmailHint);
        }
      })
      .catch(() => {
        if (!active) return;
        setError('Unable to reach authentication service.');
      })
      .finally(() => {
        if (active) setLoadingStatus(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === 'setup-admin') {
        const res = await apiRequest<{ token: string; user: AuthUser }>('/api/internal/auth/setup-admin', {
          method: 'POST',
          body: { fullName, email, password },
        });
        setAuthToken(res.token);
        onAuthenticated(res.user);
      } else {
        const res = await apiRequest<{ token: string; user: AuthUser }>('/api/internal/auth/login', {
          method: 'POST',
          body: { email, password, mfaCode: mfaRequired ? mfaCode : undefined },
        });
        setAuthToken(res.token);
        onAuthenticated(res.user);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.data.mfaRequired) {
          setMfaRequired(true);
        }
        setError(err.message);
      } else {
        setError('Authentication failed. Please retry.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  if (loadingStatus) {
    return (
      <div className="max-w-md mx-auto px-6 py-20 text-sm text-slate-500 dark:text-slate-400">
        Checking workspace authentication state…
      </div>
    );
  }

  return (
    <main className="min-h-[calc(100vh-4rem)] bg-[#F7F9FC] dark:bg-[#07101F] py-14 px-6">
      <div className="max-w-md mx-auto bg-white dark:bg-[#0F1B30] border border-slate-200 dark:border-slate-800 rounded-lg p-8">
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {mode === 'setup-admin' ? 'First-run platform setup' : 'PAYNEX Account Access'}
        </p>
        <h1 className="mt-2 font-display text-2xl font-bold tracking-tight text-[#0A1628] dark:text-white">
          {mode === 'setup-admin' ? 'Claim Super Admin Account' : 'Sign in to PAYNEX'}
        </h1>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
          {mode === 'setup-admin'
            ? 'No Super Admin password is set in environment variables yet. Create the initial administrator account now; this setup route locks permanently once claimed.'
            : 'Access your role-isolated Super Admin console or private Merchant dashboard. Sessions expire after 4 hours.'}
        </p>

        {adminSetupRequired && (
          <div className="mt-5 flex items-center gap-1 p-1 bg-slate-100 dark:bg-[#0B1526] rounded-md">
            <button
              type="button"
              onClick={() => {
                setMode('setup-admin');
                setError(null);
              }}
              className={`flex-1 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'setup-admin'
                  ? 'bg-white dark:bg-[#132238] text-[#0A1628] dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Setup Super Admin
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`flex-1 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'login'
                  ? 'bg-white dark:bg-[#132238] text-[#0A1628] dark:text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Existing Sign In
            </button>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          {mode === 'setup-admin' && (
            <div>
              <label htmlFor="auth-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Administrator Full Name
              </label>
              <input
                id="auth-name"
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                placeholder="Priya Nair"
              />
            </div>
          )}

          <div>
            <label htmlFor="auth-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Work Email
            </label>
            <input
              id="auth-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              placeholder="name@company.com"
            />
          </div>

          <div>
            <label htmlFor="auth-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Password
            </label>
            <input
              id="auth-password"
              type="password"
              required
              autoComplete={mode === 'setup-admin' ? 'new-password' : 'current-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
              placeholder={mode === 'setup-admin' ? 'Min 10 chars, upper, lower & number' : 'Enter password'}
            />
          </div>

          {mode === 'login' && mfaRequired && (
            <div>
              <label htmlFor="auth-mfa" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Authenticator 6-Digit Code
              </label>
              <input
                id="auth-mfa"
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono tabular-nums tracking-widest rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#091222] text-[#0A1628] dark:text-white focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
                placeholder="000000"
              />
            </div>
          )}

          {error && (
            <p role="alert" className="text-xs text-rose-700 dark:text-rose-400 bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900 rounded-md px-3 py-2">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 px-4 rounded-md bg-[#1D4ED8] text-white text-sm font-medium hover:bg-[#1E40AF] disabled:opacity-60 transition-colors cursor-pointer"
          >
            {submitting
              ? 'Processing…'
              : mode === 'setup-admin'
                ? 'Initialize Super Admin'
                : 'Sign In'}
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
          <span>New merchant website?</span>
          <button
            type="button"
            onClick={() => onNavigate('register')}
            className="font-medium text-[#1D4ED8] dark:text-blue-400 hover:underline cursor-pointer"
          >
            Register business
          </button>
        </div>
      </div>
    </main>
  );
}
