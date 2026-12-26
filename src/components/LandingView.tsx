import { ArrowRight, CheckCircle2, Lock, Moon, ShieldCheck, Sun } from 'lucide-react';
import heroBankingImg from '../assets/images/paynex_hero_banking_1798258137784.jpg';
import securityVaultImg from '../assets/images/paynex_security_vault_1798258137672.jpg';
import type { AppView } from '../types';

interface LandingViewProps {
  darkMode: boolean;
  onToggleTheme: () => void;
  onNavigate: (view: AppView) => void;
}

const CAPABILITIES = [
  {
    index: '01.',
    title: 'Multi-Merchant Isolation & Approval',
    body: 'Public registrations enter a pending compliance queue. Approved merchants receive isolated dashboards, scoped API credentials, and strictly gated Live Mode activation after identity and provider onboarding.',
  },
  {
    index: '02.',
    title: 'Dynamic UPI Checkout & Manual Reconciliation',
    body: 'Generate unique INR payment references, expiring checkout orders, and QR codes for PAYNEX direct invoices. Customer-submitted UTR numbers remain pending until confirmed against actual bank statements.',
  },
  {
    index: '03.',
    title: 'Authorized Provider Integration Layer',
    body: 'Automatic verification stays disabled until licensed payment provider credentials and webhook secrets are configured server-side. No simulated success responses are ever issued.',
  },
  {
    index: '04.',
    title: 'Signed Webhooks & Refund Governance',
    body: 'Every outbound event carries an HMAC-SHA256 signature and timestamp with replay protection and strict HTTPS destination checks. Refunds are capped against verified transaction totals.',
  },
];

export function LandingView({ darkMode, onToggleTheme, onNavigate }: LandingViewProps) {
  return (
    <main className="min-h-[calc(100vh-4rem)] bg-[#F7F9FC] dark:bg-[#07101F] text-[#0A1628] dark:text-[#EEF3FA]">
      {/* Hero Split */}
      <section className="max-w-7xl mx-auto px-6 pt-14 pb-16 lg:pt-20 lg:pb-20">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
          <div className="lg:col-span-6 flex flex-col justify-between gap-8">
            <div>
              <p className="text-xs font-medium tracking-wide text-slate-600 dark:text-slate-400 mb-5">
                Centralized payment management · Built for multi-site INR operations
              </p>
              <h1
                className="font-display font-bold tracking-tight text-[#0A1628] dark:text-white leading-[1.08]"
                style={{ fontSize: 'clamp(2.25rem, 3.8vw, 3.5rem)', textWrap: 'balance' }}
              >
                Verified payment orchestration for registered merchant websites
              </h1>
              <p className="mt-6 text-base leading-relaxed text-slate-600 dark:text-slate-300 max-w-xl">
                PAYNEX unifies merchant onboarding, dynamic UPI order checkout, manual bank-statement reconciliation, signed webhooks, refund controls, and audit logging behind strict server-side access boundaries.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <button
                type="button"
                onClick={() => onNavigate('register')}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md bg-[#0A1628] dark:bg-[#1D4ED8] text-white text-sm font-medium hover:bg-[#132238] dark:hover:bg-[#1E40AF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Register Merchant
                <ArrowRight className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('docs')}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md border border-slate-300 dark:border-slate-700 text-[#0A1628] dark:text-slate-200 text-sm font-medium hover:bg-white dark:hover:bg-[#0F1B30] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Read API Reference
              </button>
            </div>
          </div>

          <div className="lg:col-span-6 relative rounded-lg overflow-hidden border border-slate-200 dark:border-slate-800 bg-[#0A1628] min-h-[300px] lg:min-h-[420px]">
            <img
              src={heroBankingImg}
              alt="PAYNEX institutional banking headquarters atrium"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover object-center"
            />
            <div className="absolute inset-0 bg-gradient-to-t from-[#0A1628]/80 via-[#0A1628]/20 to-transparent" />
            <div className="absolute bottom-0 inset-x-0 p-6 text-white">
              <p className="text-xs text-slate-200/90">Compliance Boundary</p>
              <p className="mt-1 text-sm font-medium leading-snug max-w-md">
                Central UPI collection applies strictly to PAYNEX direct invoices. Independent merchants operate via authorized payment provider integrations.
              </p>
            </div>
          </div>
        </div>

        {/* Full-width Architectural Strip */}
        <div className="mt-14 pt-8 border-t border-slate-200 dark:border-slate-800 grid grid-cols-2 lg:grid-cols-4 gap-8">
          <div>
            <p className="font-mono tabular-nums text-2xl font-semibold text-[#0A1628] dark:text-white">3 Roles</p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Super Admin, Merchant, Customer</p>
          </div>
          <div>
            <p className="font-mono tabular-nums text-2xl font-semibold text-[#0A1628] dark:text-white">16 Tables</p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Normalized PostgreSQL with RLS</p>
          </div>
          <div>
            <p className="font-mono tabular-nums text-2xl font-semibold text-[#0A1628] dark:text-white">HMAC-SHA256</p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Signed API calls and webhooks</p>
          </div>
          <div>
            <p className="font-mono tabular-nums text-2xl font-semibold text-[#0A1628] dark:text-white">TOTP MFA</p>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Authenticator protection for admins</p>
          </div>
        </div>
      </section>

      {/* Capabilities List */}
      <section className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1526]">
        <div className="max-w-7xl mx-auto px-6 py-16 lg:py-20">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl lg:text-3xl font-bold tracking-tight text-[#0A1628] dark:text-white">
              Core payment infrastructure
            </h2>
            <p className="mt-3 text-slate-600 dark:text-slate-300 text-sm lg:text-base">
              Built with strict financial accuracy, explicit bank reconciliation workflows, and zero client-side trust assumptions.
            </p>
          </div>

          <div className="mt-12 grid grid-cols-1 md:grid-cols-2 gap-x-12 gap-y-10">
            {CAPABILITIES.map((cap) => (
              <div key={cap.index} className="pt-6 border-t border-slate-200 dark:border-slate-800">
                <p className="font-mono text-xs text-[#1D4ED8] dark:text-blue-400">{cap.index}</p>
                <h3 className="mt-2 font-display text-lg font-semibold text-[#0A1628] dark:text-white">
                  {cap.title}
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">{cap.body}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Security Architecture Split */}
      <section className="border-t border-slate-200 dark:border-slate-800 bg-[#F7F9FC] dark:bg-[#07101F]">
        <div className="max-w-7xl mx-auto px-6 py-16 lg:py-20 grid grid-cols-1 lg:grid-cols-12 gap-12 items-stretch">
          <div className="lg:col-span-5 rounded-lg overflow-hidden border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F1B30] min-h-[280px]">
            <img
              src={securityVaultImg}
              alt="Layered security blocks in navy anodized aluminum and frosted glass"
              referrerPolicy="no-referrer"
              className="w-full h-full object-cover"
            />
          </div>

          <div className="lg:col-span-7 flex flex-col justify-center">
            <h2 className="font-display text-2xl lg:text-3xl font-bold tracking-tight text-[#0A1628] dark:text-white">
              Defense in depth at every payment boundary
            </h2>
            <p className="mt-3 text-sm lg:text-base text-slate-600 dark:text-slate-300 max-w-2xl">
              Sensitive operations run exclusively on the server with hashed secrets, parameterized SQL queries, and immutable audit history. No security control relies on frontend visibility.
            </p>

            <div className="mt-8 grid grid-cols-1 sm:grid-cols-2 gap-6">
              <div className="flex gap-3">
                <ShieldCheck className="w-5 h-5 text-[#1D4ED8] dark:text-blue-400 shrink-0 mt-0.5" />
                <div>
                  <h3 className="text-sm font-semibold text-[#0A1628] dark:text-white">Hashed API Secrets</h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    Secret keys are displayed exactly once on creation or rotation and persisted strictly as SHA-256 hashes.
                  </p>
                </div>
              </div>
              <div className="flex gap-3">
                <Lock className="w-5 h-5 text-[#1D4ED8] dark:text-blue-400 shrink-0 mt-0.5" />
                <div>
                  <h3 className="text-sm font-semibold text-[#0A1628] dark:text-white">Replay & Duplicate Defense</h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    Five-minute timestamp validation, idempotency keys, and unique UTR constraints stop duplicate submissions.
                  </p>
                </div>
              </div>
              <div className="flex gap-3">
                <CheckCircle2 className="w-5 h-5 text-[#1D4ED8] dark:text-blue-400 shrink-0 mt-0.5" />
                <div>
                  <h3 className="text-sm font-semibold text-[#0A1628] dark:text-white">Honest Verification States</h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    QR generation never marks an order paid. Automatic verification stays off until licensed provider keys are active.
                  </p>
                </div>
              </div>
              <div className="flex gap-3">
                <ShieldCheck className="w-5 h-5 text-[#1D4ED8] dark:text-blue-400 shrink-0 mt-0.5" />
                <div>
                  <h3 className="text-sm font-semibold text-[#0A1628] dark:text-white">Outbound Destination Guards</h3>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                    Webhook and callback URLs enforce HTTPS and block private, loopback, and link-local destinations.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0B1526]">
        <div className="max-w-7xl mx-auto px-6 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-slate-600 dark:text-slate-400">
          <div className="flex flex-wrap items-center gap-3">
            <span className="font-display font-bold text-[#0A1628] dark:text-white">PAYNEX</span>
            <span aria-hidden="true">·</span>
            <span>Universal Payment Management Platform</span>
            <span aria-hidden="true">·</span>
            <span>No claim of 100% security is made; enable Live Mode only after legal and provider approval.</span>
          </div>
          <div className="flex items-center gap-4 shrink-0">
            <button
              type="button"
              onClick={onToggleTheme}
              className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 hover:text-[#0A1628] dark:hover:text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              aria-label="Toggle color theme"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              <span>{darkMode ? 'Light mode' : 'Dark mode'}</span>
            </button>
          </div>
        </div>
      </footer>
    </main>
  );
}
