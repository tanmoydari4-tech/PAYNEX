import type { AppView, AuthUser } from '../types';

interface PublicHeaderProps {
  currentView: AppView;
  user: AuthUser | null;
  onNavigate: (view: AppView) => void;
}

export function PublicHeader({ currentView, user, onNavigate }: PublicHeaderProps) {
  const handlePrimaryAction = () => {
    if (user?.role === 'SUPER_ADMIN') {
      onNavigate('admin');
    } else if (user?.role === 'MERCHANT') {
      onNavigate('merchant');
    } else {
      onNavigate('login');
    }
  };

  const navClass = (active: boolean) =>
    `whitespace-nowrap shrink-0 text-sm font-medium transition-colors pb-0.5 ${
      active
        ? 'text-[#0A1628] dark:text-white border-b border-[#1D4ED8]'
        : 'text-slate-600 dark:text-slate-300 hover:text-[#0A1628] dark:hover:text-white'
    }`;

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800/80 bg-white/95 dark:bg-[#07101F]/95 backdrop-blur">
      <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
        <button
          type="button"
          onClick={() => onNavigate('landing')}
          className="font-display text-lg font-bold tracking-tight text-[#0A1628] dark:text-white whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded"
        >
          PAYNEX
        </button>

        <nav className="hidden md:flex items-center gap-7" aria-label="Primary">
          <button type="button" onClick={() => onNavigate('landing')} className={`${navClass(currentView === 'landing')} cursor-pointer`}>
            Overview
          </button>
          <button type="button" onClick={() => onNavigate('register')} className={`${navClass(currentView === 'register')} cursor-pointer`}>
            Merchants
          </button>
          <button type="button" onClick={() => onNavigate('checkout')} className={`${navClass(currentView === 'checkout')} cursor-pointer`}>
            Checkout
          </button>
          <button type="button" onClick={() => onNavigate('docs')} className={`${navClass(currentView === 'docs')} cursor-pointer`}>
            Docs
          </button>
        </nav>

        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={handlePrimaryAction}
            className="px-4 py-2 text-sm font-medium rounded-md bg-[#1D4ED8] text-white hover:bg-[#1E40AF] transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-[#1D4ED8]"
          >
            {user ? (user.role === 'SUPER_ADMIN' ? 'Admin Console' : 'Merchant Console') : 'Sign In'}
          </button>
        </div>
      </div>
    </header>
  );
}
