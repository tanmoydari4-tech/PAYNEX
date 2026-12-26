import { useEffect, useState } from 'react';
import { AdminDashboard } from './components/AdminDashboard';
import { AuthView } from './components/AuthView';
import { CheckoutView } from './components/CheckoutView';
import { DocsView } from './components/DocsView';
import { LandingView } from './components/LandingView';
import { MerchantDashboard } from './components/MerchantDashboard';
import { PublicHeader } from './components/PublicHeader';
import { RegisterMerchantView } from './components/RegisterMerchantView';
import { apiRequest, setAuthToken } from './lib/api';
import type { AppView, AuthUser } from './types';

export default function App() {
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem('paynex_theme') === 'dark';
    } catch {
      return false;
    }
  });
  const [view, setView] = useState<AppView>(() => {
    const match = window.location.pathname.match(/^\/checkout\/([A-Za-z0-9_-]+)/);
    return match ? 'checkout' : 'landing';
  });
  const [checkoutOrderRef, setCheckoutOrderRef] = useState<string>(() => {
    const match = window.location.pathname.match(/^\/checkout\/([A-Za-z0-9_-]+)/);
    return match ? match[1] : '';
  });
  const [user, setUser] = useState<AuthUser | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    try {
      localStorage.setItem('paynex_theme', darkMode ? 'dark' : 'light');
    } catch {
      // ignore storage errors
    }
  }, [darkMode]);

  const handleToggleTheme = () => setDarkMode((prev) => !prev);

  const handleAuthenticated = (nextUser: AuthUser) => {
    setUser(nextUser);
    if (nextUser.role === 'SUPER_ADMIN') {
      setView('admin');
    } else if (nextUser.role === 'MERCHANT') {
      setView('merchant');
    } else {
      setView('checkout');
    }
  };

  const handleLogout = async (allSessions = false) => {
    try {
      await apiRequest(allSessions ? '/api/internal/auth/logout-all' : '/api/internal/auth/logout', {
        method: 'POST',
      });
    } catch {
      // ignore logout error if token already expired
    }
    setAuthToken(null);
    setUser(null);
    setView('landing');
  };

  const handleOpenCheckout = (orderRef: string) => {
    setCheckoutOrderRef(orderRef);
    setView('checkout');
  };

  if (view === 'admin' && user?.role === 'SUPER_ADMIN') {
    return (
      <AdminDashboard
        user={user}
        darkMode={darkMode}
        onToggleTheme={handleToggleTheme}
        onLogout={handleLogout}
        onOpenCheckout={handleOpenCheckout}
        onMfaUpdated={(enabled) => setUser((prev) => (prev ? { ...prev, mfaEnabled: enabled } : prev))}
      />
    );
  }

  if (view === 'merchant' && user?.role === 'MERCHANT') {
    return (
      <MerchantDashboard
        user={user}
        darkMode={darkMode}
        onToggleTheme={handleToggleTheme}
        onLogout={() => handleLogout(false)}
        onOpenCheckout={handleOpenCheckout}
        onNavigate={setView}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#F7F9FC] dark:bg-[#07101F] text-[#0A1628] dark:text-[#EEF3FA]">
      <PublicHeader currentView={view} user={user} onNavigate={setView} />
      {view === 'landing' && (
        <LandingView darkMode={darkMode} onToggleTheme={handleToggleTheme} onNavigate={setView} />
      )}
      {view === 'login' && <AuthView onAuthenticated={handleAuthenticated} onNavigate={setView} />}
      {view === 'register' && <RegisterMerchantView onNavigate={setView} />}
      {view === 'checkout' && <CheckoutView initialOrderRef={checkoutOrderRef} />}
      {view === 'docs' && <DocsView />}
    </div>
  );
}
