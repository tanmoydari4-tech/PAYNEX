export function formatInr(amount: number | null | undefined): string {
  const value = Number(amount ?? 0);
  return new Intl.NumberFormat('en-IN', {
    style: 'currency',
    currency: 'INR',
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(Number.isFinite(value) ? value : 0);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return new Intl.DateTimeFormat('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(d);
}

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return new Intl.DateTimeFormat('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  }).format(d);
}

export function statusTextClass(status: string): string {
  const s = status.toUpperCase();
  if (s === 'SUCCESSFUL' || s === 'APPROVED' || s === 'COMPLETED' || s === 'ACTIVE' || s === 'VERIFIED' || s === 'DELIVERED') {
    return 'text-emerald-700 dark:text-emerald-400 font-medium';
  }
  if (s === 'PENDING' || s === 'PENDING_VERIFICATION' || s === 'REQUESTED' || s === 'PROCESSING' || s === 'RETRYING' || s === 'WARN') {
    return 'text-amber-700 dark:text-amber-400 font-medium';
  }
  if (s === 'FAILED' || s === 'REJECTED' || s === 'SUSPENDED' || s === 'REVOKED' || s === 'HIGH' || s === 'CRITICAL') {
    return 'text-rose-700 dark:text-rose-400 font-medium';
  }
  return 'text-slate-600 dark:text-slate-400 font-medium';
}

export function humanizeStatus(status: string): string {
  return status
    .toLowerCase()
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}
