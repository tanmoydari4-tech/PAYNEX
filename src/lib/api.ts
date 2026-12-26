// Thin API client keeping bearer tokens strictly in JS memory (never localStorage/sessionStorage).

let memoryToken: string | null = null;

export function setAuthToken(token: string | null) {
  memoryToken = token;
}

export function getAuthToken(): string | null {
  return memoryToken;
}

export class ApiError extends Error {
  status: number;
  data: Record<string, unknown>;
  constructor(message: string, status: number, data: Record<string, unknown> = {}) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '');

function resolveApiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  return API_BASE_URL ? `${API_BASE_URL}${path.startsWith('/') ? path : `/${path}`}` : path;
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    body?: unknown;
    headers?: Record<string, string>;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {
    ...(options.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(memoryToken ? { Authorization: `Bearer ${memoryToken}` } : {}),
    ...(options.headers ?? {}),
  };

  const response = await fetch(resolveApiUrl(path), {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const text = await response.text();
  const isHtml = /^\s*<(!doctype|html)/i.test(text);
  let parsed: Record<string, unknown> = {};
  if (text && !isHtml) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = { error: text };
    }
  }

  if (!response.ok) {
    let message: string;
    if (typeof parsed.error === 'string') {
      message = parsed.error;
    } else if (response.status === 405 || (isHtml && response.status === 404)) {
      message =
        'No backend API is running on this static host (GitHub Pages only serves frontend files). Connect VITE_API_BASE_URL to your deployed Supabase or Node.js backend, or use the live full-stack app URL.';
    } else if (isHtml) {
      message = `Backend request failed (${response.status}). Please verify your API server URL.`;
    } else {
      message = `Request failed (${response.status})`;
    }
    throw new ApiError(message, response.status, parsed);
  }
  return parsed as T;
}

export async function downloadAuthenticatedCsv(path: string, filename: string) {
  const response = await fetch(resolveApiUrl(path), {
    headers: memoryToken ? { Authorization: `Bearer ${memoryToken}` } : {},
  });
  if (!response.ok) {
    throw new ApiError('Could not export CSV report.', response.status);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
