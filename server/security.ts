import crypto from 'node:crypto';
import net from 'node:net';

// Signing secret reads from environment with secure in-memory random fallback.
const SESSION_SECRET =
  process.env.PAYNEX_SESSION_SECRET && process.env.PAYNEX_SESSION_SECRET.length >= 24
    ? process.env.PAYNEX_SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(keyHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function hmacSha256Hex(secret: string, message: string): string {
  return crypto.createHmac('sha256', secret).update(message).digest('hex');
}

export function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function validatePasswordStrength(password: string): { ok: boolean; reason?: string } {
  if (password.length < 10) {
    return { ok: false, reason: 'Password must be at least 10 characters long.' };
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
    return { ok: false, reason: 'Password must include uppercase, lowercase, and numeric characters.' };
  }
  return { ok: true };
}

// ============================================================================
// Bearer Token Signing (stored strictly in React memory on client)
// ============================================================================

export interface SessionTokenPayload {
  sub: string;
  jti: string;
  role: 'SUPER_ADMIN' | 'MERCHANT' | 'CUSTOMER';
  exp: number;
}

export function signSessionToken(payload: SessionTokenPayload): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

export function verifySessionToken(token: string): SessionTokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  if (!header || !body || !sig) return null;
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${header}.${body}`)
    .digest('base64url');
  if (!constantTimeEqual(sig, expected)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as SessionTokenPayload;
    if (!parsed.sub || !parsed.jti || !parsed.role || !Number.isFinite(parsed.exp)) return null;
    if (Date.now() / 1000 > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

// ============================================================================
// RFC 6238 TOTP (Authenticator-based MFA for Super Admin)
// ============================================================================

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(bytes = 20): string {
  const random = crypto.randomBytes(bytes);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of random) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function decodeBase32(input: string): Buffer {
  const clean = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function computeTotpCode(secret: string, timeStepOffset = 0, timestampMs = Date.now()): string {
  const key = decodeBase32(secret);
  const counter = Math.floor(timestampMs / 1000 / 30) + timeStepOffset;
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

export function verifyTotpCode(secret: string, code: string, window = 1): boolean {
  const clean = code.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  for (let offset = -window; offset <= window; offset++) {
    if (constantTimeEqual(computeTotpCode(secret, offset), clean)) {
      return true;
    }
  }
  return false;
}

export function buildTotpUri(secret: string, email: string, issuer = 'PAYNEX'): string {
  const label = encodeURIComponent(`${issuer}:${email}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

// ============================================================================
// SSRF & URL Validation (blocks private, loopback, link-local, non-HTTPS)
// ============================================================================

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.toLowerCase().replace(/^\[|\]$/g, '');
  if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1' || normalized === '::') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe80')) return true;

  // Handle IPv4-mapped IPv6
  const v4 = normalized.startsWith('::ffff:') ? normalized.slice(7) : normalized;
  if (net.isIPv4(v4)) {
    const parts = v4.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast/reserved
  }
  return false;
}

export function validateHttpsDestinationUrl(
  rawUrl: string,
  options: { allowHttpForDev?: boolean } = {}
): { ok: boolean; normalizedUrl?: string; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, reason: 'Invalid URL format.' };
  }

  const allowedProtocols = options.allowHttpForDev ? ['https:', 'http:'] : ['https:'];
  if (!allowedProtocols.includes(parsed.protocol)) {
    return { ok: false, reason: 'Only HTTPS URLs are permitted.' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    return { ok: false, reason: 'Localhost and internal hostnames are blocked.' };
  }

  if (net.isIP(host) && isPrivateOrReservedIp(host)) {
    return { ok: false, reason: 'Private, loopback, and link-local IP addresses are blocked.' };
  }

  return { ok: true, normalizedUrl: parsed.toString() };
}

export function isTimestampFresh(timestampSec: number, maxSkewSec = 300): boolean {
  if (!Number.isFinite(timestampSec)) return false;
  return Math.abs(Math.floor(Date.now() / 1000) - timestampSec) <= maxSkewSec;
}

// ============================================================================
// Upload Validation (magic bytes + MIME allowlist + bounded size)
// ============================================================================

const ALLOWED_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/webp']);
const MAX_UPLOAD_BYTES = 2 * 1024 * 1024; // 2 MB

export function validateScreenshotDataUrl(dataUrl: string): {
  ok: boolean;
  mime?: string;
  sizeBytes?: number;
  reason?: string;
} {
  if (!dataUrl || typeof dataUrl !== 'string') {
    return { ok: false, reason: 'Invalid file payload.' };
  }
  const match = dataUrl.match(/^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    return { ok: false, reason: 'Only PNG, JPEG, or WebP images are accepted.' };
  }
  const mime = match[1];
  const base64Data = match[2];
  if (!ALLOWED_IMAGE_MIMES.has(mime)) {
    return { ok: false, reason: 'Unsupported image MIME type.' };
  }
  const buf = Buffer.from(base64Data, 'base64');
  if (buf.length === 0 || buf.length > MAX_UPLOAD_BYTES) {
    return { ok: false, reason: 'Screenshot file size must be under 2 MB.' };
  }
  // Verify magic bytes to prevent spoofed file extensions/MIME headers
  const isPng = buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
  const isJpeg = buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isWebp =
    buf.length >= 12 &&
    buf.toString('ascii', 0, 4) === 'RIFF' &&
    buf.toString('ascii', 8, 12) === 'WEBP';

  if ((mime === 'image/png' && !isPng) || (mime === 'image/jpeg' && !isJpeg) || (mime === 'image/webp' && !isWebp)) {
    return { ok: false, reason: 'File content does not match declared image format.' };
  }
  return { ok: true, mime, sizeBytes: buf.length };
}

// ============================================================================
// Dynamic UPI URI Builder & CSV Formula-Injection Sanitizer
// ============================================================================

export function buildUpiPaymentUri(params: {
  upiId: string;
  displayName: string;
  amountInr: number;
  orderRef: string;
  paymentReference: string;
}): string {
  const cleanAmount = Number(params.amountInr).toFixed(2);
  const query = new URLSearchParams({
    pa: params.upiId,
    pn: params.displayName,
    am: cleanAmount,
    cu: 'INR',
    tr: params.paymentReference,
    tn: `Order ${params.orderRef}`,
  });
  return `upi://pay?${query.toString()}`;
}

export function sanitizeCsvCell(value: unknown): string {
  const raw = String(value ?? '');
  // Guard against spreadsheet formula injection (=, +, -, @, tab, CR)
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function generateApiKeyPair(mode: 'TEST' | 'LIVE'): {
  publicKey: string;
  secretKey: string;
  secretHash: string;
  secretPrefix: string;
} {
  const tag = mode === 'LIVE' ? 'live' : 'test';
  const publicKey = `pk_${tag}_${crypto.randomBytes(12).toString('hex')}`;
  const secretKey = `sk_${tag}_${crypto.randomBytes(24).toString('hex')}`;
  return {
    publicKey,
    secretKey,
    secretHash: sha256Hex(secretKey),
    secretPrefix: secretKey.slice(0, 14),
  };
}

export function generateId(prefix = ''): string {
  const id = crypto.randomUUID();
  return prefix ? `${prefix}_${id}` : id;
}

export function generateOrderRef(): string {
  return `PNX${new Date().toISOString().slice(2, 10).replace(/-/g, '')}${crypto
    .randomBytes(3)
    .toString('hex')
    .toUpperCase()}`;
}

export function generatePaymentReference(): string {
  return `REF${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
}

export function generateMerchantCode(): string {
  return `MCH${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}
