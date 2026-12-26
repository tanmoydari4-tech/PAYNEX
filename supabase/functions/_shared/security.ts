// Shared security & anti-abuse utilities for Supabase Edge Functions (Deno runtime)

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Extracts caller IP cleanly and hashes it before storing/bucketing to reduce PII exposure.
 */
export async function getClientIpHash(req: Request): Promise<string> {
  const cfIp = req.headers.get('cf-connecting-ip');
  const forwarded = req.headers.get('x-forwarded-for')?.split(',')[0]?.trim();
  const realIp = req.headers.get('x-real-ip');
  const rawIp = (cfIp || forwarded || realIp || 'unknown').slice(0, 64);
  const digest = await sha256Hex(`paynex-ip:${rawIp}`);
  return `ip_${digest.slice(0, 20)}`;
}

/**
 * Validates outbound webhook URLs against SSRF targets:
 * HTTPS only, blocks localhost, loopback, link-local metadata, and private RFC1918/IPv6 ranges.
 */
export function isSafeWebhookUrl(rawUrl: string): { ok: boolean; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'Invalid URL format' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, reason: 'Webhook endpoints must use HTTPS' };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '[::1]' ||
    host.startsWith('127.') ||
    host.startsWith('10.') ||
    host.startsWith('169.254.') ||
    host.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80')
  ) {
    return { ok: false, reason: 'Private, loopback, and link-local destinations are blocked' };
  }
  return { ok: true };
}

export function isTimestampFresh(timestampSec: number, maxSkewSeconds = 300): boolean {
  if (!Number.isFinite(timestampSec)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  return Math.abs(nowSec - timestampSec) <= maxSkewSeconds;
}

/**
 * Rejects temporary banned IP/key/account actors before touching business queries.
 */
export async function isActorBlocked(
  // deno-lint-ignore no-explicit-any
  supabase: any,
  actorKey: string
): Promise<boolean> {
  const { data } = await supabase
    .from('blocked_actors')
    .select('blocked_until')
    .eq('actor_key', actorKey)
    .maybeSingle();

  if (!data?.blocked_until) return false;
  return new Date(String(data.blocked_until)).getTime() > Date.now();
}

/**
 * Distributed atomic rate limiter backed by PostgreSQL RPC.
 * Fails closed on abuse bursts with HTTP 429 and Retry-After metadata.
 */
export async function enforceDistributedRateLimit(
  // deno-lint-ignore no-explicit-any
  supabase: any,
  bucketKey: string,
  maxRequests: number,
  windowSeconds: number
): Promise<{ allowed: boolean; retryAfterSeconds: number }> {
  const { data, error } = await supabase.rpc('check_and_increment_rate_limit', {
    p_bucket_key: bucketKey,
    p_max_requests: maxRequests,
    p_window_seconds: windowSeconds,
  });

  if (error || !data) {
    // Fail safe rather than permitting unbounded bulk abuse
    return { allowed: false, retryAfterSeconds: 30 };
  }

  return {
    allowed: Boolean(data.allowed),
    retryAfterSeconds: Number(data.retry_after_seconds ?? 60),
  };
}

export async function recordAbuseStrike(
  // deno-lint-ignore no-explicit-any
  supabase: any,
  actorKey: string,
  reason: string,
  blockMinutes = 30,
  threshold = 10
): Promise<void> {
  await supabase.rpc('record_abuse_strike', {
    p_actor_key: actorKey,
    p_reason: reason,
    p_block_minutes: blockMinutes,
    p_threshold: threshold,
  });
}
