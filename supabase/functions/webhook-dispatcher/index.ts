// Supabase Edge Function: webhook-dispatcher
// Dispatches signed webhook events with redirect revalidation and SSRF protection.

import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import { hmacSha256Hex, isSafeWebhookUrl } from '../_shared/security.ts';

Deno.serve(async (req: Request) => {
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), { status: 405 });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL');
  const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');
  const internalToken = Deno.env.get('PAYNEX_DISPATCHER_SECRET');
  if (!supabaseUrl || !serviceRoleKey || !internalToken) {
    return new Response(JSON.stringify({ error: 'Dispatcher secrets not configured' }), { status: 503 });
  }

  const authHeader = req.headers.get('authorization');
  if (authHeader !== `Bearer ${internalToken}`) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 });
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { eventId } = await req.json();
  const { data: event } = await supabase
    .from('webhook_events')
    .select('*, webhook_endpoints(url, signing_secret_prefix, is_active)')
    .eq('event_id', eventId)
    .single();

  if (!event || !event.webhook_endpoints?.is_active) {
    return new Response(JSON.stringify({ error: 'Active webhook event not found' }), { status: 404 });
  }

  const targetUrl = String(event.webhook_endpoints.url);
  const check = isSafeWebhookUrl(targetUrl);
  if (!check.ok) {
    await supabase.from('webhook_events').update({ delivery_status: 'FAILED', last_error: check.reason }).eq('id', event.id);
    return new Response(JSON.stringify({ error: check.reason }), { status: 400 });
  }

  const payloadString = JSON.stringify(event.payload);
  const timestamp = String(event.event_timestamp);
  const signature = await hmacSha256Hex(internalToken, `${timestamp}.${payloadString}`);

  try {
    // Disallow automatic redirects to prevent open-redirect SSRF bypasses
    const response = await fetch(targetUrl, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        'X-PAYNEX-Event-Id': event.event_id,
        'X-PAYNEX-Event-Type': event.event_type,
        'X-PAYNEX-Timestamp': timestamp,
        'X-PAYNEX-Signature': `v1=${signature}`,
      },
      body: payloadString,
      signal: AbortSignal.timeout(8000),
    });

    if (response.status >= 300 && response.status < 400) {
      await supabase
        .from('webhook_events')
        .update({ delivery_status: 'FAILED', last_http_status: response.status, last_error: 'Redirects are disallowed' })
        .eq('id', event.id);
      return new Response(JSON.stringify({ delivered: false, reason: 'Redirects blocked' }), { status: 200 });
    }

    const ok = response.status >= 200 && response.status < 300;
    await supabase
      .from('webhook_events')
      .update({
        delivery_status: ok ? 'DELIVERED' : 'RETRYING',
        attempts: event.attempts + 1,
        last_http_status: response.status,
        delivered_at: ok ? new Date().toISOString() : null,
        next_retry_at: ok ? null : new Date(Date.now() + 60_000 * Math.pow(2, event.attempts)).toISOString(),
      })
      .eq('id', event.id);

    return new Response(JSON.stringify({ delivered: ok, httpStatus: response.status }), { status: 200 });
  } catch (err) {
    await supabase
      .from('webhook_events')
      .update({
        delivery_status: 'RETRYING',
        attempts: event.attempts + 1,
        last_error: err instanceof Error ? err.message : 'Delivery error',
        next_retry_at: new Date(Date.now() + 60_000).toISOString(),
      })
      .eq('id', event.id);
    return new Response(JSON.stringify({ delivered: false }), { status: 200 });
  }
});
