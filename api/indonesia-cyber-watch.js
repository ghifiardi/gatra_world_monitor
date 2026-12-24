import { summarizeIdentityFeed } from './_indonesia-identity.js';
import { loadAdvisories, readFeedText } from './_indonesia-advisories.js';

export const config = { runtime: 'edge', regions: ['sin1'] };

function json(data, status = 200, cache = 'no-store') {
  return Response.json(data, {
    status,
    headers: { 'Cache-Control': cache, 'X-Content-Type-Options': 'nosniff' },
  });
}

async function tokenMatches(header, secret) {
  if (!header?.startsWith('Bearer ') || header.length > 512) return false;
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'],
  );
  const expected = await crypto.subtle.sign('HMAC', key, encoder.encode(secret));
  return crypto.subtle.verify('HMAC', key, expected, encoder.encode(header.slice(7)));
}

export default async function handler(request) {
  if (request.method !== 'GET') return json({ error: 'Method not allowed' }, 405);
  const feed = new URL(request.url).searchParams.get('feed');
  if (feed === 'advisories') {
    const data = await loadAdvisories();
    const available = data.advisories.length > 0 || data.sources.some(source => source.status === 'ok');
    return json(data, available ? 200 : 503, available ? 'public, s-maxage=300' : 'no-store');
  }

  if (feed !== 'identity') return json({ error: 'Unknown feed' }, 400);
  const accessToken = process.env.INDONESIA_WATCH_ACCESS_TOKEN;
  const feedToken = process.env.INDONESIA_WATCH_IDENTITY_TOKEN;
  const feedUrl = process.env.INDONESIA_WATCH_IDENTITY_URL;
  if (!accessToken || accessToken.length < 32 || !feedToken || !feedUrl) {
    return json({ error: 'Identity feed is not configured' }, 503);
  }
  if (!await tokenMatches(request.headers.get('Authorization'), accessToken)) {
    return json({ error: 'Analyst access token required' }, 401);
  }

  try {
    const url = new URL(feedUrl);
    if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid feed URL');
    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${feedToken}`, Accept: 'application/json' },
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(8_000),
    });
    if (!response.ok) throw new Error('Identity feed request failed');
    return json(summarizeIdentityFeed(JSON.parse(await readFeedText(response))));
  } catch {
    return json({ error: 'Identity feed unavailable' }, 502);
  }
}
