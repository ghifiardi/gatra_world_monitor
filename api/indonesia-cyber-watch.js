import { fetchBigQueryWatch } from './_watch-bigquery.js';
import { publicIntelligence, openCtiTargets } from './_indonesia-intelligence.js';
import { summarizeIdentityFeed } from './_indonesia-identity.js';
import { loadAdvisories, readFeedText } from './_indonesia-advisories.js';

export const config = { regions: ['sin1'], maxDuration: 60 };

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

// Vercel Node provides IncomingMessage, while Vite and tests use Web Requests.
export default async function handler(request, response) {
  if (request instanceof Request) return handleRequest(request);
  const result = await handleRequest(new Request(new URL(request.url, 'https://localhost'), {
    method: request.method,
    headers: request.headers.authorization ? { Authorization: request.headers.authorization } : {},
  }));
  response.statusCode = result.status;
  result.headers.forEach((value, name) => response.setHeader(name, value));
  response.end(await result.text());
}

async function handleRequest(request) {
  if (request.method !== 'GET') return json({ error: 'Method not allowed' }, 405);
  const feed = new URL(request.url).searchParams.get('feed');
  if (feed === 'exercise') {
    const now = Date.now();
    const generatedAt = new Date(now).toISOString();
    const records = [
      ['Jakarta', 'Banking', ['edr_execution', 'tool_audit', 'policy_denial']],
      ['Surabaya', 'Telecom', ['forensic_review', 'approved_test']],
      ['Medan', 'Technology', ['agent_invocation']],
      ['Makassar', 'Healthcare', ['human_operation', 'unauthorized_access']],
      ['Jayapura', 'Government', []],
    ];
    const events = records.map(([assetCity, sector, types], index) => ({
      id: 'exercise-' + index, assetCity, sector, affectedCountry: 'ID',
      windowStart: new Date(now - (index + 1) * 300000).toISOString(),
      windowEnd: new Date(now - index * 300000).toISOString(),
      failedSignIns: types.length ? 0 : 32, distinctAccounts: types.length ? 0 : 8,
      findings: types.map(type => ({ type, reference: 'example-' + type, tool: index < 2 ? 'ARTEX' : null })),
    }));
    return json({ ...summarizeIdentityFeed({ generatedAt, events }, now), exercise: true });
  }
  if (feed === 'advisories') {
    const data = await loadAdvisories();
    const available = data.sources.every(source => source.status === 'ok');
    return json(data, 200, available ? 'public, s-maxage=300' : 'no-store');
  }

  if (feed === 'intelligence') {
    const data = await publicIntelligence();
    const healthy = data.claims.status === 'live' && data.cloudflare.status !== 'unavailable';
    return json(data, 200, healthy ? 'public, s-maxage=300' : 'no-store');
  }
  if (!['identity', 'opencti', 'bigquery'].includes(feed)) return json({ error: 'Unknown feed' }, 400);
  const accessToken = process.env.INDONESIA_WATCH_ACCESS_TOKEN;
  const feedToken = process.env.INDONESIA_WATCH_IDENTITY_TOKEN;
  const feedUrl = process.env.INDONESIA_WATCH_IDENTITY_URL;
  if (!accessToken || accessToken.length < 32) {
    return json({ error: 'Identity feed is not configured' }, 503);
  }
  if (!await tokenMatches(request.headers.get('Authorization'), accessToken)) {
    return json({ error: 'Analyst access token required' }, 401);
  }

  if (feed === 'bigquery') {
    if (!process.env.INDONESIA_WATCH_TENANT_ID?.trim() || process.env.VERCEL_ENV !== 'production') return json({ error: 'BigQuery not configured' }, 503);
    try {
      return json(await fetchBigQueryWatch());
    } catch (error) {
      // Only log fixed operational labels. Upstream exceptions can contain credentials.
      const label = error instanceof Error && /^(Google STS HTTP \d{3}|BigQuery HTTP \d{3}|Incomplete query|Missing workload identity|Missing Google access token)$/.test(error.message)
        ? error.message : 'Watch authentication or query failure';
      console.error('[indonesia-watch]', label);
      return json({ error: 'BigQuery unavailable' }, 502);
    }
  }
  if (feed === 'opencti') return json(await openCtiTargets());
  if (!feedToken || !feedUrl) return json({ error: 'Identity feed is not configured' }, 503);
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
