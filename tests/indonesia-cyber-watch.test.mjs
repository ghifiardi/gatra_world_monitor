import assert from 'node:assert/strict';
import test from 'node:test';
import handler from '../api/indonesia-cyber-watch.js';
import { parseBssn, parseKemhan } from '../api/_indonesia-advisories.js';
import { summarizeIdentityFeed } from '../api/_indonesia-identity.js';

const now = Date.parse('2026-12-24T07:00:00Z');
const event = {
  id: 'obs-1', affectedCountry: 'ID', windowStart: '2026-12-24T06:45:00Z',
  windowEnd: '2026-12-24T06:50:00Z', failedSignIns: 25, distinctAccounts: 6,
  cves: ['cve-2026-34001'],
};

test('identity evidence is independent, limited to Indonesia, and omits raw log fields', () => {
  const feed = summarizeIdentityFeed({
    generatedAt: '2026-12-24T06:55:00Z',
    events: [
      { ...event, ipAddress: '192.0.2.1', findings: [
        { type: 'agent_invocation', reference: 'trace-1' },
        { type: 'human_operation', reference: 'case-1' },
        { type: 'unreviewed_claim', reference: 'claim-1' },
      ] },
      { ...event, id: 'obs-2', distinctAccounts: 1, actor: 'human', userAgent: 'AgentBot' },
      { ...event, id: 'obs-3', affectedCountry: 'SG' },
      event,
    ],
  }, now);
  assert.equal(feed.observations.length, 2);
  assert.equal(feed.stale, false);
  assert.deepEqual(feed.observations[0].cves, ['CVE-2026-34001']);
  assert.deepEqual(feed.observations[0].evidence.map(item => item.activity), ['Bot-like', 'AI agent', 'Human-operated']);
  assert.deepEqual(feed.observations[1].evidence, []);
  assert.doesNotMatch(JSON.stringify(feed), /192\.0\.2\.1|AgentBot|claim-1/);
});

test('invalid snapshots fail closed and stale snapshots are labeled', () => {
  assert.throws(() => summarizeIdentityFeed({ generatedAt: 'yesterday', events: [] }, now));
  const feed = summarizeIdentityFeed({ generatedAt: '2026-12-24T06:00:00Z', events: [] }, now);
  assert.equal(feed.stale, true);
});

test('advisory parsers retain official links and source timestamps', () => {
  assert.deepEqual(parseBssn({ data: [{
    slug: 'security-advisory-example', title: 'Update &amp; patch', excerpt: 'CVE-2026-34001', dateRaw: '2026-12-24T10:00:00',
  }] }), [{
    title: 'Update & patch', url: 'https://idsirtii.bssn.go.id/publications/advisories/security-advisory-example',
    publishedAt: '2026-12-24T03:00:00.000Z', cves: ['CVE-2026-34001'],
  }]);
  assert.equal(parseKemhan('<article class="advisory-item"><h3><a href="https://csirt.kemhan.go.id/portal/berita/100">Security advisory</a></h3></article>')[0].publishedAt, null);
  assert.throws(() => parseKemhan('<title>Verification required</title>'));
});

test('the private route authenticates before contacting the identity exporter', async (t) => {
  const env = {
    INDONESIA_WATCH_ACCESS_TOKEN: 'unit-test-analyst-token-32-characters',
    INDONESIA_WATCH_IDENTITY_URL: 'https://identity.example.test/feed',
    INDONESIA_WATCH_IDENTITY_TOKEN: 'unit-test-upstream-token',
  };
  for (const [key, value] of Object.entries(env)) {
    const prior = process.env[key];
    process.env[key] = value;
    t.after(() => {
      if (prior === undefined) delete process.env[key];
      else process.env[key] = prior;
    });
  }
  const fetch = t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(url.href, env.INDONESIA_WATCH_IDENTITY_URL);
    assert.equal(options.headers.Authorization, `Bearer ${env.INDONESIA_WATCH_IDENTITY_TOKEN}`);
    assert.equal(options.redirect, 'error');
    return Response.json({ generatedAt: new Date().toISOString(), events: [] });
  });
  const url = 'http://localhost/api/indonesia-cyber-watch?feed=identity';
  const denied = await handler(new Request(url, { headers: { Authorization: 'Bearer invalid' } }));
  assert.equal(denied.status, 401);
  assert.equal(fetch.mock.callCount(), 0);
  const accepted = await handler(new Request(url, {
    headers: { Authorization: `Bearer ${env.INDONESIA_WATCH_ACCESS_TOKEN}` },
  }));
  assert.equal(accepted.status, 200);
  assert.equal(accepted.headers.get('Cache-Control'), 'no-store');
  assert.deepEqual((await accepted.json()).observations, []);
});

test('public advisories remain available when one publisher fails', async (t) => {
  t.mock.method(globalThis, 'fetch', async url => url.startsWith('https://idsirtii.')
    ? Response.json({ data: [{ slug: 'advisory-one', title: 'Advisory one' }] })
    : new Response('Service unavailable', { status: 503 }));
  const response = await handler(new Request('http://localhost/api/indonesia-cyber-watch?feed=advisories'));
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.advisories.filter(row => !row.capturedAt).length, 1);
  assert.ok(data.advisories.some(row => row.capturedAt && row.source === 'Kemhan CSIRT'));
  assert.deepEqual(data.sources.map(source => source.status), ['ok', 'unavailable']);
});

test('Node adapter returns timestamped live listings and only caches complete results', async t => {
  let kemhanOnline = true;
  t.mock.method(globalThis, 'fetch', async url => {
    if (url.startsWith('https://idsirtii.')) {
      return Response.json({ data: [{ slug: 'new-advisory', title: 'Current advisory' }] });
    }
    return kemhanOnline
      ? new Response('<article class="advisory-item"><h3><a href="https://csirt.kemhan.go.id/portal/berita/101">New warning</a></h3></article>')
      : new Response('', { status: 503 });
  });
  const request = { url: '/api/indonesia-cyber-watch?feed=advisories', method: 'GET', headers: {} };
  const headers = new Headers();
  let data;
  const response = {
    setHeader: (name, value) => headers.set(name, value),
    end: body => { data = JSON.parse(body); },
  };
  await handler(request, response);
  assert.equal(response.statusCode, 200);
  assert.equal(data.advisories.length, 2);
  assert.ok(data.sources.every(item => item.status === 'ok' && Date.parse(item.fetchedAt)));
  assert.match(headers.get('cache-control'), /s-maxage=300/);
  kemhanOnline = false;
  await handler(request, response);
  assert.equal(headers.get('cache-control'), 'no-store');
  assert.ok(data.sources.find(item => item.source === 'Kemhan CSIRT').capturedAt);
});

test('ARTEX confidence requires specific corroboration, independent from intent', () => {
  const assess = (findings, assetCity = 'Jakarta') => summarizeIdentityFeed({
    generatedAt: new Date(now).toISOString(), events: [{ ...event, assetCity, findings }],
  }, now).observations[0];
  const execution = { type: 'edr_execution', tool: 'ARTEX', reference: 'endpoint-1' };
  const audit = { type: 'tool_audit', tool: 'ARTEX', reference: 'audit-2' };
  assert.equal(assess([]).artex, null);
  assert.equal(assess([{ ...execution, tool: 'Other' }]).artex, null);
  assert.equal(assess([execution]).artex, 'Suspected');
  assert.equal(assess([execution, { ...audit, reference: execution.reference }]).artex, 'Suspected');
  assert.equal(assess([execution, audit]).artex, 'Probable');
  const verified = assess([{ ...audit, type: 'forensic_review' }, { type: 'approved_test', reference: 'scope-1' }], 'unknown');
  assert.equal(verified.artex, 'Confirmed');
  assert.equal(verified.disposition, 'Approved test');
  assert.equal(verified.city, null);
  assert.equal(assess([{ type: 'policy_denial', tool: 'ARTEX', reference: 'test' }]).artex, null);
});

test('synthetic observations use a distinct route and carry a simulation flag', async () => {
  const response = await handler(new Request('https://example.test/api/indonesia-cyber-watch?feed=exercise'));
  const data = await response.json();
  assert.equal(data.exercise, true);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.ok(data.observations.every(row => row.id.startsWith('exercise-')));
  assert.ok(data.observations.some(row => row.artex === 'Probable'));
});
