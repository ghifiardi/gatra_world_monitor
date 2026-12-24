import test from 'node:test';
import assert from 'node:assert/strict';
import handler from '../api/indonesia-cyber-watch.js';
import { parseClaims, parseRadar, organizationTargets } from '../api/_indonesia-intelligence.js';

test('country claims require the Indonesia marker and exclude claim payloads', () => {
  const card = '<a href="/id/YWJj" class="victim-title text-truncate">Example</a><a href="/map/ID"></a><a class="rl-group-badge">Group</a>Discovered:</strong> 2026-12-01';
  assert.deepEqual(parseClaims(card + card + 'private description'), [{
    organization: 'Example', group: 'Group', discovered: '2026-12-01', url: 'https://www.ransomware.live/id/YWJj',
  }]);
  assert.throws(() => parseClaims(card.replace('/map/ID', '/map/SG')));
});

test('Radar uses the target country and distinguishes missing rank from zero', () => {
  const row = { targetCountryAlpha2: 'SG', originCountryAlpha2: 'ID', value: '1.25' };
  const data = { success: true, result: { top_0: [row] } };
  assert.equal(parseRadar(data).share, null);
  row.targetCountryAlpha2 = 'ID';
  assert.equal(parseRadar(data).share, 1.25);
  row.value = null;
  assert.throws(() => parseRadar(data));
});

const modified = '2026-01-01T00:00:00Z';
const objects = [
  { id: 'a', type: 'campaign', name: 'Example campaign' },
  { id: 'b', type: 'identity', identity_class: 'organization', name: 'Example' },
  { id: 'c', type: 'location', country: 'ID' },
  { id: 'd', type: 'relationship', relationship_type: 'located-at', source_ref: 'b', target_ref: 'c' },
  { id: 'e', type: 'relationship', relationship_type: 'targets', source_ref: 'a', target_ref: 'b' },
].map(item => ({ ...item, modified }));

test('OpenCTI needs an active targeting relationship and Indonesian organization', () => {
  assert.equal(organizationTargets(objects)[0].organization, 'Example');
  assert.deepEqual(organizationTargets(objects.filter(item => item.id !== 'd')), []);
  assert.deepEqual(organizationTargets([...objects, { ...objects[4], modified: '2026-02-01T00:00:00Z', revoked: true }]), []);
});

test('private OpenCTI route authenticates and joins TAXII pages without exposing tokens', async t => {
  const token = 'x'.repeat(35);
  for (const [key, value] of Object.entries({
    INDONESIA_WATCH_ACCESS_TOKEN: token, OPENCTI_TOKEN: 'test-upstream',
    OPENCTI_TAXII_OBJECTS_URL: 'https://example.test/objects/',
  })) {
    const old = process.env[key];
    process.env[key] = value;
    t.after(() => {
      if (old === undefined) delete process.env[key];
      else process.env[key] = old;
    });
  }
  const fetch = t.mock.method(globalThis, 'fetch', async (url, options) => {
    assert.equal(options.headers.Authorization, 'Bearer test-upstream');
    return Response.json(url.searchParams.has('next') ? { objects: objects.slice(3) } :
      { objects: objects.slice(0, 3), more: true, next: 'second' });
  });
  const url = 'https://example.test/api/indonesia-cyber-watch?feed=opencti';
  assert.equal((await handler(new Request(url))).status, 401);
  assert.equal(fetch.mock.callCount(), 0);
  const response = await handler(new Request(url, { headers: { Authorization: 'Bearer ' + token } }));
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const data = await response.json();
  assert.equal(data.data[0].organization, 'Example');
  assert.doesNotMatch(JSON.stringify(data), /test-upstream/);
});
