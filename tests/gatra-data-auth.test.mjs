import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import handler from '../api/gatra-data.js';

const VALID_TOKEN = 'a'.repeat(32);
const ORIGIN = 'https://example.com';

function makeRequest(path = '/api/gatra-data', headers = {}) {
  return new Request(`${ORIGIN}${path}`, {
    method: 'GET',
    headers,
  });
}

describe('api/gatra-data auth', () => {
  let originalFetch;
  let originalToken;
  let originalSaKey;
  let originalDiagKey;
  let fetchCalls;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    originalToken = process.env.INDONESIA_WATCH_ACCESS_TOKEN;
    originalSaKey = process.env.GOOGLE_SERVICE_ACCOUNT_KEY;
    originalDiagKey = process.env.GATRA_DIAG_KEY;
    fetchCalls = [];
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url: String(url), init });
      throw new Error('upstream-secret-detail-should-not-leak');
    };
    process.env.INDONESIA_WATCH_ACCESS_TOKEN = VALID_TOKEN;
    process.env.GOOGLE_SERVICE_ACCOUNT_KEY = JSON.stringify({
      project_id: 'test-project',
      client_email: 'test@example.iam.gserviceaccount.com',
      private_key: 'not-a-valid-key',
    });
    process.env.GATRA_DIAG_KEY = 'diag-secret-key';
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    if (originalToken === undefined) delete process.env.INDONESIA_WATCH_ACCESS_TOKEN;
    else process.env.INDONESIA_WATCH_ACCESS_TOKEN = originalToken;
    if (originalSaKey === undefined) delete process.env.GOOGLE_SERVICE_ACCOUNT_KEY;
    else process.env.GOOGLE_SERVICE_ACCOUNT_KEY = originalSaKey;
    if (originalDiagKey === undefined) delete process.env.GATRA_DIAG_KEY;
    else process.env.GATRA_DIAG_KEY = originalDiagKey;
  });

  it('refuses request when configured token is missing', async () => {
    delete process.env.INDONESIA_WATCH_ACCESS_TOKEN;
    const res = await handler(makeRequest('/api/gatra-data', { Authorization: `Bearer ${VALID_TOKEN}` }));
    assert.equal(res.status, 503);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.equal(fetchCalls.length, 0);
  });

  it('refuses request when configured token is shorter than 32 characters', async () => {
    process.env.INDONESIA_WATCH_ACCESS_TOKEN = 'short-token';
    const res = await handler(makeRequest('/api/gatra-data', { Authorization: 'Bearer short-token' }));
    assert.equal(res.status, 503);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.equal(fetchCalls.length, 0);
  });

  it('refuses request with no Authorization header', async () => {
    const res = await handler(makeRequest('/api/gatra-data'));
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.equal(fetchCalls.length, 0);
  });

  it('refuses request with wrong Authorization token', async () => {
    const res = await handler(makeRequest('/api/gatra-data', { Authorization: `Bearer ${'b'.repeat(32)}` }));
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.equal(fetchCalls.length, 0);
  });

  it('refuses ?diag without an analyst token even when diag key is provided', async () => {
    const res = await handler(makeRequest('/api/gatra-data?diag=1&key=diag-secret-key'));
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    assert.equal(fetchCalls.length, 0);
  });

  it('lets a correct token get past the auth check', async () => {
    delete process.env.GOOGLE_SERVICE_ACCOUNT_KEY;
    const res = await handler(makeRequest('/api/gatra-data', { Authorization: `Bearer ${VALID_TOKEN}` }));
    assert.equal(res.status, 500);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    const body = await res.json();
    assert.equal(body.source, 'config_error');
  });

  it('does not leak upstream error details in the final catch response', async () => {
    process.env.GOOGLE_SERVICE_ACCOUNT_KEY = '{invalid-json-upstream-secret-detail';
    const res = await handler(makeRequest('/api/gatra-data', { Authorization: `Bearer ${VALID_TOKEN}` }));
    assert.equal(res.status, 500);
    assert.equal(res.headers.get('Cache-Control'), 'no-store');
    const text = await res.text();
    assert.ok(!text.includes('upstream-secret-detail'), 'error body leaked upstream detail');
    const body = JSON.parse(text);
    assert.deepEqual(body, { error: 'Upstream data error', source: 'api_error' });
  });
});
