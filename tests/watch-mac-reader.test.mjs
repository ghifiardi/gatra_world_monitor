import test from 'node:test';
import assert from 'node:assert/strict';
import { createReader } from '../scripts/watch-mac-reader.mjs';

const dashboard = 'https://worldmonitor-gatra.vercel.app/?watch=indonesia';
test('Mac reader binds only to one top frame and fixed dashboard, never accepting query input', async () => {
  let now = 0, calls = 0, url = dashboard;
  const frame = { url: () => url };
  const read = createReader({ mainFrame: () => frame }, async () => ++calls, () => now);
  await assert.rejects(read({ frame: { ...frame } }), /restricted/);
  await assert.rejects(read({ frame }, 'tenant_002'), /restricted/);
  url = dashboard + '&extra=1';
  await assert.rejects(read({ frame }), /restricted/);
  url = dashboard.replace('worldmonitor-gatra', 'other');
  await assert.rejects(read({ frame }), /restricted/);
  assert.equal(calls, 0);
  url = dashboard;
  assert.deepEqual(await Promise.all([read({ frame }), read({ frame })]), [1, 1]);
  now = 299999;
  assert.equal(await read({ frame }), 1);
  now++;
  assert.equal(await read({ frame }), 2);
});

test('navigation before the result arrives blocks delivery', async () => {
  let url = dashboard;
  const frame = { url: () => url };
  const read = createReader({ mainFrame: () => frame }, async () => { url = 'about:blank'; return {}; });
  await assert.rejects(read({ frame }), /changed/);
});

test('reader never returns upstream error details', async t => {
  t.mock.method(console, 'error', () => {});
  const frame = { url: () => dashboard };
  const read = createReader({ mainFrame: () => frame }, async () => { throw new Error('private'); });
  await assert.rejects(read({ frame }), { message: 'Local query failed' });
});
