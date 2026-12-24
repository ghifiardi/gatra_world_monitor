import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { chromium } from 'playwright';
import { checkDashboard } from './check.mjs';

test('Mac reader --check with synthetic private reports', async t => {
  const browser = await chromium.launch({ channel: 'chrome' });
  t.after(() => browser.close());
  for (const [label, countries, expected] of [
    ['empty window', {}, ''],
    ['quiet window', { ID: { n: 5, bots: 0 } }, ''],
    ['unmapped sources only', { '??': { n: 5, bots: 2 } }, ''],
    ['mapped malicious bots', { ID: { n: 5, bots: 2 } }, 'ID'],
  ]) {
    await t.test(label, async sub => {
      const page = await browser.newPage({ offline: true });
      sub.after(() => page.close());
      const now = Date.now();
      const html = execFileSync('python3', ['-B', '-c',
        'import json,sys,read; print(read.render(json.load(sys.stdin),None))'], {
        cwd: new URL('.', import.meta.url),
        encoding: 'utf8',
        input: JSON.stringify({ countries, end: now, received: now, latest: Object.keys(countries).length ? now : 0 }),
      });
      await page.setContent(html);
      assert.equal(await page.locator('svg circle').count(), expected ? 1 : 0);
      await checkDashboard(page);
      assert.equal(await page.locator('#country').inputValue(), expected);
      assert.match(await page.locator('#metrics button.on').innerText(), /AI markers/);
    });
  }
});
