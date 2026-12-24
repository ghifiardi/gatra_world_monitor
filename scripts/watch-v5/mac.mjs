import { chromium } from 'playwright';
import { execFile } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const url = 'https://worldmonitor-gatra.vercel.app/watch-v5.html';
const local = await readFile(new URL('../../public/watch-v5.html', import.meta.url), 'utf8');
const response = await fetch(url, { redirect: 'error', cache: 'no-store' });
if (!response.ok || await response.text() !== local) throw Error('Production v5 differs from this checkout. Update before connecting.');
const args = process.argv.slice(2);
const check = args[0] === '--check';
if (check) args.shift();
if (!args.length || !process.env.ICW_COMPOSE_DIR) throw Error('Set ICW_COMPOSE_DIR and supply SSH destination.');
const reader = fileURLToPath(new URL('read.py', import.meta.url));
const browser = await chromium.launch({ channel: 'chrome', headless: check });
try {
  const page = await browser.newPage({ serviceWorkers: 'block' });
  let html, due = 0;
  await page.context().route('**/*', async route => {
    const req = route.request();
    if (req.url().split('#')[0] !== url || !req.isNavigationRequest() ||
        req.frame() !== page.mainFrame() || req.method() !== 'GET') return route.abort();
    if (Date.now() >= due) {
      due = Date.now() + 300000;
      try {
        const result = await promisify(execFile)('python3', ['-B',reader,'--stdout','--',...args],
          { timeout: 65000, maxBuffer: 2000000 });
        html = result.stdout;
      } catch {
        console.error('OpenObserve read failed. Check authorized SSH access and Compose path.');
      }
    }
    if (!html) return route.abort();
    return route.fulfill({ contentType: 'text/html; charset=utf-8', headers: {'Cache-Control':'no-store'}, body:html });
  });
  await page.goto(url, { timeout: 75000 });
  await page.locator('#mode').filter({hasText:'PRIVATE'}).waitFor();
  console.log(await page.locator('#status').innerText(), await page.locator('#metrics button').first().innerText());
  if (check) {
    await page.locator('circle').first().click({timeout:5000});
    await page.locator('#metrics button').nth(3).click();
    console.log(await page.locator('#title').innerText());
  } else await page.waitForEvent('close',{timeout:0});
} finally {
  await browser.close();
}
