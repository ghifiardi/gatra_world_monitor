import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
import { readSnapshot } from '../api/_watch-bigquery.js';

const dashboard = 'https://worldmonitor-gatra.vercel.app/?watch=indonesia';
const run = promisify(execFile);

async function query() {
  const { stdout } = await run('gcloud', ['auth', 'print-access-token', '--quiet'], { timeout: 15000 });
  return readSnapshot({ project_id: 'gatra-prd-c335' }, stdout.trim());
}

export function createReader(page, load = query, clock = Date.now) {
  let pending;
  let next = 0;
  return async ({ frame }, ...args) => {
    const eligible = () => frame === page.mainFrame() && frame.url() === dashboard;
    if (args.length || !eligible()) throw new Error('Reader restricted to the production watch tab');
    if (!pending || clock() >= next) {
      next = clock() + 300000;
      pending = load().catch(() => {
        // Never pass subprocess output, credentials, or cloud errors into the page.
        console.error('Watch query failed. Check gcloud sign-in and BigQuery permissions.');
        throw new Error('Local query failed');
      });
    }
    const result = await pending;
    if (!eligible()) throw new Error('Dashboard changed');
    return result;
  };
}

async function launch() {
  process.env.INDONESIA_WATCH_TENANT_ID = 'tenant_001';
  const { chromium } = await import('@playwright/test');
  const check = process.argv.includes('--check');
  const browser = await chromium.launch({ channel: 'chrome', headless: check });
  try {
    const page = await browser.newPage({ serviceWorkers: 'block' });
    await page.exposeBinding('readGatraWatchLocal', createReader(page));
    await page.goto(dashboard, { waitUntil: 'domcontentloaded' });
    await page.locator('.iw-siem-health:visible').waitFor({ timeout: 75000 });
    console.log('Production dashboard received a filtered BigQuery snapshot for tenant_001.');
    console.log(await page.locator('.ai-state').innerText());
    if (!check) {
      console.log('Close this Chrome window to stop the reader.');
      await page.waitForEvent('close', { timeout: 0 });
    }
  } finally {
    await browser.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  launch().catch(() => {
    console.error('Reader stopped. Check Chrome, gcloud, and the production watch deployment.');
    process.exitCode = 1;
  });
}
