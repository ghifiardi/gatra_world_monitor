import snapshots from './_indonesia-snapshot.js';
import { extractCves } from './_indonesia-identity.js';

import { bssnUrl, parseBssn, readFeedText, plainText } from '../lib/indonesia-advisories.js';
export { parseBssn, readFeedText };
const KEMHAN = 'https://csirt.kemhan.go.id';
export function parseKemhan(html) {
  const rows = [...html.matchAll(/<article class="advisory-item"[^>]*>[\s\S]*?<h3><a href="https:\/\/csirt\.kemhan\.go\.id(\/portal\/berita\/\d+)">([^<]+)<\/a><\/h3>/g)]
    .map(([, path, headline]) => {
      const title = plainText(headline).slice(0, 300);
      return { title, url: KEMHAN + path, publishedAt: null, cves: extractCves(title) };
    }).filter(row => row.title);
  if (!rows.length) throw new Error('No valid CSIRT advisories');
  return rows;
}

const SOURCES = [
  { source: 'BSSN / Id-SIRTII', url: bssnUrl, parse: text => parseBssn(JSON.parse(text)) },
  { source: 'Kemhan CSIRT', url: KEMHAN + '/', parse: parseKemhan },
];

export async function loadAdvisories() {
  const feeds = await Promise.all(SOURCES.map(async ({ source, url, parse }) => {
    try {
      const response = await fetch(url, {
        signal: AbortSignal.timeout(15_000), redirect: 'error',
        headers: { 'User-Agent': 'GATRA World Monitor/1.0 (+https://worldmonitor-gatra.vercel.app)' },
      });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const rows = parse(await readFeedText(response));
      return { source, status: 'ok', fetchedAt: new Date().toISOString(), rows: rows.slice(0, 12).map(row => ({ ...row, source })) };
    } catch (error) {
      console.warn('Advisory fetch failed', source, error.name, error.cause?.code ?? error.message.slice(0, 100));
      const snapshot = snapshots[source];
      return {
        source, status: 'unavailable', capturedAt: snapshot.capturedAt,
        rows: snapshot.rows.map(row => ({ ...row, source, capturedAt: snapshot.capturedAt })),
      };
    }
  }));
  const rows = feeds.flatMap(feed => feed.rows);
  return {
    sources: feeds.map(({ source, status, capturedAt, fetchedAt }) => ({ source, status, capturedAt, fetchedAt })),
    advisories: [...new Map(rows.map(row => [row.url, row])).values()],
  };
}
