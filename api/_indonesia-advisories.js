import snapshots from './_indonesia-snapshot.js';
import { extractCves } from './_indonesia-identity.js';

const BSSN = 'https://idsirtii.bssn.go.id';
const KEMHAN = 'https://csirt.kemhan.go.id';
const ENTITIES = { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ' };

function plainText(value) {
  if (typeof value !== 'string') return '';
  return value.replace(/<[^>]*>/g, ' ').replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (entity, name) => {
    if (!name.startsWith('#')) return ENTITIES[name] ?? entity;
    const hexadecimal = name[1].toLowerCase() === 'x';
    const code = Number.parseInt(name.slice(hexadecimal ? 2 : 1), hexadecimal ? 16 : 10);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : entity;
  }).replace(/\s+/g, ' ').trim();
}

export async function readFeedText(response) {
  if (!response.body) throw new Error('Missing feed body');
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let length = 0;
  let text = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      length += value.byteLength;
      if (length > 512_000) throw new Error('Feed too large');
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel();
  }
}

export function parseBssn(data) {
  if (!Array.isArray(data?.data)) throw new Error('Invalid BSSN advisory format');
  const rows = data.data.flatMap(item => {
    const title = plainText(item?.title).slice(0, 300);
    if (!title || typeof item?.slug !== 'string' || !/^[a-z0-9-]{1,250}$/.test(item.slug)) return [];
    // The publisher gives local Jakarta wall-clock timestamps without an offset.
    const timestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(item.dateRaw)
      ? Date.parse(`${item.dateRaw}+07:00`) : NaN;
    return [{
      title,
      url: `${BSSN}/publications/advisories/${item.slug}`,
      publishedAt: Number.isFinite(timestamp) ? new Date(timestamp).toISOString() : null,
      cves: extractCves(`${title} ${plainText(item.excerpt)}`),
    }];
  });
  if (data.data.length && !rows.length) throw new Error('No valid BSSN advisories');
  return rows;
}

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
  { source: 'BSSN / Id-SIRTII', url: `${BSSN}/api/posts?per_page=12&page=1&category=security-advisories`, parse: text => parseBssn(JSON.parse(text)) },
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
