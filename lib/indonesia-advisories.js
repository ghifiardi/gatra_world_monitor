import { extractCves } from '../api/_indonesia-identity.js';

const BSSN = 'https://idsirtii.bssn.go.id';
const ENTITIES = { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ' };

export function plainText(value) {
  if (typeof value !== 'string') return '';
  return value.replace(/<[^>]*>/g, ' ').replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (entity, name) => {
    if (!name.startsWith('#')) return ENTITIES[name] ?? entity;
    const hexadecimal = name[1].toLowerCase() === 'x';
    const code = Number.parseInt(name.slice(hexadecimal ? 2 : 1), hexadecimal ? 16 : 10);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : entity;
  }).replace(/\s+/g, ' ').trim();
}

export async function readFeedText(response, maxBytes = 512_000) {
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
      if (length > maxBytes) throw new Error('Feed too large');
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

export const bssnUrl = `${BSSN}/api/posts?per_page=12&page=1&category=security-advisories`;
