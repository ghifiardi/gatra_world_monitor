import { plainText, readFeedText } from '../lib/indonesia-advisories.js';

const countryPage = 'https://www.ransomware.live/country/ID';
const radar = 'https://api.cloudflare.com/client/v4/radar/attacks/layer7/top/locations/target?dateRange=7d&limit=100';

async function download(url, token, accept = 'application/json') {
  const headers = { Accept: accept };
  if (token) headers.Authorization = 'Bearer ' + token;
  const response = await fetch(url, {
    headers, redirect: 'error', signal: AbortSignal.timeout(12000), cache: 'no-store',
  });
  if (!response.ok) throw new Error('Provider unavailable');
  return readFeedText(response, 3_000_000);
}

export function parseClaims(html) {
  const claims = new Map();
  for (const part of html.split('<a href="/id/').slice(1)) {
    const card = part.slice(0, 2500);
    const title = card.match(/^([\w+=-]{1,500})" class="victim-title[^"]*">([^<]+)<\/a>/);
    if (!title || !card.includes('href="/map/ID"')) continue;
    const discovered = card.match(/Discovered:<\/strong>\s*(\d{4}-\d{2}-\d{2})/)?.[1];
    const group = plainText(card.match(/class="rl-group-badge">([^<]+)/)?.[1]);
    const organization = plainText(title[2]).slice(0, 160);
    if (!organization || !Number.isFinite(Date.parse(discovered))) continue;
    const url = 'https://www.ransomware.live/id/' + title[1];
    claims.set(url, { organization, group: group.slice(0, 80), discovered, url });
  }
  if (!claims.size) throw new Error('Unrecognized listing');
  return [...claims.values()].sort((a, b) => b.discovered.localeCompare(a.discovered)).slice(0, 12);
}

export function parseRadar(data) {
  const countries = data?.result?.top_0;
  if (!data.success || !Array.isArray(countries) || !countries.length) throw new Error('Invalid Radar response');
  const row = countries.find(item => item.targetCountryAlpha2 === 'ID');
  if (!row) return { share: null };
  const share = Number(row.value);
  if (!/^\d+(\.\d+)?$/.test(String(row.value)) || share > 100) throw new Error('Invalid percentage');
  return { share };
}

async function collect(getData) {
  try {
    const data = await getData();
    return { status: 'live', fetchedAt: new Date().toISOString(), data };
  } catch {
    return { status: 'unavailable' };
  }
}

export async function publicIntelligence() {
  const token = process.env.CLOUDFLARE_RADAR_TOKEN || process.env.CLOUDFLARE_API_TOKEN;
  const [claims, cloudflare] = await Promise.all([
    collect(async () => parseClaims(await download(countryPage, null, 'text/html'))),
    token ? collect(async () => parseRadar(JSON.parse(await download(radar, token)))) : { status: 'unconfigured' },
  ]);
  return { claims, cloudflare };
}

export function organizationTargets(items, now = Date.now()) {
  const objects = new Map();
  for (const item of items) {
    if (!item?.id || !item.modified || !Number.isFinite(Date.parse(item.modified))) continue;
    const previous = objects.get(item.id);
    if (!previous || Date.parse(previous.modified) < Date.parse(item.modified)) objects.set(item.id, item);
  }
  const active = [...objects.values()].filter(item => !item.revoked &&
    (!item.stop_time || Date.parse(item.stop_time) > now) &&
    (!item.start_time || Date.parse(item.start_time) <= now));
  const organizations = new Map(active.filter(item => item.type === 'identity' && item.identity_class === 'organization')
    .map(item => [item.id, plainText(item.name).slice(0, 160)]));
  const indonesia = new Set(active.filter(item => item.type === 'location' && item.country?.toUpperCase() === 'ID').map(item => item.id));
  const local = new Set(active.filter(item => item.type === 'relationship' &&
    item.relationship_type === 'located-at' && indonesia.has(item.target_ref)).map(item => item.source_ref));
  const actors = new Map(active.filter(item => ['campaign', 'threat-actor', 'intrusion-set', 'malware'].includes(item.type))
    .map(item => [item.id, plainText(item.name).slice(0, 120)]));
  return active.filter(item => item.type === 'relationship' && item.relationship_type === 'targets' &&
    local.has(item.target_ref) && organizations.get(item.target_ref) && actors.get(item.source_ref))
    .map(item => ({
      organization: organizations.get(item.target_ref), source: actors.get(item.source_ref),
      reference: item.id, modified: new Date(item.modified).toISOString(),
    })).sort((a, b) => b.modified.localeCompare(a.modified)).slice(0, 30);
}

export async function openCtiTargets() {
  const { OPENCTI_TAXII_OBJECTS_URL: endpoint, OPENCTI_TOKEN: token } = process.env;
  if (!endpoint || !token) return { status: 'unconfigured' };
  return collect(async () => {
    const url = new URL(endpoint);
    if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Invalid URL');
    const items = [];
    for (let page = 0; page < 5; page++) {
      const result = JSON.parse(await download(url, token, 'application/taxii+json;version=2.1'));
      if (!Array.isArray(result.objects)) throw new Error('Invalid TAXII response');
      items.push(...result.objects);
      if (!result.more) return organizationTargets(items);
      if (!result.next) break;
      url.searchParams.set('next', result.next);
    }
    throw new Error('Incomplete collection');
  });
}
