import { escapeHtml } from '@/utils/sanitize';

type Result<T> = { status: 'live'; data: T; fetchedAt: string } | { status: 'unavailable' | 'unconfigured' };
type Claim = { organization: string; group: string; discovered: string; url: string };
type Target = { organization: string; source: string; modified: string; reference: string };
type PublicFeeds = { claims: Result<Claim[]>; cloudflare: Result<{ share: number | null }> };
const endpoint = '/api/indonesia-cyber-watch?feed=';
const timestamp = (iso: string) => new Date(iso).toLocaleString('en-GB', { timeZone: 'Asia/Jakarta' }) + ' WIB';
const normalize = (name: string) => name.trim().replace(/\s+/g, ' ').toLowerCase();

export class IndonesiaIntelligence {
  private claims: Claim[] = [];
  private targets: Target[] = [];
  private pending = false;
  private request?: AbortController;
  constructor(private root: HTMLElement) {}

  private element(key: string): HTMLElement {
    return this.root.querySelector('[data-' + key + ']')!;
  }

  async refresh(): Promise<void> {
    if (this.pending) return;
    this.pending = true;
    const radar = this.element('radar');
    const status = this.element('claims-status');
    const list = this.element('claims');
    try {
      const response = await fetch(endpoint + 'intelligence', { signal: AbortSignal.timeout(20000) });
      if (!response.ok) throw new Error();
      const { claims, cloudflare } = await response.json() as PublicFeeds;
      if (cloudflare.status === 'live') {
        const share = cloudflare.data.share;
        const label = share === null ? 'Indonesia outside the returned ranking' :
          share.toLocaleString('en-GB', { maximumSignificantDigits: 4 }) + '% of global mitigated HTTP attacks targeted Indonesia';
        radar.textContent = label + ' · 7 days · zone billing country · ' + timestamp(cloudflare.fetchedAt);
      } else {
        radar.textContent = cloudflare.status === 'unconfigured' ? 'Radar API token required' : 'Radar unavailable';
      }
      this.claims = claims.status === 'live' ? claims.data : [];
      status.dataset.health = JSON.stringify([{ name: 'Ransomware.live', state: claims.status }]);
      status.textContent = claims.status === 'live'
        ? `Ransomware.live · ${this.claims.length} latest unverified claims · retrieved ${timestamp(claims.fetchedAt)}`
        : 'Ransomware.live unavailable';
      list.innerHTML = this.claims.map(row => {
        const name = escapeHtml(row.organization);
        const link = /^https:\/\/www\.ransomware\.live\/id\/[\w+=-]+$/.test(row.url)
          ? `<a href="${escapeHtml(row.url)}" target="_blank" rel="noopener noreferrer">${name}</a>` : name;
        return `<li data-date="${escapeHtml(row.discovered)}">${link}<small>Claimed by ${escapeHtml(row.group || 'unknown group')} · discovered ${escapeHtml(row.discovered)}</small></li>`;
      }).join('');
    } catch {
      this.claims = [];
      list.replaceChildren();
      status.dataset.health = JSON.stringify([{ name: 'Ransomware.live', state: 'unavailable' }]);
      status.textContent = 'Ransomware.live unavailable';
      radar.textContent = 'Radar unavailable';
    } finally {
      this.pending = false;
      this.renderMatches();
    }
  }

  disconnect(): void {
    this.request?.abort();
    this.request = undefined;
    this.targets = [];
    this.element('cti-status').textContent = 'OpenCTI disconnected';
    this.renderMatches();
  }

  async connect(token: string): Promise<void> {
    if (this.request) return;
    const request = new AbortController();
    this.request = request;
    const timer = setTimeout(() => request.abort(), 25000);
    const status = this.element('cti-status');
    if (!this.targets.length) status.textContent = 'Checking OpenCTI…';
    try {
      const response = await fetch(endpoint + 'opencti', {
        headers: { Authorization: 'Bearer ' + token }, cache: 'no-store', redirect: 'error', signal: request.signal,
      });
      if (!response.ok) throw new Error();
      const result = await response.json() as Result<Target[]>;
      if (request !== this.request) return;
      this.targets = result.status === 'live' ? result.data : [];
      status.textContent = result.status === 'live'
        ? `OpenCTI · ${this.targets.length} targeting relationships · retrieved ${timestamp(result.fetchedAt)}`
        : result.status === 'unconfigured' ? 'OpenCTI collection not configured' : 'OpenCTI unavailable';
    } catch {
      if (request !== this.request) return;
      this.targets = [];
      status.textContent = 'OpenCTI unavailable. Check analyst access and feed configuration.';
    } finally {
      clearTimeout(timer);
      if (request === this.request) {
        this.request = undefined;
        this.renderMatches();
      }
    }
  }

  private renderMatches(): void {
    const names = new Set(this.claims.map(row => normalize(row.organization)));
    this.element('cti').innerHTML = this.targets.map(row => {
      const match = names.has(normalize(row.organization)) ? '<strong> · Name matches an unverified ransomware claim</strong>' : '';
      return `<li>${escapeHtml(row.organization)} · targeted by ${escapeHtml(row.source)}${match}
        <small>Relationship updated ${timestamp(row.modified)} · ${escapeHtml(row.reference)}</small></li>`;
    }).join('');
  }
}
