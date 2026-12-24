import { AiObservatory, observatory, type Activity } from './ai-observatory';
import { initOverview, overview } from './watch-overview';
import { IndonesiaIntelligence } from './indonesia-intelligence';
import { bssnUrl, parseBssn, readFeedText } from '../../lib/indonesia-advisories.js';
import { isDesktopRuntime } from '@/services/runtime';
import { escapeHtml } from '@/utils/sanitize';

interface Advisory {
  capturedAt?: string;
  title: string;
  source: string;
  url: string;
  publishedAt: string | null;
  cves: string[];
}

interface AdvisoryFeed {
  sources: { source: string; fetchedAt?: string; capturedAt?: string; status: 'ok' | 'unavailable' }[];
  advisories: Advisory[];
}

interface Observation extends Activity {
  id: string;
  observedAt: string;
  failedSignIns: number;
  distinctAccounts: number;
  cves: string[];
  evidence: { activity: string; detail: string; reference?: string }[];
}

interface IdentityFeed {
  source?: 'BigQuery';
  local?: boolean;
  received?: string | null;
  total?: number;
  fresh?: number;
  latest?: string | null;
  scoped?: number;
  generatedAt: string;
  stale: boolean;
  observations: Observation[];
}

const ENDPOINT = '/api/indonesia-cyber-watch';
const time = (value: string) => new Intl.DateTimeFormat('en-GB', {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'Asia/Jakarta',
}).format(new Date(value)) + ' WIB';

function advisoryLink(advisory: Advisory): string {
  const title = escapeHtml(advisory.title);
  if (!/^https:\/\/(?:idsirtii\.bssn\.go\.id\/publications\/advisories\/[a-z0-9-]+|csirt\.kemhan\.go\.id\/portal\/berita\/\d+)$/.test(advisory.url)) return title;
  return `<a href="${escapeHtml(advisory.url)}" target="_blank" rel="noopener noreferrer">${title}</a>`;
}

async function refreshBssnInBrowser(data: AdvisoryFeed): Promise<void> {
  const publisher = data.sources.find(item => item.source === 'BSSN / Id-SIRTII');
  if (publisher?.status !== 'unavailable') return;
  try {
    const response = await fetch(bssnUrl, {
      credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) return;
    const rows = parseBssn(JSON.parse(await readFeedText(response)));
    if (!rows.length) return;
    data.advisories = [
      ...rows.slice(0, 12).map(row => ({ ...row, source: publisher.source })),
      ...data.advisories.filter(row => row.source !== publisher.source),
    ];
    publisher.status = 'ok';
    publisher.fetchedAt = new Date().toISOString();
    delete publisher.capturedAt;
  } catch {
    // Keep the dated response when the viewer also cannot reach BSSN.
  }
}

export class IndonesiaCyberWatch {
  private readonly observatory: AiObservatory;
  private readonly intelligence: IndonesiaIntelligence;
  private advisories: Advisory[] = [];
  private identity: IdentityFeed | null = null;
  private readonly localReader = (window as Window & {
    readGatraWatchLocal?: () => Promise<IdentityFeed>;
  }).readGatraWatchLocal;
  private source = 'bigquery';
  private credential = '';
  private advisoryRequest = false;
  private identityRequest: AbortController | null = null;
  private lastAdvisoryCheck = 0;
  private readonly advisoryStatus: HTMLElement;
  private readonly advisoryList: HTMLElement;
  private readonly identityStatus: HTMLElement;
  private readonly identityList: HTMLElement;

  constructor(root: HTMLElement) {
    root.innerHTML = `
      ${overview}
      ${observatory}
      <section class="cd-card iw-claims" aria-label="Ransomware claims">
        <div class="cd-card-header"><h2 class="cd-card-title">Ransomware claims</h2></div>
        <p class="cd-watch-status" data-claims-status>Checking ransomware claims…</p>
        <ul class="cd-watch-list" data-claims ></ul><p hidden class="iw-empty">No matching claims in this feed.</p>
      </section>
      <section class="cd-card" aria-label="Public advisories">
        <div class="cd-card-header"><h2 class="cd-card-title">Public advisories</h2></div>
        <p class="cd-watch-status" role="status" data-watch-advisory-status>Waiting to load advisories.</p>
        <ul class="cd-watch-list" data-watch-advisories ></ul><p hidden class="iw-empty">No matching dated advisories.</p>
      </section>
      <section class="cd-card" aria-label="Identity observations">
        <div class="cd-card-header"><h2 class="cd-card-title">OpenCTI targets and identity observations</h2></div>
        <form class="cd-watch-form">
          <label>Source <select data-source><option value="bigquery">Chronicle · BigQuery v2</option><option value="identity">Identity exporter</option></select></label>
          <label>Analyst access token <input type="password" required maxlength="505" autocomplete="off"></label>
          <button class="cd-nav-btn" type="submit">Connect</button>
          <button class="cd-nav-btn" type="button" data-watch-disconnect hidden>Disconnect</button>
        </form>
        <p class="cd-watch-status" data-cti-status>Connect to check OpenCTI for Indonesian organizations targeted by campaigns, actors or malware.</p>
        <ul class="cd-watch-list" data-cti></ul>
        <p class="cd-watch-status" role="status" data-watch-identity-status>Connect with your analyst token to check the last 24 hours of GATRA SOC events.</p>
        <ul class="cd-watch-list" data-watch-observations></ul>
      </section>`;
    this.observatory = new AiObservatory(root);
    initOverview(root);
    this.intelligence = new IndonesiaIntelligence(root);
    this.advisoryStatus = root.querySelector<HTMLElement>('[data-watch-advisory-status]')!;
    this.advisoryList = root.querySelector<HTMLElement>('[data-watch-advisories]')!;
    this.identityStatus = root.querySelector<HTMLElement>('[data-watch-identity-status]')!;
    this.identityList = root.querySelector<HTMLElement>('[data-watch-observations]')!;
    root.querySelector('[data-watch-refresh]')?.addEventListener('click', () => this.refresh(true));
    const form = root.querySelector('form')!;
    const source = form.querySelector<HTMLSelectElement>('[data-source]')!;
    const input = form.querySelector('input')!;
    const connect = form.querySelector<HTMLButtonElement>('button[type="submit"]')!;
    const disconnect = form.querySelector<HTMLButtonElement>('[data-watch-disconnect]')!;

    if (isDesktopRuntime()) {
      form.hidden = true;
      this.identityStatus.textContent = 'The identity feed is available in the CYBER web dashboard.';
      this.advisoryStatus.textContent = 'Open the CYBER web dashboard to load advisories.';
      root.querySelector<HTMLButtonElement>('[data-watch-refresh]')!.hidden = true;
      return;
    }
    if (this.localReader) {
      source.add(new Option('Mac reader · tenant_001', 'local', true, true), 0);
      this.source = 'local';
      input.required = false;
      input.closest('label')!.hidden = true;
      source.disabled = connect.disabled = true;
      disconnect.hidden = false;
      source.onchange = () => {
        input.required = source.value !== 'local';
        input.closest('label')!.hidden = !input.required;
      };
      void this.refreshIdentity();
    }
    form.addEventListener('submit', event => {
      event.preventDefault();
      this.credential = input.value.trim();
      input.value = '';
      if (!this.credential && source.value !== 'local') return;
      this.source = source.value;
      source.disabled = true;
      input.disabled = true;
      connect.disabled = true;
      disconnect.hidden = false;
      if (this.source !== 'local') void this.intelligence.connect(this.credential);
      void this.refreshIdentity();
    });
    disconnect.addEventListener('click', () => {
      this.intelligence.disconnect();
      this.identityRequest?.abort();
      this.identityRequest = null;
      this.credential = '';
      this.source = '';
      this.identity = null;
      this.observatory.update(null);
      this.renderIdentity();
      this.identityStatus.textContent = 'Identity feed disconnected.';
      source.disabled = false;
      input.disabled = false;
      connect.disabled = false;
      disconnect.hidden = true;
      if (input.required) input.focus();
    });
  }

  public refresh(force = false): void {
    if (isDesktopRuntime()) return;
    if (force || Date.now() - this.lastAdvisoryCheck >= 300_000) {
      void this.intelligence.refresh();
      if (this.source === 'local') void this.refreshIdentity();
      else if (this.credential) {
        void this.intelligence.connect(this.credential);
        if (this.source === 'bigquery') void this.refreshIdentity();
      }
      void this.refreshAdvisories();
    }
    if (this.credential && this.source === 'identity') void this.refreshIdentity();
  }

  private async refreshAdvisories(): Promise<void> {
    if (this.advisoryRequest) return;
    this.advisoryRequest = true;
    this.lastAdvisoryCheck = Date.now();
    if (!this.advisories.length) this.advisoryStatus.textContent = 'Loading advisories…';
    try {
      const response = await fetch(`${ENDPOINT}?feed=advisories`, { signal: AbortSignal.timeout(22_000) });
      const data = await response.json() as AdvisoryFeed;
      if (!Array.isArray(data.sources) || !Array.isArray(data.advisories)) throw new Error('Invalid advisory response');
      await refreshBssnInBrowser(data);
      this.advisories = data.advisories;
      this.advisoryStatus.dataset.health = JSON.stringify(data.sources.map(source => ({
        name: source.source, state: source.capturedAt ? 'snapshot' : source.status === 'ok' ? 'live' : 'unavailable',
      })));
      const statuses = data.sources.map(source => `${source.source} ${source.capturedAt ? 'offline · snapshot ' + time(source.capturedAt) : source.fetchedAt ? 'live · ' + time(source.fetchedAt) : 'available'}`).join(' · ');
      this.advisoryStatus.textContent = `${statuses}. ${this.advisories.length} advisories. Public advisories provide context for triage.`;
      this.advisoryList.innerHTML = this.advisories.map(advisory => `
        <li data-date="${advisory.publishedAt ? new Date(Date.parse(advisory.publishedAt) + 7 * 3600000).toISOString().slice(0,10) : ''}">${advisoryLink(advisory)}
          <small>${escapeHtml(advisory.source)}${advisory.capturedAt ? ' (snapshot)' : ''} · ${advisory.publishedAt ? time(advisory.publishedAt) : 'Publication date unavailable'}
            ${advisory.cves.length ? ' · ' + escapeHtml(advisory.cves.join(', ')) : ''}
          </small>
        </li>`).join('');
    } catch {
      this.advisories = [];
      this.advisoryStatus.dataset.health = JSON.stringify([{ name: 'Advisories', state: 'unavailable' }]);
      this.advisoryList.replaceChildren();
      this.advisoryStatus.textContent = 'Public advisories are temporarily unavailable.';
    } finally {
      this.advisoryRequest = false;
      this.renderIdentity();
    }
  }

  private async refreshIdentity(): Promise<void> {
    if (this.identityRequest) return;
    const controller = new AbortController();
    this.identityRequest = controller;
    const timeout = setTimeout(() => controller.abort(), 55000);
    if (!this.identity) this.identityStatus.textContent = 'Loading identity observations…';
    try {
      const local = this.source === 'local' && this.localReader;
      const response = local ? Response.json(await local()) : await fetch(`${ENDPOINT}?feed=${this.source}`, {
        headers: { Authorization: `Bearer ${this.credential}` },
        cache: 'no-store',
        redirect: 'error',
        signal: controller.signal,
      });
      if (this.identityRequest !== controller) return;
      if (!response.ok) {
        this.identity = null;
        if (response.status === 401) {
          this.credential = '';
          this.intelligence.disconnect();
        }
        if (this.source === 'bigquery' && response.status === 502) {
          this.identityStatus.textContent = 'Server BigQuery reader unavailable. On an authorized Mac, launch scripts/watch-mac-reader.mjs from the repository.';
          return;
        }
        this.identityStatus.textContent = response.status === 401
          ? 'Access denied. Disconnect and enter a valid analyst token.'
          : response.status === 503 ? 'Analyst access or selected source is not configured.' : 'Selected source unavailable.';
        return;
      }
      const identity = await response.json() as IdentityFeed;
      if (this.identityRequest !== controller) return;
      const updatedAt = time(identity.generatedAt);
      if (local) identity.local = true;
      this.identity = identity;
      if (identity.source === 'BigQuery') {
        this.identityStatus.textContent = [
          identity.stale ? 'Stale SIEM feed. Live coverage unavailable.' : 'Chronicle · BigQuery v2',
          identity.received ? 'Last received ' + time(identity.received) : 'No eligible events in 24h',
          identity.scoped + ' Indonesia-scoped events', 'Checked ' + updatedAt,
        ].join(' · ');
        return;
      }
      this.identityStatus.textContent = `${identity.stale ? 'Stale feed. ' : ''}Snapshot ${updatedAt}. ${identity.observations.length} recent observations affecting Indonesia.`;
    } catch {
      if (this.identityRequest !== controller) return;
      this.identity = null;
      this.identityStatus.textContent = this.source === 'local'
        ? 'Mac reader unavailable. Check gcloud sign-in and BigQuery access.' : 'Identity feed unavailable.';
    } finally {
      clearTimeout(timeout);
      if (this.identityRequest === controller) {
        this.identityRequest = null;
        this.observatory.update(this.identity);
        this.renderIdentity();
      }
    }
  }

  private renderIdentity(): void {
    this.identityList.innerHTML = this.identity?.observations.map(row => {
      const related = this.advisories.filter(advisory => advisory.cves.some(cve => row.cves.includes(cve)));
      const evidence = row.evidence.map(item => `
        <li><strong>${escapeHtml(item.activity)}</strong> · ${escapeHtml(item.detail)}
          ${item.reference ? `<small>Evidence reference ${escapeHtml(item.reference)}</small>` : ''}
        </li>`).join('');
      return `<li>
        <small>${time(row.observedAt)} · ${escapeHtml(row.id)}</small>
        ${this.identity?.source === 'BigQuery' ? '<div>GATRA SOC · SIEM evidence</div>' :
          `<div>${row.failedSignIns} failed sign-ins across ${row.distinctAccounts} accounts</div>`}
        <ul class="cd-watch-evidence">${evidence || '<li>Activity unknown</li>'}</ul>
        ${related.length ? `<small>Related by CVE · ${related.map(advisoryLink).join(' · ')}</small>` : ''}
      </li>`;
    }).join('') ?? '';
  }
}
