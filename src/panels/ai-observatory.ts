import { escapeHtml } from '@/utils/sanitize';

export interface Activity {
  id: string;
  observedAt: string;
  city: string | null;
  sector: string | null;
  categories: string[];
  artex: string | null;
  disposition: string;
  evidence: { activity: string; detail: string; reference?: string }[];
}
type Feed = {
  waf?: { total: number; blocked: number; fresh: number; scoped: number; latest: string | null };
  local?: boolean; source?: 'BigQuery'; received?: string | null; total?: number; fresh?: number; latest?: string | null; scoped?: number; observations: Activity[]; stale: boolean; generatedAt: string };

export const observatory = `
  <section class="cd-card ai-watch">
    <div class="cd-card-header">
      <h2 class="cd-card-title">AI Threat Observatory</h2>
      <span class="ai-state" role="status">Telemetry disconnected</span>
      <button type="button" data-exercise>Run simulation</button>
      <button type="button" data-access>Connect feed</button>
    </div>
    <div class="iw-siem-health" hidden></div>
    <div class="ai-filters" aria-label="Filter observations"></div>
    <div class="ai-key" hidden><span>Unauthorized access</span><span>Policy denial</span><span>Needs review</span><span>Approved test</span></div>
    <div class="ai-findings"></div>
    <details>
      <summary>ARTEX detection criteria and global intelligence</summary>
      <p>ARTEX is an AI-assisted penetration testing framework. CERT-EU reported misuse on 5 November 2026.
      <a href="https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex" target="_blank" rel="noopener noreferrer">Read the global advisory ↗</a></p>
      <p>One tool-specific endpoint, invocation or audit record supports suspected use. Two different record types with distinct references support probable use. A forensic review can confirm tool use. Check authorization separately.</p>
    </details>
  </section>`;

const filters = ['All', 'ARTEX', 'AI agent', 'Bot-like', 'Human-operated', 'Unknown'];
const date = (iso: string) => new Date(iso).toLocaleString('en-GB', { timeZone: 'Asia/Jakarta' }) + ' WIB';

export class AiObservatory {
  private feed: Feed | null = null;
  private exercise: Feed | null = null;
  private selected = 'All';
  private city = '';
  private exerciseRequest?: AbortController;
  private readonly panel: HTMLElement;
  private readonly simulate: HTMLButtonElement;

  constructor(private root: HTMLElement) {
    this.panel = root.querySelector('.ai-watch')!;
    this.simulate = root.querySelector('[data-exercise]')!;
    this.simulate.onclick = () => void this.toggleExercise();
    root.querySelector('[data-access]')!.addEventListener('click', () => {
      this.stopExercise();
      this.render();
      root.querySelector<HTMLInputElement>('.cd-watch-form input')!.focus();
      root.querySelector('.cd-watch-form')!.scrollIntoView({ block: 'center' });
    });
    root.addEventListener('watch-city', event => {
      this.city = (event as CustomEvent<string>).detail;
      this.render();
    });
    root.addEventListener('watch-map-ready', () => this.render());
    this.render();
  }

  update(feed: Feed | null) {
    this.stopExercise();
    this.feed = feed;
    this.render();
  }

  private stopExercise() {
    this.exerciseRequest?.abort();
    this.exerciseRequest = undefined;
    this.exercise = null;
    this.simulate.disabled = false;
  }

  private async toggleExercise() {
    if (this.exercise) {
      this.stopExercise();
      this.city = '';
      this.selected = 'All';
      this.render();
      return;
    }
    const controller = new AbortController();
    this.exerciseRequest = controller;
    this.simulate.disabled = true;
    const timeout = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch('/api/indonesia-cyber-watch?feed=exercise', { signal: controller.signal });
      const result = await response.json();
      if (this.exerciseRequest !== controller) return;
      if (!response.ok || result.exercise !== true) throw new Error();
      this.exercise = result;
      this.city = '';
      this.selected = 'All';
      this.render();
    } catch {
      if (this.exerciseRequest === controller) this.simulate.textContent = 'Retry simulation';
    } finally {
      clearTimeout(timeout);
      if (this.exerciseRequest === controller) {
        this.exerciseRequest = undefined;
        this.simulate.disabled = false;
      }
    }
  }

  private render() {
    const feed = this.exercise ?? this.feed;
    const rows = feed?.observations ?? [];
    this.root.classList.toggle('iw-exercise', !!this.exercise);
    this.root.classList.toggle('iw-stale', !!feed?.stale);
    this.panel.querySelector<HTMLElement>('.ai-key')!.hidden = !feed;
    this.simulate.hidden = !!this.feed;
    this.simulate.textContent = this.exercise ? 'End simulation' : 'Run simulation';
    this.panel.querySelector('.ai-state')!.textContent = this.exercise ? 'SIMULATION · Synthetic events' :
      feed ? `${feed.stale ? 'Stale' : 'Snapshot'} · ${date(feed.generatedAt)} · Latest ${rows.length} in 24h` : 'Telemetry disconnected';
    const health = this.panel.querySelector<HTMLElement>('.iw-siem-health')!;
    health.replaceChildren();
    health.hidden = feed?.source !== 'BigQuery';
    if (feed?.source === 'BigQuery') {
      this.panel.querySelector('.ai-state')!.textContent =
        (feed.local ? 'Mac reader · tenant_001 · ' : '') +
        (feed.stale ? 'Chronicle · Stale SIEM feed' : 'Chronicle · Recent events received');
      for (const [label, value] of [
        ['Chronicle · 15m', feed.fresh], ['Chronicle · 24h', feed.total],
        ['Indonesia · 24h', feed.scoped], ['Last event · 24h', feed.latest ? date(feed.latest) : 'None'],
        ['Last receipt · 24h', feed.received ? date(feed.received) : 'None'],
        ...(feed.waf ? [
          ['F5 WAF · 15m', feed.waf.fresh], ['F5 WAF · 24h', feed.waf.total],
          ['F5 blocked · 24h', feed.waf.blocked], ['F5 Indonesia · 24h', feed.waf.scoped],
          ['Last F5 event · 24h', feed.waf.latest ? date(feed.waf.latest) : 'None'],
        ] : []),
      ]) {
        const cell = document.createElement('div');
        const metric = document.createElement('strong');
        metric.textContent = String(value ?? '—');
        cell.append(String(label), metric);
        health.append(cell);
      }
    }
    const buttons = this.panel.querySelector('.ai-filters')!;
    buttons.replaceChildren();
    const matching = (key: string) => rows.filter(row => key === 'All' || row.categories.includes(key));
    for (const key of filters) {
      const button = document.createElement('button');
      button.textContent = key + '  ' + (feed ? matching(key).length : '—');
      button.setAttribute('aria-pressed', String(this.selected === key));
      button.disabled = !feed;
      button.onclick = () => {
        this.selected = key;
        this.city = '';
        this.render();
      };
      buttons.append(button);
    }
    const active = matching(this.selected);
    for (const marker of this.root.querySelectorAll<SVGGElement>('[data-asset-city]')) {
      const local = active.filter(row => row.city === marker.dataset.assetCity);
      const level = local.some(row => row.disposition === 'Unauthorized access') ? 'danger' :
        local.some(row => row.disposition === 'Policy denial') ? 'denied' :
        local.every(row => row.disposition === 'Approved test') ? 'approved' : 'review';
      marker.dataset.level = local.length ? level : '';
      marker.querySelector('.iw-count')!.textContent = local.length ? String(local.length) : '';
      marker.setAttribute('aria-label', 'Zoom to ' + marker.dataset.assetCity + (local.length ? ' · ' + local.length + ' observations' : ''));
    }
    if (this.city && feed) {
      const clear = document.createElement('button');
      clear.textContent = this.city + ' ×';
      clear.onclick = () => { this.city = ''; this.render(); };
      buttons.append(clear);
    }
    const visible = active.filter(row => !this.city || row.city === this.city);
    const findings = this.panel.querySelector('.ai-findings')!;
    if (!feed) {
      findings.textContent = 'Connect authorized telemetry for local ARTEX evidence, or run a simulation to explore the map.';
      return;
    }
    if (feed.source === 'BigQuery' && !feed.scoped) {
      findings.textContent = feed.stale ? (feed.source === 'BigQuery' ? 'Chronicle evidence unavailable. F5 counts are shown separately.' : 'Current coverage unavailable. Check SIEM ingestion.') :
        'No events with Indonesian affected-asset evidence in the last 24 hours.';
      return;
    }
    findings.innerHTML = visible.map(row => `<details>
      <summary>${escapeHtml(row.city || 'Indonesia · city unknown')} · ${escapeHtml(row.sector || 'Sector unknown')} ·
      <strong>${escapeHtml(row.artex ? row.artex + ' ARTEX use' : row.categories.join(' + '))}</strong> · ${escapeHtml(row.disposition)}</summary>
      <p>${date(row.observedAt)} · ${escapeHtml(row.id)}</p>
      ${row.evidence.map(item => `<p>${escapeHtml(item.detail)} · ${escapeHtml(item.reference || item.activity)}</p>`).join('')}
      </details>`).join('') || 'No matching observations in this snapshot.';
  }
}
