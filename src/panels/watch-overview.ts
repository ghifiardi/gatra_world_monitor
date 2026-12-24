import { geoMercator, geoPath, geoTransform, select, zoom, zoomIdentity } from 'd3';
import { UNDERSEA_CABLES } from '@/config/geo';
import './watch-overview.css';

export const overview = `
  <div class="iw-toolbar">
    <h2>Indonesia Cyber Watch v5</h2>
    <a href="/watch-v5.html" target="_blank" rel="noopener noreferrer" style="color:var(--aqua)">F5 threat map ↗</a>
    <input type="search" aria-label="Search public intelligence" placeholder="Organization, group or CVE">
    <select aria-label="Time range">
      <option value="all">All loaded dates</option>
      <option value="7d">Last 7 days</option>
      <option value="30d">Last 30 days</option>
      <option value="90d">Last 90 days</option>
    </select>
    <button data-watch-refresh>Refresh</button>
    <button data-comms> SOC chat </button>
  </div>
  <section class="iw-map" aria-label="Indonesia national coverage">
    <svg viewBox="0 0 960 360" aria-label="Map of Indonesia and neighboring countries"><defs>
        <linearGradient id="iw-land" x2="0.4" y2="1">
          <stop stop-color="#238c91"/><stop offset="1" stop-color="#0b414f"/>
        </linearGradient>
        <pattern id="iw-dots" width="4" height="4" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r=".65" fill="#7df8f0" opacity=".48"/>
        </pattern>
      </defs><g></g></svg>
    <div class="iw-controls">
      <button aria-label="Zoom in">+</button><button aria-label="Zoom out">−</button><button aria-label="Reset map">⌂</button>
    </div>
    <div class="iw-caption"><i></i> INDONESIA &nbsp; / &nbsp; NATIONAL COVERAGE</div>
    <div class="iw-geography">
      <button aria-pressed="true" data-places>◉ Cities</button>
      <button aria-pressed="true" data-cables>〰 Cable routes (schematic)</button>
    </div>
    <div class="iw-mode"></div>
    <div class="iw-layers">
      <label><input type="checkbox" checked> Claims <b>—</b></label>
      <label><input type="checkbox" checked> Advisories <b>—</b></label>
    </div>
  </section>
  <section class="iw-trends">
    <div class="iw-summary">
      <div class="iw-donut"><strong>—</strong></div>
      <div><h3>Visible records</h3><div class="iw-totals"></div></div>
    </div>
    <h3>Activity by date</h3>
    <div class="iw-bars"></div>
    <div class="iw-axis"></div>
    <div class="iw-note"></div>
    <h3>Source status</h3>
    <div class="iw-health"></div>
    <a href="https://radar.cloudflare.com/security/application-layer/id" target="_blank" rel="noopener noreferrer">Cloudflare Radar ↗</a>
    <small data-radar>Checking country trends…</small>
  </section>`;

export function initOverview(root: HTMLElement) {
  const search = root.querySelector<HTMLInputElement>('.iw-toolbar input')!;
  const range = root.querySelector('select')!;
  const layers = [...root.querySelectorAll<HTMLInputElement>('.iw-layers input')];
  const params = new URLSearchParams(location.search);
  const period = params.get('timeRange');
  if (period && ['7d','30d','90d'].includes(period)) range.value = period;
  const keys = ['claims','advisories'];
  const selected = params.get('watchLayers')?.split(',');
  const lists = keys.map(key => root.querySelector<HTMLElement>('[data-' + (key === 'claims' ? 'claims' : 'watch-advisories') + ']')!);
  const statuses = [root.querySelector<HTMLElement>('[data-claims-status]')!,
    root.querySelector<HTMLElement>('[data-watch-advisory-status]')!];
  const health = root.querySelector<HTMLElement>('.iw-health')!;
  const today = () => Date.parse(new Date(Date.now() + 7 * 3600000).toISOString().slice(0,10));
  const day = 86400000;

  function update() {
    const end = today();
    const start = range.value === 'all' ? -Infinity : end - (parseInt(range.value) - 1) * day;
    const dates: number[][] = [[], []];
    let undated = 0;
    const totals: number[] = [];
    health.replaceChildren();
    lists.forEach((list, index) => {
      const layer = layers[index]!;
      const card = list.closest('section')!;
      card.hidden = !layer.checked;
      const status = statuses[index]!;
      const sources: { name: string; state: string }[] = JSON.parse(status.dataset.health || '[]');
      for (const { name, state } of sources) {
        const row = document.createElement('div');
        row.textContent = name + ' · ' + state;
        row.className = state === 'live' ? 'iw-live' : 'iw-degraded';
        health.append(row);
      }
      let count = 0;
      for (const item of list.querySelectorAll('li')) {
        const date = Date.parse(item.dataset.date || '');
        const matches = item.textContent?.toLowerCase().includes(search.value.trim().toLowerCase());
        item.hidden = !matches || (range.value !== 'all' && !(date >= start && date <= end));
        if (item.hidden) continue;
        count++;
        if (!layer.checked) continue;
        if (Number.isFinite(date)) dates[index]!.push(date);
        else undated++;
      }
      totals.push(layer.checked ? count : 0);
      const empty = card.querySelector<HTMLElement>('.iw-empty')!;
      empty.hidden = count > 0 || !list.children.length;
      layer.parentElement!.querySelector('b')!.textContent = list.children.length ? String(count) : '—';
    });
    const [claims = 0, advisories = 0] = totals;
    const total = claims + advisories;
    const ring = root.querySelector<HTMLElement>('.iw-donut')!;
    ring.style.background = total ? `conic-gradient(var(--amber) ${100 * claims / total}%, var(--aqua) 0)` : '#263947';
    ring.querySelector('strong')!.textContent = String(total);
    root.querySelector('.iw-totals')!.innerHTML = `<span>${claims} claims</span><span>${advisories} advisories</span>`;
    const first = Number.isFinite(start) ? start : Math.min(end - 6 * day, ...dates.flat());
    const days = Math.round((end - first) / day) + 1;
    const step = Math.max(1, Math.ceil(days / 30));
    const bins = Array.from({length: Math.ceil(days / step)}, (_, i) => {
      const from = first + i * day * step;
      const counts = dates.map(series => series.filter(date => date >= from && date < from + step * day).length);
      return { from, claims: counts[0]!, advisories: counts[1]! };
    });
    const peak = Math.max(1, ...bins.map(bin => bin.claims + bin.advisories));
    const bars = root.querySelector('.iw-bars')!;
    bars.replaceChildren();
    const format = (date: number) => new Date(date).toISOString().slice(0,10);
    for (const bin of bins) {
      const bar = document.createElement('div');
      bar.title = `${format(bin.from)} – ${format(Math.min(end, bin.from + (step - 1) * day))} · ${bin.claims} claims · ${bin.advisories} advisories`;
      for (const count of [bin.claims, bin.advisories]) {
        const segment = document.createElement('span');
        segment.style.height = count / peak * 100 + '%';
        bar.append(segment);
      }
      bars.append(bar);
    }
    root.querySelector('.iw-axis')!.innerHTML = `<span>${format(first)}</span><span>${format(end)}</span>`;
    root.querySelector('.iw-note')!.textContent = `Loaded records · ${step}d bins${undated ? ' · ' + undated + ' undated omitted' : ''}`;
  }

  function change() {
    if (!layers.some(layer => layer.checked)) layers[0]!.checked = true;
    const url = new URL(location.href);
    url.searchParams.set('watch','indonesia');
    url.searchParams.set('timeRange',range.value);
    url.searchParams.set('watchLayers',keys.filter((_, i) => layers[i]!.checked).join(','));
    history.replaceState(history.state, '', url);
    update();
  }
  layers.forEach((layer, index) => {
    if (selected?.some(key => keys.includes(key))) layer.checked = selected.includes(keys[index]!);
    layer.onchange = change;
  });
  range.onchange = change;
  search.oninput = update;
  const observer = new MutationObserver(update);
  for (const el of [...lists,...statuses]) observer.observe(el, {childList:true});
  root.querySelector('[data-comms]')!.addEventListener('click', () => root.classList.toggle('iw-chat'));
  update();
  void drawMap(root).catch(() => {
    root.querySelector('.iw-caption')!.textContent = 'Map unavailable · National coverage';
  });
}

async function drawMap(root: HTMLElement) {
  const response = await fetch('/data/indonesia-region.geojson');
  const countries = await response.json() as GeoJSON.FeatureCollection;
  const svg = select(root.querySelector<SVGSVGElement>('.iw-map svg')!);
  const group = svg.select<SVGGElement>('g');
  const projection = geoMercator().center([118,-2]).translate([480,180]).scale(970);
  // Project the GeoJSON rings as planar paths so RFC 7946 winding is preserved.
  const path = geoPath(geoTransform({
    point(lon, lat) {
      const [x, y] = projection([lon, lat])!;
      this.stream.point(x, y);
    },
  }));
  group.selectAll('path').data(countries.features).join('path')
    .attr('d', feature => path(feature)).attr('class', feature => feature.properties?.name === 'Indonesia' ? 'iw-country' : '');
  const indonesia = countries.features.find(feature => feature.properties?.name === 'Indonesia');
  if (indonesia) group.append('path').attr('d',path(indonesia)).attr('class','iw-texture');

  // These are approximate reference routes from the World Monitor cable layer.
  const routes = group.append('g').attr('class','iw-routes');
  for (const cable of UNDERSEA_CABLES) {
    if (!cable.points.some(([lon,lat]) => lon >= 92 && lon <= 144 && lat >= -12 && lat <= 9)) continue;
    const d = path({type:'LineString', coordinates:cable.points});
    routes.append('path').attr('d',d).append('title').text(cable.name + ' · schematic route');
  }
  const labels: [string,number,number][] = [
    ['SUMATRA',101,-1.6],['JAVA',110,-9.1],['KALIMANTAN',114,0.9],['SULAWESI',122,-1],
    ['PAPUA',137,-5.7],['MALAYSIA',102,5.2],['BANDA SEA',129,-5.8],['CELEBES SEA',123,4.4],
    ['INDIAN OCEAN',98,-6.5],['PACIFIC OCEAN',136,3.9],
  ];
  for (const [name,lon,lat] of labels) {
    const [x,y] = projection([lon,lat])!;
    group.append('text').attr('x',x).attr('y',y)
      .attr('class', /SEA|OCEAN/.test(name) ? 'iw-water' : 'iw-region').text(name);
  }
  const camera = zoom<SVGSVGElement,unknown>().scaleExtent([1,7]).translateExtent([[0,0],[960,360]])
    .on('zoom', event => {
      group.attr('transform',event.transform.toString());
      group.selectAll('.iw-places > g > :is(text,circle)').attr('transform',`scale(${1/event.transform.k})`);
      group.selectAll('.iw-region,.iw-water').style('font-size',`${10/event.transform.k}px`);
    });
  svg.call(camera);
  const places = group.append('g').attr('class','iw-places');
  const cities: [string,number,number][] = [
    ['Medan',98.67,3.59], ['Jakarta',106.85,-6.21], ['Surabaya',112.75,-7.25],
    ['Balikpapan',116.83,-1.27], ['Makassar',119.43,-5.15], ['Manado',124.84,1.49],
    ['Ambon',128.18,-3.7], ['Jayapura',140.72,-2.55], ['Batam',104.03,1.05],
  ];
  for (const [name,lon,lat] of cities) {
    const [x,y] = projection([lon,lat])!;
    const place = places.append('g').attr('data-asset-city', name).attr('transform',`translate(${x},${y})`)
      .attr('tabindex',0).attr('role','button').attr('aria-label', 'Zoom to ' + name);
    const focus = () => {
      root.dispatchEvent(new CustomEvent('watch-city', { detail: name }));
      svg.call(camera.scaleTo, 3);
      svg.call(camera.translateTo, x, y);
    };
    place.on('click',focus).on('keydown',event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        focus();
      }
    });
    place.append('text').attr('class','iw-count').attr('x',15).attr('y',5);
    place.append('title').text(name + ' · Zoom to city');
    place.append('circle').attr('r',11).attr('class','iw-halo');
    place.append('circle').attr('r',4);
    place.append('text').attr('y',-12).text(name);
  }
  for (const [selector,layer] of [['[data-cables]',routes],['[data-places]',places]] as const) {
    const toggle = root.querySelector<HTMLButtonElement>(selector)!;
    toggle.onclick = () => {
      const show = toggle.getAttribute('aria-pressed') !== 'true';
      toggle.setAttribute('aria-pressed',String(show));
      layer.style('display',show ? 'inline' : 'none');
    };
  }
  const buttons = root.querySelectorAll<HTMLButtonElement>('.iw-controls button');
  buttons[0]!.onclick = () => svg.call(camera.scaleBy,1.5);
  buttons[1]!.onclick = () => svg.call(camera.scaleBy,1/1.5);
  buttons[2]!.onclick = () => {
    svg.call(camera.transform,zoomIdentity);
    root.dispatchEvent(new CustomEvent('watch-city', { detail: '' }));
  };
  root.dispatchEvent(new Event('watch-map-ready'));
}
