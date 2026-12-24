const DAY = 86_400_000;
const REVIEW_TYPES = {
  agent_invocation: { activity: 'AI agent', detail: 'Verified agent invocation linked by workload identity and trace.' },
  human_operation: { activity: 'Human-operated', detail: 'Human operation corroborated in incident review.' },
};

const opaqueId = value => typeof value === 'string' && /^[a-z0-9_-]{1,64}$/i.test(value);
export const extractCves = value => [...new Set((value.match(/\bCVE-\d{4}-\d{4,19}\b/gi) ?? [])
  .map(cve => cve.toUpperCase()))].slice(0, 20);

export function summarizeIdentityFeed(data, now = Date.now()) {
  const generatedAt = Date.parse(data?.generatedAt);
  if (!Number.isFinite(generatedAt) || generatedAt > now + 60_000 || !Array.isArray(data.events) || data.events.length > 500) {
    throw new Error('Invalid identity feed');
  }

  const observations = [];
  const seen = new Set();
  for (const event of data.events) {
    if (event?.affectedCountry !== 'ID') continue;
    const start = Date.parse(event.windowStart);
    const end = Date.parse(event.windowEnd);
    const { failedSignIns, distinctAccounts, id } = event;
    if (!opaqueId(id) || !Number.isFinite(start) || !Number.isFinite(end) ||
        start >= end || end > generatedAt || !Number.isSafeInteger(failedSignIns) ||
        !Number.isSafeInteger(distinctAccounts) || distinctAccounts < 0 || distinctAccounts > failedSignIns) {
      throw new Error('Invalid Indonesian identity observation');
    }
    if (end < now - DAY || seen.has(id)) continue;
    seen.add(id);

    const evidence = [];
    if (end - start <= 5 * 60_000 && failedSignIns >= 20 && distinctAccounts >= 5) {
      evidence.push({
        activity: 'Bot-like',
        detail: `${failedSignIns} failed sign-ins across ${distinctAccounts} accounts within five minutes, grouped by source.`,
      });
    }
    for (const finding of Array.isArray(event.findings) ? event.findings.slice(0, 10) : []) {
      if (!finding || !Object.hasOwn(REVIEW_TYPES, finding.type) || !opaqueId(finding.reference)) continue;
      evidence.push({ ...REVIEW_TYPES[finding.type], reference: finding.reference });
    }
    observations.push({
      id,
      observedAt: new Date(end).toISOString(),
      failedSignIns,
      distinctAccounts,
      evidence,
      cves: extractCves(Array.isArray(event.cves) ? event.cves.slice(0, 20).filter(cve => typeof cve === 'string').join(' ') : ''),
    });
  }
  return {
    generatedAt: new Date(generatedAt).toISOString(),
    stale: generatedAt < now - 15 * 60_000,
    observations: observations.sort((a, b) => b.observedAt.localeCompare(a.observedAt)).slice(0, 30),
  };
}
