import { productionWatchToken } from './_watch-federation.js';
import { summarizeIdentityFeed } from './_indonesia-identity.js';

const base = 'https://bigquery.googleapis.com/bigquery/v2/projects/';
// Only consume normalized Chronicle and F5 events from the configured tenant.
// Require both clocks so delayed replays cannot restore the live indicator.
export const watchSql = `
WITH expanded AS (
  SELECT LOWER(source) AS origin, raw_event AS e, alarm_id AS alarmId, ingestion_time AS received,
    COALESCE(event_ts, SAFE_CAST(JSON_VALUE(raw_event.timestamp) AS TIMESTAMP),
      SAFE_CAST(JSON_VALUE(raw_event.metadata.eventTimestamp) AS TIMESTAMP)) AS observed
  FROM \`gatra-prd-c335.gatra_database.siem_events_v2\`
  WHERE tenant_id = @tenant AND LOWER(source) IN ('chronicle','f5_waf')
    AND ingestion_time BETWEEN TIMESTAMP_SUB(@asof, INTERVAL 24 HOUR) AND @asof
    AND JSON_TYPE(raw_event) = 'object'
    AND LOWER(COALESCE(JSON_VALUE(raw_event.synthetic),'false')) = 'false'
    AND LOWER(COALESCE(JSON_VALUE(raw_event.exercise),'false')) = 'false'
    AND NOT STARTS_WITH(LOWER(alarm_id),'icw-canary-')
    AND NOT REGEXP_CONTAINS(LOWER(COALESCE(event_type,'')),r'(^|[_ -])(test|synthetic|simulation|exercise)([_ -]|$)')
    AND NOT EXISTS (SELECT 1 FROM UNNEST(JSON_QUERY_ARRAY(raw_event.findings)) f
      WHERE JSON_VALUE(f.type)='approved_test')
), recent AS (
  SELECT *,
    UPPER(COALESCE(JSON_VALUE(e.affectedCountry), JSON_VALUE(e.impactedLocation.countryCode))) IN ('ID','IDN') AS in_id,
    TO_HEX(SHA256(CONCAT(alarmId, ':', CAST(observed AS STRING)))) AS ref
  FROM expanded WHERE observed BETWEEN TIMESTAMP_SUB(@asof, INTERVAL 24 HOUR) AND @asof
), assessed AS (
  SELECT observed, received, in_id, ref,
    COALESCE(JSON_VALUE(e.assetCity), JSON_VALUE(e.impactedLocation.name)) AS city,
    JSON_VALUE(e.sector) AS sector,
    ARRAY_CONCAT(
      ARRAY(SELECT AS STRUCT JSON_VALUE(f.type) AS type,
          IF(UPPER(JSON_VALUE(f.tool))='ARTEX','ARTEX',NULL) AS tool,
          TO_HEX(SHA256(JSON_VALUE(f.reference))) AS reference
        FROM UNNEST(JSON_QUERY_ARRAY(e.findings)) f
        WHERE JSON_VALUE(f.type) IN ('agent_invocation','tool_audit','edr_execution','forensic_review',
          'policy_denial','unauthorized_access','approved_test','human_operation')
          AND LENGTH(TRIM(JSON_VALUE(f.reference))) > 0 LIMIT 30),
      IF(REGEXP_CONTAINS(LOWER(REPLACE(JSON_VALUE(e.process), CHR(92), '/')), r'(^|/)artex([.]exe)?$')
        AND LOWER(JSON_VALUE(e.commonEventName)) IN ('process created','process creation','process start','process execution','a new process has been created'),
        [STRUCT('edr_execution' AS type, 'ARTEX' AS tool, ref AS reference)], [])
    ) AS findings
  FROM recent WHERE origin = 'chronicle'
), waf AS (
  SELECT alarmId, observed, received, in_id, LOWER(JSON_VALUE(e.request_status)) = 'blocked' AS blocked
  FROM recent WHERE origin = 'f5_waf'
  QUALIFY ROW_NUMBER() OVER (PARTITION BY alarmId ORDER BY received ASC) = 1
)
SELECT TO_JSON_STRING(STRUCT(MAX(observed) AS latest, MAX(received) AS received, COUNT(*) AS total,
  COUNTIF(LEAST(received, observed) >= TIMESTAMP_SUB(@asof, INTERVAL 15 MINUTE)) AS fresh, COUNTIF(in_id) AS scoped,
  (SELECT AS STRUCT COUNT(*) AS total, COUNTIF(blocked) AS blocked, COUNTIF(in_id) AS scoped,
    COUNTIF(LEAST(received, observed) >= TIMESTAMP_SUB(@asof, INTERVAL 15 MINUTE)) AS fresh,
    MAX(observed) AS latest FROM waf) AS waf,
  ARRAY_AGG(IF(in_id AND ref IS NOT NULL AND EXISTS(
    SELECT 1 FROM UNNEST(findings) f WHERE f.type='agent_invocation'
    OR (f.tool='ARTEX' AND f.type IN ('tool_audit','edr_execution','forensic_review'))),
    STRUCT(ref AS id, observed AS observedAt, city AS assetCity, sector, findings), NULL)
    IGNORE NULLS ORDER BY observed DESC LIMIT 30) AS matches)) AS result
FROM assessed`;

export function watchSnapshot(result, now = Date.now()) {
  if (!Number.isSafeInteger(result.scoped) || result.scoped < 0 ||
      (result.matches != null && !Array.isArray(result.matches))) throw new Error('Invalid SIEM result');
  const latest = Date.parse(result.latest);
  const received = Date.parse(result.received);
  if (![result.total, result.fresh].every(n => Number.isSafeInteger(n) && n >= 0) ||
      result.total < Math.max(result.scoped, result.fresh)) throw new Error('Invalid SIEM counts');
  // Keep WAF data separate from analyst findings and Chronicle freshness.
  const waf = result.waf;
  if (waf && (![waf.total, waf.blocked, waf.fresh, waf.scoped].every(n => Number.isSafeInteger(n) && n >= 0 && n <= waf.total)
    || (waf.total && !Number.isFinite(Date.parse(waf.latest))))) throw new Error('Invalid WAF result');
  const generatedAt = new Date(now).toISOString();
  const events = (result.matches ?? []).map(row => ({
    ...row, affectedCountry: 'ID', failedSignIns: 0, distinctAccounts: 0,
    windowStart: new Date(Date.parse(row.observedAt) - 1000).toISOString(),
    windowEnd: row.observedAt,
  }));
  const snapshot = summarizeIdentityFeed({ events, generatedAt }, now);
  return {
    ...snapshot, source: 'BigQuery',
    waf: waf ? {
      total: waf.total, blocked: waf.blocked, fresh: waf.fresh, scoped: waf.scoped,
      latest: waf.total ? new Date(waf.latest).toISOString() : null,
    } : undefined,
    latest: Number.isFinite(latest) ? new Date(latest).toISOString() : null,
    received: Number.isFinite(received) ? new Date(received).toISOString() : null,
    total: result.total, fresh: result.fresh,
    stale: !result.fresh || ![latest, received].every(t => t <= now && now - t <= 900000),
    scoped: Number(result.scoped),
  };
}

let pending;
let cached;

export async function readSnapshot(sa, token) {
  const headers = { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' };
  const tenant = process.env.INDONESIA_WATCH_TENANT_ID?.trim();
  if (!tenant) throw new Error('Missing watch tenant');
  const asof = new Date().toISOString();
  const response = await fetch(base + encodeURIComponent(sa.project_id) + '/queries', {
    method: 'POST', headers, redirect: 'error', signal: AbortSignal.timeout(42000),
    body: JSON.stringify({
      query: watchSql, useLegacySql: false, location: 'asia-southeast2',
      maximumBytesBilled: '3500000000', timeoutMs: 39000, maxResults: 1,
      parameterMode: 'NAMED', queryParameters: [{
        name: 'asof', parameterType: { type: 'TIMESTAMP' }, parameterValue: { value: asof },
      }, { name: 'tenant', parameterType: { type: 'STRING' }, parameterValue: { value: tenant } }],
    }),
  });
  if (!response.ok) throw new Error('BigQuery HTTP ' + response.status);
  const data = await response.json();
  if (!data.jobComplete || data.errors?.length || !data.rows?.length) throw new Error('Incomplete query');
  return watchSnapshot(JSON.parse(data.rows[0].f[0].v), Date.parse(asof));
}

export async function fetchBigQueryWatch() {
  if (cached && Date.now() < cached.expires) return cached.value;
  if (!pending) {
    const sa = { project_id: 'gatra-prd-c335' };
    pending = productionWatchToken().then(token => readSnapshot(sa, token)).then(value => {
      cached = { value, expires: Date.now() + 300000 };
      return value;
    }).finally(() => { pending = undefined; });
  }
  return pending;
}
