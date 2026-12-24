import { getAccessToken } from './_gatra-auth.js';
import { summarizeIdentityFeed } from './_indonesia-identity.js';

const project = 'gatra-prd-c335';
const base = 'https://bigquery.googleapis.com/bigquery/v2/projects/';
const table = base + project + '/datasets/gatra_database/tables/siem_events';

// Production has both network event objects and arrays of SIEM records.
// Only emit derived evidence and opaque references from the query.
export const watchSql = `
WITH expanded AS (
  SELECT e, alarmId, seq,
    SAFE_CAST(COALESCE(JSON_VALUE(e.logDate), JSON_VALUE(e.timestamp)) AS TIMESTAMP) AS observed
  FROM \`gatra-prd-c335.gatra_database.siem_events\`,
    UNNEST(IF(JSON_TYPE(events) = 'array', JSON_QUERY_ARRAY(events), [events])) e WITH OFFSET seq
), recent AS (
  SELECT *,
    UPPER(COALESCE(JSON_VALUE(e.affectedCountry), JSON_VALUE(e.impactedLocation.countryCode))) IN ('ID','IDN') AS in_id,
    TO_HEX(SHA256(CONCAT(alarmId, ':', CAST(seq AS STRING), ':', CAST(observed AS STRING)))) AS ref
  FROM expanded WHERE observed BETWEEN TIMESTAMP_SUB(@asof, INTERVAL 24 HOUR) AND @asof
), assessed AS (
  SELECT observed, in_id, ref,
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
  FROM recent
)
SELECT TO_JSON_STRING(STRUCT(MAX(observed) AS latest, COUNTIF(in_id) AS scoped,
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
  const generatedAt = new Date(now).toISOString();
  const events = (result.matches ?? []).map(row => ({
    ...row, affectedCountry: 'ID', failedSignIns: 0, distinctAccounts: 0,
    windowStart: new Date(Date.parse(row.observedAt) - 1000).toISOString(),
    windowEnd: row.observedAt,
  }));
  const snapshot = summarizeIdentityFeed({ events, generatedAt }, now);
  return {
    ...snapshot, source: 'BigQuery',
    latest: Number.isFinite(latest) ? new Date(latest).toISOString() : null,
    stale: !Number.isFinite(latest) || now - latest > 900000,
    scoped: Number(result.scoped),
  };
}

let pending;
let cached;

export async function readSnapshot(sa, token) {
  const headers = { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' };
  const metadata = await fetch(table + '?fields=lastModifiedTime', {
    headers, redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  if (!metadata.ok) throw new Error('Table metadata unavailable');
  const modified = Number((await metadata.json()).lastModifiedTime);
  if (!Number.isFinite(modified)) throw new Error('Missing table timestamp');
  if (Date.now() - modified > 86400000) {
    return { ...watchSnapshot({ latest: null, scoped: 0 }), tableUpdated: new Date(modified).toISOString() };
  }
  const asof = new Date().toISOString();
  const response = await fetch(base + encodeURIComponent(sa.project_id) + '/queries', {
    method: 'POST', headers, redirect: 'error', signal: AbortSignal.timeout(42000),
    body: JSON.stringify({
      query: watchSql, useLegacySql: false, location: 'asia-southeast2',
      maximumBytesBilled: '3500000000', timeoutMs: 39000, maxResults: 1,
      parameterMode: 'NAMED', queryParameters: [{
        name: 'asof', parameterType: { type: 'TIMESTAMP' }, parameterValue: { value: asof },
      }],
    }),
  });
  if (!response.ok) throw new Error('Query unavailable');
  const data = await response.json();
  if (!data.jobComplete || data.errors?.length || !data.rows?.length) throw new Error('Incomplete query');
  return watchSnapshot(JSON.parse(data.rows[0].f[0].v), Date.parse(asof));
}

export async function fetchBigQueryWatch() {
  if (cached && Date.now() < cached.expires) return cached.value;
  if (!pending) {
    const sa = JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT_KEY);
    pending = getAccessToken(sa).then(token => readSnapshot(sa, token)).then(value => {
      cached = { value, expires: Date.now() + 300000 };
      return value;
    }).finally(() => { pending = undefined; });
  }
  return pending;
}
