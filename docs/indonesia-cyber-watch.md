# Indonesia Cyber Watch

Open **Indonesia Cyber Watch** in the CYBER web dashboard. It retrieves advisories from the BSSN / Id-SIRTII public listing and the Kemhan CSIRT site's warning section. Each source reports its availability independently. When the server cannot retrieve BSSN, the dashboard requests the public BSSN listing from the viewer’s browser without credentials or a referrer. The publisher can see the viewer’s network address. Browser results stay in that tab. The API reports its own retrieval status. When a source remains unavailable, the watch labels the bundled snapshot with its capture date and retries on refresh. Advisory timestamps are shown in WIB where the publisher supplies them. Public advisories describe risks and provide context for triage.

The identity panel reads snapshots from an authorized SIEM or identity monitoring service. The dashboard refreshes every 30 seconds while the tab is open and requests public advisories every five minutes. The **Refresh** button checks both feeds. Identity observations cover the last 24 hours. Snapshots older than 15 minutes are marked stale.

## Connect a feed

1. Configure a private HTTPS endpoint in an approved SIEM exporter or internal service. Have it serve the latest snapshot as JSON to an authenticated GET request. Publish a new snapshot on your collection schedule and retain the observation window when there is a collection failure.
2. Set these server-side environment variables in the CYBER deployment or export them before running `VITE_VARIANT=cyber npm run dev`.
   - `INDONESIA_WATCH_ACCESS_TOKEN` is a strong random token of at least 32 characters distributed to authorized analysts. Use a dedicated token for each deployment.
   - `INDONESIA_WATCH_IDENTITY_URL` is the HTTPS snapshot endpoint.
   - `INDONESIA_WATCH_IDENTITY_TOKEN` is a separate bearer credential with read access to that endpoint.
3. In the dashboard, enter the analyst token and select **Connect**. The browser holds the token in memory. **Disconnect** clears it and removes displayed identity observations.

The endpoint accepts at most 500 observations and 512 KB per response. The UI presents the 30 most recent observations. Use stable opaque IDs for retries, ISO 8601 UTC timestamps, and `affectedCountry` from the protected asset inventory. Aggregate upstream into windows per protected service and activity source. Keep source IPs, account IDs, payloads, and raw logs in the SIEM.

```json
{
  "generatedAt": "2026-12-24T04:00:00Z",
  "events": [{
    "id": "obs-7d61",
    "affectedCountry": "ID",
    "windowStart": "2026-12-24T03:50:00Z",
    "windowEnd": "2026-12-24T03:55:00Z",
    "failedSignIns": 28,
    "distinctAccounts": 7,
    "cves": [],
    "findings": []
  }]
}
```

An observation with at least 20 failed sign-ins across at least five accounts within a five-minute window is labeled **Bot-like**. This is a behavior signal for triage. For stronger evidence from your incident workflow, add a finding with a `type` and an opaque `reference` pointing to a record in your restricted system.

| Finding type | Evidence required |
| --- | --- |
| `agent_invocation` | Join the observation to an agent tool-call or model audit trace using authenticated workload identity and a request or trace ID. |
| `human_operation` | Obtain an incident review that corroborates operator activity and ties it to the observation. |

Multiple findings can apply. Where there is no qualifying evidence, the watch shows **Activity unknown**. Supply `cves` only when the SIEM or case record ties those identifiers to the observation. A shared CVE links advisory context to an observation while incident confirmation remains a separate analyst decision.

### Example Microsoft Entra ID query

For a Sentinel workspace that receives `SigninLogs`, replace the example application ID with inventory-approved application IDs that serve Indonesian assets. Schedule this query in your exporter. It groups failures per application and source for completed five-minute windows. In the private exporter, map the application to `affectedCountry: "ID"` and derive a stable opaque ID from the application, source and window using a keyed pseudonym. Drop `AppId` and `IPAddress` before publishing the snapshot. Set `generatedAt` to the generation time of the successful query. Enrich with findings or CVEs only when linked evidence is available.

```kusto
let end = bin(now(), 5m);
let indonesiaApps = dynamic(["00000000-0000-0000-0000-000000000000"]);
SigninLogs
| where TimeGenerated >= end - 24h and TimeGenerated < end
| where AppId in (indonesiaApps) and ResultType == "50126"
| where isnotempty(IPAddress) and isnotempty(UserId)
| summarize attempts = count() by AppId, IPAddress, UserId, windowStart = bin(TimeGenerated, 5m)
| summarize failedSignIns = sum(attempts), distinctAccounts = count() by AppId, IPAddress, windowStart
| where failedSignIns >= 20 and distinctAccounts >= 5
| top 500 by windowStart desc
| project AppId, IPAddress, windowStart, windowEnd = windowStart + 5m, failedSignIns, distinctAccounts
```

## Indonesia Cyber Watch v2

The web dashboard checks public intelligence every five minutes while open. It reads the latest 12 distinct Indonesia-tagged entries from [Ransomware.live](https://www.ransomware.live/country/ID). Discovery dates refer to the tracker. Claims remain unverified and can be older than the retrieval time. Provider failures show an unavailable state.

Set these secrets on the server in the intended Vercel environment and redeploy to activate authenticated providers.

- `CLOUDFLARE_RADAR_TOKEN` grants Radar read access. The existing `CLOUDFLARE_API_TOKEN` is also supported. The [Radar target ranking](https://developers.cloudflare.com/api/radar/attacks/layer7/top/locations/methods/target/) shows Indonesia’s seven-day share of observed mitigated HTTP attacks using the billing country of the targeted zone where available. An absent ranking gives no estimate. This metric describes country trends.
- `OPENCTI_TAXII_OBJECTS_URL` points to the full HTTPS objects endpoint of an analyst-approved OpenCTI TAXII 2.1 collection. Set `OPENCTI_TOKEN` to its read-only bearer token. Use the analyst token described above to access results independently of the identity exporter. All holders of that analyst token can read the displayed collection metadata.
- Include STIX organizations, locations with country ID, campaigns, intrusion sets, malware or threat actors, and their located-at and targets relationships. Include dependencies in the collection. The reader accepts up to five pages of 3 MB each and rejects incomplete pagination. It shows at most 30 active targeting relationships ordered by modification time. The dashboard highlights exact organization name matches after case and whitespace normalization. Verify names and relationships in OpenCTI before escalating. A match alone cannot establish compromise.

## V3 AI Threat Observatory

The map uses simplified Natural Earth geography and schematic World Monitor cable routes. Blue cities are navigation points. Colored markers count the filtered observations by protected asset city. Click a city to inspect its records, or reset the map to clear the city filter. The public date and search filters apply to public feeds. Private telemetry uses the latest 30 observations within 24 hours. Categories can overlap. The simulation uses an isolated synthetic response and requires no credentials.

Extend an authorized identity snapshot event with an inventory-derived `assetCity`, an optional `sector`, and structured findings tied to the same execution. Supported cities are Medan, Jakarta, Surabaya, Balikpapan, Makassar, Manado, Ambon, Jayapura and Batam. Other locations remain in the national list. Supported sectors are Banking, Government, Telecom, Healthcare, Energy and Technology. For a tool-only event supply zero for both sign-in counts.

```json
{
  "assetCity": "Jakarta",
  "sector": "Technology",
  "findings": [
    { "type": "edr_execution", "tool": "ARTEX", "reference": "example-edr" },
    { "type": "tool_audit", "tool": "ARTEX", "reference": "example-audit" }
  ]
}
```

Populate tool names from validated endpoint records, tool audit logs, or authenticated agent traces. Keep source records in the SIEM. One ARTEX finding gives suspected use. Two distinct record types and references give probable use. Reserve `forensic_review` with tool ARTEX for analyst-confirmed execution. The dashboard trusts the exporter to validate these records. Generic automation and request headers cannot establish ARTEX use. See [CERT-EU’s global advisory](https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex).

Disposition uses the highest-priority reviewed evidence in order of unauthorized access (`unauthorized_access`, red), policy denial (`policy_denial`, orange), approved scope (`approved_test`, green), then needs review (purple). City colors prioritize unauthorized access, denial and pending review over approved tests. Use opaque evidence references only.

## v4 Chronicle ingestion and coverage

Choose **Connect feed → Chronicle · BigQuery v2** and enter the analyst token. The same analyst credential grants access to all configured private watch feeds. Set server-only `INDONESIA_WATCH_ACCESS_TOKEN` and `INDONESIA_WATCH_TENANT_ID` for one authorized tenant per deployment. Missing configuration disables the private source. Only production uses Vercel OIDC with the team issuer and Google STS. Restrict the gatra-watch-prod pool’s vercel provider to the production worldmonitor project and team IDs. Grant that subject read access only to `gatra-prd-c335.gatra_database.siem_events_v2` and permission to create query jobs in `gatra-prd-c335`. The watch never falls back to the shared service account key. No historical v1 fallback is used.

The dashboard reads normalized events from the MSSP API. Configuring the dashboard does not start a Chronicle exporter. The authorized forwarder must put `source` equal to `chronicle` **inside each event**, with a stable opaque `alarm_id`, UTC `timestamp` from the original event, `event_type` and explicit boolean `synthetic` and `exercise` flags. Preserve customer isolation. The receiver uses the tenant JWT and Cloud Run caller identity separately. HTTP acceptance precedes persistence. Verify the same tenant and event ID in BigQuery before treating delivery as successful.

Only pass verified affected asset data in `affectedCountry` or `impactedLocation.countryCode` (ID or IDN), `assetCity` or `impactedLocation.name`, and optional `sector`. Never infer the victim from attacker geography. The exporter must validate structured findings before submission. An exact ARTEX executable in a recognized process creation event supports suspected use. The dashboard returns up to 30 matches with opaque references and omits raw messages and user identities.

The five-minute snapshot includes eligible events observed and received in the last 24 hours. At least one event must satisfy both clocks within 15 minutes for recent coverage. Synthetic, exercise, canary, and approved test records cannot establish freshness. The Indonesia count is separate from overall delivery. Each Jakarta query has a 3.5 GB billing limit and warm instances reuse results for five minutes. Query errors indicate unavailable coverage.

### Mac reader for tenant_001

From the repository run `node scripts/watch-mac-reader.mjs` with Chrome installed, project dependencies installed and an active gcloud session authorized to query the table. The command opens a dedicated Chrome window on the production watch and uses local Google authorization. Close the window to stop. Add `--check` for a single headless check.

While the watch tab is active it checks every five minutes. Each uncached read can incur BigQuery charges up to the configured 3.5 GB scan limit. No listener runs on localhost. The browser receives the filtered summary through a Playwright binding restricted to this page and URL. Google credentials stay in the local reader. Only run this against a trusted production deployment. The local reader leaves the ordinary server connection unchanged.

### V5 private OpenObserve analyst view

The production /watch-v5.html map uses synthetic data in ordinary browsers. The Mac launcher verifies the deployed HTML against this checkout before opening a private Chrome session with outbound requests intercepted. Local Python supplies only country aggregates from default/waf_asm. No BigQuery or MSSP API connection is involved. Set ICW_COMPOSE_DIR to the absolute remote OpenObserve Compose directory. Replace the SSH alias below with your authorized destination and options. Use only from an authorized analyst Mac with Python 3, an existing authenticated SSH alias for the collector and authorized noninteractive sudo access. The reader does not provision access.

```sh
node scripts/watch-v5/mac.mjs your-ssh-alias
```

Install repository dependencies and Chrome. Close the private tab to stop. The active tab reloads every minute and reads at most once every five minutes. For a standalone file instead, run `python3 -B scripts/watch-v5/read.py -- your-ssh-alias` and open ~/.icw-v5/watch.html locally. Insert --once before -- for a snapshot. Arguments after -- are SSH options and destination. The reader queries every five minutes until Ctrl-C. A visible report reloads each minute for up to fifteen minutes after receipt. Reopen after a longer interruption. A six-minute lag turns the status stale. Time is OpenObserve ingestion time, adjusted for elapsed time on the Mac. Check clock differences before comparing other sensors.

Only aggregate counts by source country and timing leave the host. The private file persists after exit. Never publish it. No map tiles, scripts or telemetry are loaded externally. Unmapped sources remain in totals and the list. Markers represent approximate country centers, never event coordinates. The map uses the existing countries.geojson.

Inspect the rules in the report before triage. The SQL correlates by support ID, assuming IDs are unique across devices within 15 minutes. Missing IDs are excluded. Partial or capped queries fail closed. A sweep is a heuristic for review. The user-agent list is selective and the ARTEX string is an unverified lead. Human behavior values need validation against the installed F5 profile. Missing positive flags cannot exclude manual attacks. Do not infer a tenant from this report.

Run tests with `cd scripts/watch-v5 && python3 -B -m unittest`.
