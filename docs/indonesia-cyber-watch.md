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
