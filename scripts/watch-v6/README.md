# Cyber Watch v6

The browser reads a restricted country summary directly from a GCP endpoint. Vercel serves only the UI and map outlines. Keep the endpoint unconfigured until the project, service and exact allowed origin have been approved. The client fails closed without a configured API. No demo data is embedded. The legacy v5 reader is independent.

The VM timer invokes the existing fixed aggregate query as icwread. The publisher validates the full schema and authenticates with its own 256-bit random hex token via a systemd credential. The service verifies the token digest before accepting a single latest snapshot. It rejects stale writes, raw fields and older windows. Use a dedicated uniform-access, public-access-prevented bucket without object versioning or soft delete. Limit the service account to the current object and set a lifecycle expiration for abandoned data. Only configure the bucket name and distinct SHA-256 token digests in the Cloud Run environment. Do not commit credentials.

Viewer access is a separate bearer token. Sign out or close the tab when finished. The browser polls every minute. Empty windows, expired data and unavailable endpoints have separate states. Shared source country counts do not identify a victim, tenant or threat actor.

Run `node --test scripts/watch-v6/dashboard.test.mjs` and `python3 -B -m unittest discover -s scripts/watch-v6` from the repository root.
