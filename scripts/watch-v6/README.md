# Cyber Watch v6

Open https://worldmonitor-gatra.vercel.app/watch-v6.html and sign in with a short-lived session. In an authorized Google Cloud Shell checkout, run `python3 scripts/watch-v6/viewer.py`. On macOS, `python3 scripts/watch-v6/viewer.py --copy` copies the session instead. Paste only the icw6. value. Treat it as a password and clear the clipboard. Do not paste an unrestricted access token. Sign-out removes the in-memory session. Google controls expiration and a copied session remains usable until it expires.

The helper exchanges existing Google credentials for a short-lived Cloud Storage token with a credential access boundary restricting reads to current.json. It does not grant new IAM permissions. The browser fetches the object directly from Google every minute. Vercel serves the map and application code only. No SSH connection or background Mac reader is used. The old v5 public URL now redirects to v6 and the old v5 production launcher is retired.

In Jakarta, the five-minute systemd publisher validates the existing OpenObserve summary and uses a VM identity token for Cloud Run IAM plus an independent publisher credential. The canonical IAM audience must match the service URL. The API validates the schema again and writes the private snapshot. Keep invoker IAM mandatory. Never add anonymous invokers. The optional service GET route requires IAM and a separate bearer secret. It is not the browser login.

Data is grouped by source country and cannot establish victim ownership. Check the latest event age. Empty windows, expired data and unavailable endpoints have separate states. The browser rejects snapshots older than 15 minutes. The bucket expires abandoned data after one day subject to lifecycle processing.

Tests from the repository root

    node --test scripts/watch-v6/dashboard.test.mjs
    python3 -B -m unittest discover -s scripts/watch-v6
    uv run --no-project --with-requirements scripts/watch-v6/service/requirements.txt python -B scripts/watch-v6/service_test.py
