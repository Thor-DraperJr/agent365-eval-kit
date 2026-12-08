# Microsoft Agent 365 Programmatic Evaluation Kit

Evaluate Microsoft Agent 365 in a live Microsoft 365 E7 / Agent 365 tenant directly through Microsoft Graph, Defender Advanced Hunting, Intune, Entra Global Secure Access, and OpenTelemetry.

## What this repo does

1. **`eval_a365.py`**: Runs read-only programmatic checks across Microsoft Agent 365 governance use cases (`UC-01` through `UC-20` where public APIs exist) and prints each `REQ` / `RESP` receipt plus a JSON evidence bundle.
2. **`bulk_assign_owners.py`**: Counts every `microsoft.graph.agentIdentity` missing an Entra `/owners` or `/sponsors` entry and bulk-assigns a target user (dry-run by default; pass `--apply` to write changes).
3. **`permissions.json`**: Least-privilege Microsoft Graph application permission manifest separating core checks from the 5 extra read-only roles needed for `alerts_v2`, `incidents`, `sensitivityLabels`, `auditLog/queries`, and `ediscoveryCases`.

## Prerequisites

1. Python 3.10+ (`pip install -r requirements.txt`).
2. One certificate-backed Entra ID app registration with admin-consented application permissions from `permissions.json`.
3. At least one user in the tenant licensed for Microsoft 365 E7 or Agent 365 (required for `UC-11` OTLP telemetry ingestion).

## Configuration

Export environment variables (never commit credentials or private keys):

```bash
export A365_TENANT_ID="<your-tenant-guid>"
export A365_CLIENT_ID="<your-app-client-guid>"
export A365_CERT_PATH="/path/to/app-cert.pem"
export A365_KEY_PATH="/path/to/app-key.pem"
# Optional for UC-11 local OTLP forwarder stats:
export A365_OTEL_STATS_URL="http://127.0.0.1:4319/stats"
```

## Quick start

```bash
# 1. Run full read-only evaluation & save evidence JSON
python3 eval_a365.py --out evidence.json

# 2. Dry-run ownerless/sponsorless audit
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>"

# 3. Apply bulk owner & sponsor assignment (waits 3s for Entra replication)
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>" --apply
```

## Companion article

Full `UC-01` through `UC-20` request/response walkthrough: https://thordraperjr.com/tech/proving-agent-365-use-cases-programmatically/
