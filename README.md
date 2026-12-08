# Microsoft Agent 365 Programmatic Evaluation Kit

Run these scripts from **any local workstation (macOS, Linux, Windows PowerShell/WSL) or CI runner** that has Python 3.10+ and outbound HTTPS access to `login.microsoftonline.com` and `graph.microsoft.com`. You do not need Azure Cloud Shell or an interactive browser session.

## Repository layout

1. **`eval_a365.py`** — Read-only programmatic evaluation across Microsoft Graph, Defender Advanced Hunting, Intune, Entra Global Secure Access, and optional local OpenTelemetry forwarder stats (`--out evidence.json`).
2. **`bulk_assign_owners.py`** — Forensic audit + bulk assignment for ownerless and sponsorless `microsoft.graph.agentIdentity` records. Classifies origin (Copilot Studio, Security Copilot, Azure AI Foundry, or Custom Blueprint), runs in dry-run mode by default, and supports `--apply`, `--owners-only`, and `--sponsors-only`.
3. **`graph_auth.py`** — Certificate-backed RS256 client-assertion helper for app-only Microsoft Graph tokens (`x5t` SHA-1 thumbprint, zero client secrets).
4. **`permissions.json`** — Least-privilege Microsoft Graph application permission matrix split into core active roles vs. five optional read-only roles for `alerts_v2`, `incidents`, `sensitivityLabels`, `auditLog/queries`, and `ediscoveryCases`.

## Quick start

```bash
pip install -r requirements.txt

export A365_TENANT_ID="<your-tenant-guid>"
export A365_CLIENT_ID="<your-app-client-guid>"
export A365_CERT_PATH="/path/to/app-cert.pem"
export A365_KEY_PATH="/path/to/app-key.pem"
# Optional for UC-11 local OTLP forwarder stats:
export A365_OTEL_STATS_URL="http://127.0.0.1:4319/stats"

# 1. Run full read-only evaluation
python3 eval_a365.py --out evidence.json

# 2. Audit ownerless & sponsorless agents (dry-run)
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>"

# 3. Bulk-assign owners and sponsors (writes changes + 3s replication wait)
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>" --apply
```

## Companion guide

Full `UC-01` through `UC-20` request/response walkthrough: https://thordraperjr.com/tech/proving-agent-365-use-cases-programmatically/
