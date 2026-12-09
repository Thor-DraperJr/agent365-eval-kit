# Microsoft Agent 365 Programmatic Evaluation Kit

Run these scripts from **any local workstation (macOS, Linux, Windows PowerShell/WSL) or CI runner** that has Python 3.10+ and outbound HTTPS access to `login.microsoftonline.com`, `graph.microsoft.com`, and `agent365.svc.cloud.microsoft`. You do not need Azure Cloud Shell or an interactive browser session for the evaluation runs.

## Repository layout

1. **`bootstrap_app.py`** - One-command single-tenant Entra ID app setup. Generates a local X.509 certificate/keypair, creates a single-tenant app registration in your own directory, attaches the exact Microsoft Graph and Agent 365 Observability application roles from `permissions.json`, triggers admin consent, and writes `.env`.
2. **`eval_a365.py`** - Read-only programmatic evaluation across Microsoft Graph, Defender Advanced Hunting, Intune, Entra Global Secure Access, and Agent 365 Observability eligibility (`--out evidence.json`).
3. **`otel_probe.py`** - Dedicated `UC-11` OpenTelemetry evaluation utility. Checks tenant observability eligibility, sends one spec-compliant OTLP/HTTP+JSON `invoke_agent` span, and interprets per-sink routing (`flashpoint`, `sentinel`, `esp`).
4. **`bulk_assign_owners.py`** - Forensic audit and bulk assignment for ownerless and sponsorless `microsoft.graph.agentIdentity` records. Classifies origin (Copilot Studio, Security Copilot, Azure AI Foundry, or Custom Blueprint), runs in dry-run mode by default, and supports `--apply`, `--owners-only`, and `--sponsors-only`.
5. **`graph_auth.py`** - Certificate-backed RS256 client-assertion helper (`x5t` SHA-1 thumbprint, zero client secrets) with automatic `.env` loading.
6. **`deploy_baseline_policies.py`** - Non-disruptively deploys (in safe report-only/draft mode) or deletes the 6-object Agent 365 PoV template: 2 report-only Agent CA policies (`A365-PoV-CA-01`, `A365-PoV-CA-02` with optional `--pilot-agent-ids`), 2 Agent Sponsor Lifecycle Workflows (`A365-PoV-LW-01` Leaver + `A365-PoV-LW-02` Mover), and a dedicated Agent Catalog with 2-tier Access Packages (`A365-PoV-AP-01` 90d Standard + `A365-PoV-AP-02` 24h Elevated JIT, plus live Assignment Policies when `--approver-user-id` is provided).
7. **`pov_controls.py`** - Active enforcement validation with auto-cleanup: `UC-02` sponsorless-agent negative test, `UC-06` sandbox create/disable/delete kill-switch proof, and `UC-11`/`UC-16` tagged OTLP span routing.
8. **`permissions.json`** - Strictly read-only default permission matrix (14 `.Read.All` Microsoft Graph roles + `Agent365.Observability.OtelWrite`), with optional write roles behind `--with-write`.

## Quick start (read-only by default, <5 minutes)

By default, `bootstrap_app.py` requests **strictly read-only** Microsoft Graph roles (`14x *.Read.All`) plus `Agent365.Observability.OtelWrite` (zero write permissions in Entra) so security teams can get fast approval without Change Advisory Board delays.

```bash
pip install -r requirements.txt
az login --tenant "<your-tenant-guid>" --allow-no-subscriptions

# 1. Create single-tenant read-only cert-backed app, grant consent, write .env, and verify auth
python3 bootstrap_app.py

# 2. Run the full evaluation + live UC-11 OTel span check in one command
#    Prints an executive scorecard and saves both evidence.json and evidence.md
python3 eval_a365.py --probe-otel --out evidence.json

# 3. Audit ownerless and sponsorless agents (read-only dry-run)
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>"

# 4. Optional clean teardown after your evaluation
python3 bootstrap_app.py --delete
```

**Zero-install option (locked-down corporate laptops)**: Run the exact same commands inside **Azure Cloud Shell (Bash)**, which already includes Python 3 and an authenticated `az` session (skip `az login`).

**Need write remediation (`bulk_assign_owners.py --apply`)?** Re-run with `--with-write --reuse-existing` to add the 5 optional `.ReadWrite.All` roles:

```bash
python3 bootstrap_app.py --with-write --reuse-existing
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>" --apply

# Deploy starter Agent CA (report-only), Lifecycle Workflow (draft), and 24h JIT Access Package
python3 deploy_baseline_policies.py --apply --approver-user-id "<entra-user-object-id>"

# Run active enforcement proof (UC-02 sponsor gate, UC-06 kill-switch, UC-11/UC-16 OTel)
python3 pov_controls.py --sponsor-user-id "<entra-user-object-id>"

# Cleanly remove all A365-PoV baseline policies after validation
python3 deploy_baseline_policies.py --delete
```

**Note on `UC-20` (`ediscoveryCases`)**: Microsoft Purview eDiscovery enforces its own data-plane RBAC in addition to Graph `eDiscovery.Read.All`. A brand-new least-privilege Service Principal will return `HTTP 200` on all other 13 checks immediately and `HTTP 401` on `UC-20_ediscoveryCases` until you register its Enterprise Application Object ID in Security & Compliance PowerShell (`Connect-IPPSSession` -> `New-ServicePrincipal -AppId <appId> -ObjectId <spObjectId>`, `Add-RoleGroupMember -Identity "eDiscoveryManager" -Member <spObjectId>`, `Add-eDiscoveryCaseAdmin -User <spObjectId>`).

If your tenant blocks CLI admin consent via PIM or Conditional Access, pass `--browser-consent` (or use the tenant-scoped consent URL printed by `bootstrap_app.py`) so an admin can approve the requested permissions in one click.

## OpenTelemetry setup and UC-11 evaluation

Agent 365 does not auto-collect traces from custom or code-first agents unless you instrument them with OpenTelemetry. Treat OTel setup and `UC-11` as a dedicated evaluation category:

### 1. Install and configure Agent 365 Observability Core (prescriptive path)

Install the Agent 365 Observability core and runtime packages, enable the exporter flag (without `ENABLE_A365_OBSERVABILITY_EXPORTER=true`, traces fall back to console output), and register `configure()` with your token resolver:

```bash
pip install microsoft-agents-a365-observability-core microsoft-agents-a365-runtime
export ENABLE_A365_OBSERVABILITY_EXPORTER=true
```

```python
from microsoft_agents_a365.observability.core import configure
from graph_auth import get_graph_token

def token_resolver(agent_id: str, tenant_id: str) -> str | None:
    return get_graph_token("9b975845-388f-4429-889e-eab1ef63949c/.default")

configure(
    service_name="my-agent-service",
    service_namespace="ai.agents",
    token_resolver=token_resolver,
)
```

**Alternative (existing OpenTelemetry environments)**: If your environment already standardizes on raw OpenTelemetry without the Agent 365 SDK, Path B works by pointing a standard OTLP/HTTP exporter (`opentelemetry-exporter-otlp-proto-http`, `@opentelemetry/exporter-trace-otlp-http`, or an OTel Collector) at `https://agent365.svc.cloud.microsoft/observabilityService/tenants/{tenantId}/otlp/agents/{agentId}/traces?api-version=1` with `Authorization: Bearer <token>` for scope `9b975845-388f-4429-889e-eab1ef63949c/.default`.

### 2. Run the standalone UC-11 OTel probe

```bash
# Check tenant eligibility + send one synthetic invoke_agent OTLP span
python3 otel_probe.py --out uc11-otel-evidence.json

# Or check eligibility only (zero spans sent)
python3 otel_probe.py --eligibility-only
```

### 3. How to interpret UC-11 results

1. **Eligibility `HTTP 200 {"enabled": true}`**: The tenant meets Agent 365 observability licensing prerequisites and is ready to ingest spans.
2. **Eligibility `HTTP 200 {"enabled": false}`**: Licensing prerequisite is missing. Assign at least one Microsoft 365 E7 or Agent 365 user license in the tenant before testing span ingestion.
3. **Traces `HTTP 200` is not enough by itself**: Agent 365 can return `HTTP 200` with `partialSuccess.rejectedSpans: 0` even when whole-request routing rejects every span. Always inspect `results[].sinks`:
   - `flashpoint: sent` -> accepted by Microsoft Defender.
   - `sentinel: sent` -> accepted by Microsoft Sentinel.
   - `esp: sent` -> accepted by Microsoft Purview / ESP.
   - `status: "rejected"` with `reason: "tenant_not_licensed"` -> tenant lacks the required E7/Agent 365 user license.
   - `status: "not_routed"` -> that specific sink is not enabled or selected for the span type (check the `reason` field).
4. **`HTTP 403 Forbidden` / `insufficient_scope`**: Grant and admin-consent `Agent365.Observability.OtelWrite` on `9b975845-388f-4429-889e-eab1ef63949c` (or confirm your Agent Identity is registered in Agent 365 and `{agentId}` matches the token `appid`/`azp` claim).
5. **Confirm landing in portal**: After seeing `status: "sent"`, verify the trace appears in Microsoft Defender (`Assets > AI agents`). If you also run a persistent local OTel forwarder, set `A365_OTEL_STATS_URL="http://127.0.0.1:4319/stats"` so `eval_a365.py` captures cumulative forwarder counts.

## Companion guide

Full `UC-01` through `UC-20` request/response walkthrough: https://thordraperjr.com/tech/proving-agent-365-use-cases-programmatically/
