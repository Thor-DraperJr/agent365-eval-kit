# Microsoft Agent 365 Programmatic Evaluation Kit

Run these scripts from **any local workstation (macOS, Linux, Windows PowerShell/WSL) or CI runner** that has Python 3.10+ and outbound HTTPS access to `login.microsoftonline.com`, `graph.microsoft.com`, and `agent365.svc.cloud.microsoft`. You do not need Azure Cloud Shell or an interactive browser session for the evaluation runs.

## Repository layout

1. **`bootstrap_app.py`** - One-command single-tenant Entra ID app setup. Generates a local X.509 certificate/keypair, creates a single-tenant app registration in your own directory, attaches the exact Microsoft Graph and Agent 365 Observability application roles from `permissions.json`, triggers admin consent, and writes `.env`.
2. **`eval_a365.py`** - Read-only programmatic evaluation across Microsoft Graph, Defender Advanced Hunting, Intune, Entra Global Secure Access, and Agent 365 Observability eligibility (`--out evidence.json`).
3. **`otel_probe.py`** - Dedicated `UC-11` OpenTelemetry evaluation utility. Checks tenant observability eligibility, sends one spec-compliant OTLP/HTTP+JSON `invoke_agent` span, and interprets per-sink routing (`flashpoint`, `sentinel`, `esp`).
4. **`bulk_assign_owners.py`** - Forensic audit and bulk assignment for ownerless and sponsorless `microsoft.graph.agentIdentity` records. Classifies origin (Copilot Studio, Security Copilot, Azure AI Foundry, or Custom Blueprint), runs in dry-run mode by default, and supports `--apply`, `--owners-only`, and `--sponsors-only`.
5. **`graph_auth.py`** - Certificate-backed RS256 client-assertion helper (`x5t` SHA-1 thumbprint, zero client secrets) with automatic `.env` loading.
6. **`deploy_baseline_policies.py`** - Non-disruptively deploys (in safe report-only/draft mode) or deletes the non-disruptive `AI-*` Agent 365 PoV templates: 2 report-only Agent CA policies (`AI-CA01-HighRisk`, `AI-CA02-MedHighRisk`), 2 draft Sponsor Lifecycle Workflows (`AI-LW01-SponsorLeaver`, `AI-LW02-SponsorMover`), dedicated Agent Catalog (`AI-Agents`) with 2-tier Access Packages (`AI-AP01-Std-90d`, `AI-AP02-JIT-24h` + auto-approver Assignment Policies), and starter GSA MCP Firewall policies (`AI-MCP01-Policy`, `AI-TLS01-MCP`, `AI-GSA01-MCP`).
7. **`pov_controls.py`** - Active enforcement validation with auto-cleanup: `UC-02` sponsorless-agent negative test, `UC-06` sandbox create/disable/delete kill-switch proof, and `UC-11`/`UC-16` tagged OTLP span routing.
8. **`permissions.json`** - Strictly read-only default permission matrix (17 `.Read.All` Microsoft Graph roles (including `Application.Read.All`) + `Agent365.Observability.OtelWrite`), with optional write roles behind `--with-write`.

## Quick start (read-only by default, <5 minutes)

By default, `bootstrap_app.py` requests **strictly read-only** Microsoft Graph roles (`17x *.Read.All`) plus `Agent365.Observability.OtelWrite` (zero write permissions in Entra) so security teams can get fast approval without Change Advisory Board delays.

```bash
pip install -r requirements.txt
az login --tenant "<your-tenant-guid>" --allow-no-subscriptions

# 1. Create single-tenant read-only cert-backed app, grant consent, write .env, and verify auth
python3 bootstrap_app.py

# 2. Run the full evaluation + live UC-11 OTel span check in one command
#    Prints an executive scorecard and saves evidence.json, evidence.md, and evidence.html (supports --compare before.json)
python3 eval_a365.py --probe-otel --out evidence.json

# 3. Audit ownerless and sponsorless agents (read-only dry-run)
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>"

# 4. Optional clean teardown after your evaluation
python3 bootstrap_app.py --delete
```

**Zero-install option (locked-down corporate laptops)**: Run the exact same commands inside **Azure Cloud Shell (Bash)**, which already includes Python 3 and an authenticated `az` session (skip `az login`).

**Need write remediation (`bulk_assign_owners.py --apply`)?** Re-run with `--with-write --reuse-existing` to add the 7 optional `.ReadWrite.All` roles:

```bash
python3 bootstrap_app.py --with-write --reuse-existing
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>" --apply

# Deploy starter Agent CA (report-only), Lifecycle Workflow (draft), and 24h JIT Access Package
python3 eval_a365.py --probe-otel --deploy-gaps

# Or deploy / assign / unassign a pilot agent directly:
python3 deploy_baseline_policies.py --apply
python3 deploy_baseline_policies.py --assign-agent "<agent-sp-object-id>"
python3 deploy_baseline_policies.py --unassign-agent "<agent-sp-object-id>"

# Run active enforcement proof (UC-02 sponsor gate, UC-06 kill-switch, UC-11/UC-16 OTel)
python3 pov_controls.py --sponsor-user-id "<entra-user-object-id>"

# Cleanly remove all AI-* starter policies after validation
python3 deploy_baseline_policies.py --delete
```

**Note on `UC-20` (`ediscoveryCases`)**: Microsoft Purview eDiscovery enforces its own data-plane RBAC in addition to Graph `eDiscovery.Read.All`. A brand-new least-privilege Service Principal will return `HTTP 200` on all other Graph, Defender, and OTel checks immediately and `HTTP 401` on `UC-20_ediscoveryCases` until you register its Enterprise Application Object ID in Security & Compliance PowerShell (`Connect-IPPSSession` -> `New-ServicePrincipal -AppId <appId> -ObjectId <spObjectId>`, `Add-RoleGroupMember -Identity "eDiscoveryManager" -Member <spObjectId>`, `Add-eDiscoveryCaseAdmin -User <spObjectId>`).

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


## Where to get every value

Most values are **auto-discovered** by the kit (`.env`, `A365_TENANT_ID`, `A365_CLIENT_ID`, `.a365-certs/app-cert.pem`, `.a365-certs/app-key.pem`, and the default Access Package approver). You only need IDs if you run optional remediation or pilot-agent assignment commands:

1. **Tenant ID (`<your-tenant-guid>`)**:
   - **CLI**: `az account show --query tenantId -o tsv` (or omit `--tenant` if already signed into the target directory).
   - **Portal**: Entra Admin Center (`https://entra.microsoft.com`) -> **Overview** -> **Tenant ID**.
2. **User Object ID (`<entra-user-object-id>` for `--target-user-id` or `--sponsor-user-id`)**:
   - **CLI (signed-in admin)**: `az ad signed-in-user show --query id -o tsv`
   - **CLI (any user by UPN)**: `az ad user show --id "alice@contoso.com" --query id -o tsv`
   - **Portal**: Entra Admin Center -> **Users** -> select user -> **Object ID**.
3. **Pilot Agent Object ID (`<agent-sp-object-id>` for `--assign-agent` / `--unassign-agent` / `--pilot-agent-ids`)**:
   - **From your `eval_a365.py` output**: `python3 -c "import json; [print(a['id'], a['displayName']) for a in json.load(open('evidence.json'))['UC-01_agentIdentities']['body']['value']]"`
   - **CLI**: `az rest --method get --url "https://graph.microsoft.com/beta/servicePrincipals/microsoft.graph.agentIdentity?\$select=id,displayName" --query "value[].{id:id,name:displayName}" -o table`
   - **Portal**: Entra Admin Center -> **Enterprise applications** (or **Agent ID**) -> select the agent -> **Object ID** (use Object ID, not Application ID).

## Customer Field Playbook & Permission Troubleshooting

Use this playbook when Agent 365 is activated in a firm's tenant and you want to cover maximum ground in one short session:

### Track A: Global Administrator (fastest, <5 minutes in Azure Cloud Shell)

1. Open **Azure Cloud Shell** (`https://shell.azure.com`, **Bash**). `az`, `python3`, `git`, and the admin's Entra session are already authenticated.
2. Run:
   ```bash
   git clone https://github.com/Thor-DraperJr/agent365-eval-kit.git && cd agent365-eval-kit
   python3 -m venv .venv && source .venv/bin/activate && pip install -q -r requirements.txt
   python3 bootstrap_app.py
   python3 eval_a365.py --probe-otel --out evidence.json
   ```
3. Review `evidence.md` (Executive PoV Brief). If the firm wants the non-disruptive PoV templates deployed (2 report-only Agent CA policies, 2 draft Sponsor Lifecycle Workflows, and 2-tier Agent Access Packages), run:
   ```bash
   python3 bootstrap_app.py --with-write --reuse-existing
   python3 eval_a365.py --probe-otel --deploy-gaps --out evidence.json
   ```

### Track B: Split-Duty Security Admin / Cloud App Admin (no Global Admin)

1. The Security Admin or Cloud Application Administrator creates the read-only app and generates a one-click consent link:
   ```bash
   python3 bootstrap_app.py --browser-consent
   ```
2. Copy the printed `https://login.microsoftonline.com/<tenant>/adminconsent?client_id=<appId>` URL and send it to a **Global Administrator** (or Privileged Role Administrator) to click **Accept** (takes 15 seconds; strictly read-only Graph roles + OTel write).
3. As soon as consent is accepted, the Security Admin runs `python3 eval_a365.py --probe-otel --out evidence.json` with no further Global Admin involvement.

### Track C: Permission & Error Troubleshooting Matrix

`eval_a365.py` evaluates every endpoint independently and never aborts on a single `401`/`403`/`404`, so you always get maximum coverage in one pass:

1. **`az login` fails with "No subscriptions found"**: Pass `az login --allow-no-subscriptions` (common on Entra/M365-only security tenants).
2. **`bootstrap_app.py` fails on admin consent (PIM/CA blocks CLI consent)**: Re-run with `python3 bootstrap_app.py --reuse-existing --browser-consent` and approve in the browser.
3. **`UC-20` (`ediscoveryCases`) returns `HTTP 401`**: Purview eDiscovery enforces data-plane RBAC beyond Graph `eDiscovery.Read.All`. Either skip during initial PoV (the other 19/20 use cases still complete) or register the SP in `Connect-IPPSSession` using the 3 PowerShell lines above.
4. **`UC-11` (`otel_probe.py`) returns `HTTP 403` or `enabled: false`**: Confirm Agent 365 is activated in M365 Admin Center, at least one E7/Agent 365 license is assigned, and `Agent365.Observability.OtelWrite` consent was granted.
5. **`UC-06` or `UC-14` returns `HTTP 403` / `404`**: The tenant lacks Entra ID Governance / M365 E7 licensing for Lifecycle Workflows or Entitlement Management (document as a licensing prerequisite finding in `evidence.md`).
6. **`deploy_baseline_policies.py --apply` or `--deploy-gaps` returns `HTTP 403`**: The app was bootstrapped in read-only mode. Upgrade once with `python3 bootstrap_app.py --with-write --reuse-existing` (add `--browser-consent` if split-duty).
7. **`deploy_baseline_policies.py --delete` returns `HTTP 400` (`InvalidDeleteEntitlementHasGrants`)**: If you just ran `--unassign-agent`, Entra's async removal queue takes ~3 minutes to finish revoking the grant. Wait 3 minutes and re-run `python3 deploy_baseline_policies.py --delete`.

## Tenant settings and impact on affected teams

Activating Agent 365 does not automatically reject agents created without an Owner or lock down who can register new blueprints. In Microsoft Entra Agent ID, `/owners` is optional at creation time (there is no native tenant toggle that blocks empty owners), and ongoing sponsor or inactivity enforcement requires enabling explicit tenant settings. Before flipping these controls from audit/report-only to enforced, brief the affected teams:

1. **Restrict blueprint creation (`Users can create agent blueprints = No`)**: Limits new blueprint registration to **Agent ID Developer** and **Agent ID Administrator** roles, and ensures fleet blueprint principals cannot mint agent identities until an admin grants `AgentIdentity.CreateAsManager` ([Create an agent identity blueprint](https://learn.microsoft.com/en-us/entra/agent-id/create-blueprint)).
   - **Impact on Developers**: Developers lose ad-hoc blueprint self-service and must request **Agent ID Developer** (ideally via PIM) or use an approved platform intake process. Existing blueprint owners can still create child agent identities under already-approved blueprints.
   - **Impact on Low-Code Makers**: Does not block Copilot Studio or M365 Copilot agent creation (those use Microsoft first-party blueprints and must be gated separately in Power Platform and M365 Admin Center).
2. **Enable Default Agent Identity Inactivity Policy (`60d` notify, `90d` disable, `455d` delete)**: Toggle on in `Entra > ID Governance > Lifecycle Workflows > Lifecycle Policies > Agent ID (Preview)` ([Default inactivity policy](https://learn.microsoft.com/en-us/entra/id-governance/agent-default-inactivity-policy)).
   - **Impact on Sponsors & IT Ops**: Sponsors receive 60-day warnings, but once Entra disables an agent at day 90 (for example, an idle quarter-end finance bot), **sponsors cannot re-enable or restore it**. Only an assigned **Owner** or Entra Admin can recover a disabled or soft-deleted agent.
3. **Enable Minimum Sponsor Requirement & Periodic Reconfirmation**: Configure a custom Agent ID Lifecycle Policy in the same blade requiring at least `1` sponsor and periodic sponsor reconfirmation at `https://myaccount.microsoft.com/agents` ([Agent ID lifecycle policies](https://learn.microsoft.com/en-us/entra/id-governance/agent-lifecycle-policies)).
   - **Impact on Sponsors & Legacy Workloads**: Sponsors must click **Extend** on each cycle or the agent auto-disables (assigning a cosponsor or Microsoft 365 group avoids PTO bottlenecks). Always run `bulk_assign_owners.py` **before** enforcing this policy so legacy or Azure AI Foundry agents with zero human sponsors are backfilled instead of unexpectedly disabled.
4. **Move `AI-CA01-HighRisk` and GSA MCP Firewall from report-only/disabled to enforced**: Review Conditional Access Insights and GSA MCP logs on pilot agents first so security teams verify zero false positives on high-volume automation before blocking live tokens or MCP tool calls.

## Companion guide

Full `UC-01` through `UC-20` request/response walkthrough: https://thordraperjr.com/tech/proving-agent-365-use-cases-programmatically/
