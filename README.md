# Microsoft Agent 365 Evaluation Kit

Evaluate your tenant's **Microsoft Agent 365** posture in under 5 minutes without changing a single production policy. This kit queries live Microsoft Graph, Defender XDR Advanced Hunting, Entra ID, Global Secure Access, Intune, Purview, and OpenTelemetry APIs across 20 control domains and generates a print-ready executive HTML report (`a365-eval-report.html`).

> **Why teams start here:** Instead of clicking through six admin portals and taking screenshots, you get verifiable tenant evidence, clear gap findings, optional non-disruptive starter policies (`Report-Only` / `Draft` / `Disabled`), and a Before-vs-After HTML delta report.

- **Read-only by default**: Zero changes to your tenant. Requests only read-only Graph roles plus the Agent 365 OpenTelemetry probe scope.
- **Zero client secrets**: Authenticates with a locally generated RS256 X.509 certificate (`client_assertion`).
- **No Global Administrator required**: A **Cloud Application Administrator** creates the app and a **Privileged Role Administrator** (15-minute PIM) approves one-time admin consent.

---

## What It Evaluates (4 Agent 365 Pillars, 20 Domains)

Scorecard output, Markdown briefs, and the HTML report are organized by Microsoft's four documented [Agent 365 pillars](https://learn.microsoft.com/en-us/microsoft-agent-365/overview):

| Pillar | What It Checks | Domains |
|---|---|---|
| **Management** | Agent registry sprawl, high-risk Graph roles, custom/3P blueprints, shadow AI (`LocalAgents` + TVM), and external AI platforms | `UC-01`, `UC-07`, `UC-08`, `UC-18` |
| **Governance** | Mandatory human sponsors, ownerless/sponsorless audits, leaver/mover Lifecycle Workflows, JIT Access Packages, GSA MCP Firewall, and Purview Audit / eDiscovery | `UC-02`, `UC-09`, `UC-06`, `UC-14`, `UC-12`, `UC-20` |
| **Security** | Agent Conditional Access, secretless cert auth, GSA & Intune posture, Defender KQL (`AgentsInfo` risks, published agents missing `Instructions`, non-HTTPS `Endpoints`), Attack Paths, real-time `pre_mcp_call`, Purview sensitivity labels, and Prompt DLP (`esp`) | `UC-03`, `UC-10`, `UC-17`, `UC-04`, `UC-13`, `UC-15`, `UC-05`, `UC-16` |
| **Business Value** | OpenTelemetry eligibility and live sink routing (`flashpoint`, `sentinel`, `esp`), plus AI spend and usage analytics | `UC-11`, `UC-19` |

---

## Prerequisites & Licensing Notes

You can run Phase 1 on any commercial Microsoft 365 tenant; missing licenses or unconsented roles report cleanly as `NO PERMISSION` or `GAP` without aborting the run.

- **Core Agent 365 & OTel (`UC-11`)**: Microsoft 365 E5 prerequisite plus at least one user assigned a qualifying **Microsoft Agent 365** (or Microsoft 365 E7) license so observability eligibility returns `enabled: true`.
- **Lifecycle Workflows & JIT Access Packages (`UC-06`, `UC-14`)**: Requires **Microsoft Entra ID Governance** licensing.
- **Purview eDiscovery (`UC-20`, optional)**: Assign **Compliance Administrator** to the app's Service Principal; all other 19 domains run without it.

---

## Phase 1: Run the Read-Only Evaluation (< 5 minutes)

### Recommended: Azure Cloud Shell (zero local install)

Open [Azure Cloud Shell](https://shell.azure.com) (**Bash**). `git`, `python3`, and `az` are already installed and signed in to your tenant.

```bash
# 1. Clone and install Python dependencies
git clone https://github.com/Thor-DraperJr/agent365-eval-kit.git
cd agent365-eval-kit
python3 -m venv .venv && source .venv/bin/activate
pip install -q -r requirements.txt

# 2. Create the single-tenant read-only app (cert-only, zero secrets)
python3 bootstrap_app.py --browser-consent
```

`bootstrap_app.py` prints a one-click Microsoft Entra admin consent URL. Open it (or send it to a **Privileged Role Administrator** to click **Accept** once). Then run the evaluation:

```bash
# 3. Run the 20-domain evaluation and generate the HTML report
python3 eval_a365.py --probe-otel --out a365-eval-report.json

# 4. Download the executive HTML report (opens in Edge/Chrome, print-to-PDF ready)
download a365-eval-report.html
```

### Local workstation (macOS, Linux, Windows PowerShell/WSL)

Requires Python 3.10+ and [Azure CLI (`az`)](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli). Run `az login --tenant "<your-tenant-id>" --allow-no-subscriptions` before Step 2 above, then open `a365-eval-report.html` locally.

### Clean teardown (optional)

Remove the evaluation app registration and local certificate files at any time:

```bash
python3 bootstrap_app.py --delete
```

---

## Phase 2 (Optional): Deploy Non-Disruptive Starter Policies

After reviewing `a365-eval-report.html`, you can optionally grant write permissions to the same app and deploy starter governance policies in **Report-Only, Draft, or Disabled** mode so nothing disrupts production workloads:

- **Agent Conditional Access**: `AI-CA01-HighRisk`, `AI-CA02-MedHighRisk` (`Report-Only`)
- **Baseline Agent Lifecycle Workflows** (`Draft / Disabled` — requires **Microsoft Entra ID Governance**, runs on human user accounts rather than Agent 365 standalone):
  - **Sponsor Lifecycle Workflows**: `AI-LW01-SponsorLeaver`, `AI-LW02-SponsorMover` (Entra built-in sponsorship transfer and manager/cosponsor notification tasks)
  - **Owner Lifecycle Workflows**: `AI-LW03-OwnerLeaver` (7 days pre-departure manager handoff notice), `AI-LW04-OwnerMover` (department-change manager reconfirmation notice; Entra does not yet ship native automatic owner-transfer tasks, so manager handoff notifications establish the baseline expectation for technical ownership continuity. Pass `--owner-group-id <GROUP_OBJECT_ID>` or `A365_OWNER_GROUP_ID` to scope owner workflows to an actual agent-owners security group instead of `--pilot-department`)
- **JIT Agent Access Packages**: `AI-Agents` catalog with `AI-AP01-Std-90d` and `AI-AP02-JIT-24h` (`Approval required, unassigned`)
- **GSA MCP Firewall**: `AI-MCP01-Policy`, `AI-TLS01-MCP`, `AI-GSA01-MCP` (`Allow default, profile disabled`)

```bash
# 1. Add the 7 write roles to the existing app (keeps your existing certificate)
python3 bootstrap_app.py --with-write --reuse-existing --browser-consent

# 2. Deploy non-disruptive starter policies and generate a Before vs. After HTML delta report
python3 eval_a365.py --probe-otel --deploy-gaps --compare a365-eval-report.json --out a365-after.json
download a365-after.html

# 3. Optional: backfill missing owners/sponsors (dry-run by default; add --apply to write)
python3 bulk_assign_owners.py --target-user-id "<entra-user-object-id>"

# 4. Optional: cleanly remove all AI-* starter policies
python3 deploy_baseline_policies.py --delete
```

---

## Conditional Access What If

Run `python3 eval_a365.py --what-if-agent-id <agent-service-principal-object-id>` to simulate none, medium and high agent risk against discovered agent Conditional Access policies. Add `--what-if-resource-app-id <app-id>` to target another resource; Microsoft Graph is the default. This uses Microsoft Graph beta preview and needs `Policy.Read.All` (or `Policy.Read.ConditionalAccess`). It does not sign in, change policies, or prove live blocking. Actual report-only sign-in results remain separate. See [Microsoft's What If tool](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool).

## Defender published-agent controls

The report separately shows instruction coverage by platform and MCP-connected agents with known, explicitly empty, or unknown guardrail metadata. An absent field is not proof of an absent control; neither guardrails nor MCP counts prove a human approval gate. See [Microsoft risk indicators and recommendations](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-risk-indicators-recommendations) and [the best-practices and PoV coverage matrix](docs/best-practices.md).

## Day-1 Governance & Observability Workbook

Default Microsoft 365 Admin Center and Defender overview cards only summarize aggregate counts. Deploying the included sanitized Azure Monitor / Microsoft Sentinel Workbook (`workbooks/agent365-governance-workbook.json`) gives security analysts immediate Day-1 visibility across Entra ID, Global Secure Access, and all four official Agent 365 Defender hunting tables:

- **Governance Posture Summary & Inventory (`AgentsInfo`)**: total agents, platform sprawl, Entra Agent ID binding coverage, ownerless agents (`array_length(Owners) == 0`), and MCP server bindings.
- **Agent Configuration Hygiene (`AgentsInfo`)**: published agents missing `Instructions` (prompt-injection boundary exposure) and runtime `Endpoints` transport review (flags `http://` endpoints).
- **Per-Agent Runs, Tool Calls, and Inference (`CloudAppEvents`)**: timechart and per-agent breakdown of `InvokeAgent`, `InferenceCall`, `ExecuteToolBySDK`, `ExecuteToolByGateway`, and `ExecuteToolByMCPServer` spans (requires the Defender for Cloud Apps Microsoft 365 app connector).
- **Real-Time Protection & Threat Alerts (`BehaviorInfo`, `AlertInfo`)**: audited/blocked MCP tool calls and near-real-time AI agent threat alerts.

**One-click import:** Open Microsoft Sentinel -> **Workbooks -> + Add workbook -> Advanced Editor (`</>`) -> Gallery Template**, paste `workbooks/agent365-governance-workbook.json`, click **Apply**, and save.

---

## Permissions & Security Model

| Mode | Permissions | Notes |
|---|---|---|
| **Phase 1: Read-Only (default)** | 17 Microsoft Graph `*.Read.All` roles (see `permissions.json`) + `Agent365.Observability.OtelWrite` | Zero tenant writes. Missing permissions render as `NO PERMISSION` in the report, never as a false `GAP`. |
| **Optional (`UC-20` eDiscovery)** | **Compliance Administrator** directory role on the app's Service Principal | Only needed if you want `UC-20` eDiscovery cases checked; all other 19 domains run without it. |
| **Phase 2: Starter Policies (`--with-write`)** | 7 `.ReadWrite.All` / `Policy.ReadWrite.ConditionalAccess` roles | Only requested when you explicitly pass `--with-write`. |

---

## Scripts Included

| Script | Purpose |
|---|---|
| `bootstrap_app.py` | Creates the single-tenant cert-backed Entra app, attaches permissions from `permissions.json`, prints the consent URL, and writes `.env`. |
| `eval_a365.py` | Runs the 20-domain read-only evaluation (Graph, Defender KQL, Intune, GSA, OTel) and writes `.html`, `.md`, and `.json` reports grouped by pillar. |
| `report_html.py` | Renders the self-contained executive HTML report (supports `--compare before.json` deltas and print-to-PDF). |
| `deploy_baseline_policies.py` | Deploys (`--apply`) or removes (`--delete`) the non-disruptive `AI-*` starter policies. |
| `bulk_assign_owners.py` | Audits and optionally backfills ownerless/sponsorless agents and M365 group cosponsors (dry-run by default). |
| `otel_probe.py` | Standalone `UC-11` OpenTelemetry eligibility and span-routing (`flashpoint`, `sentinel`, `esp`) verifier. |
| `pov_controls.py` | Active sandbox verification with automatic cleanup (`UC-02` sponsor check, `UC-06` kill-switch, `UC-11`/`UC-16` tagged OTel trace). |
| `graph_auth.py` | Shared RS256 X.509 `client_assertion` token helper and Graph pagination/retry wrapper. |

Graph batches retry missing read responses only; missing mutation responses return an explicit error so a retry cannot duplicate a write. Transport errors and HTTP 503/504 for mutations are not replayed; ambiguous outcomes return `retry_safe: false`. Read back the target before retrying that mutation yourself. Explicit per-item HTTP 429 remains retryable.

---

## Troubleshooting

1. **Report shows `NO PERMISSION` on one or more domains**: A Graph role was not consented or is still propagating (wait 60 seconds and re-run `eval_a365.py`). The report prints the exact missing role and never marks a permission error as a `GAP`.
2. **`UC-20` (`ediscoveryCases`) returns `NO PERMISSION`**: Assign **Compliance Administrator** to the `Agent365-Eval-Kit` Enterprise Application (or skip during Phase 1; the other 19 domains still complete).
3. **`UC-11` (`otel_probe.py`) returns `enabled: false`**: Confirm Agent 365 is activated in M365 Admin Center and at least one Microsoft 365 E7 or Agent 365 user license is assigned.
4. **`UC-06` or `UC-14` returns `404`**: The tenant does not have Entra ID Governance licensing for Lifecycle Workflows or Entitlement Management.
5. **`az login` fails with "No subscriptions found"**: Pass `az login --allow-no-subscriptions`.

---

## Companion Guide

Full `UC-01` through `UC-20` engineering walkthrough and live proof examples:
https://thordraperjr.com/tech/proving-agent-365-use-cases-programmatically/
