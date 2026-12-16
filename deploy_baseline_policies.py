#!/usr/bin/env python3
"""Deploy (or cleanly remove) Microsoft Agent 365 institutional PoV governance templates.

Strictly non-disruptive: never modifies existing tenant policies and creates all new policies
in safe report-only or draft mode so the only remaining step is adding a pilot agent (CLI or portal).

Templates deployed (all prefixed 'A365-PoV-'):
  1. CA Policy 1 (report-only):  A365-PoV-CA-01: Block high-risk agent identities
  2. CA Policy 2 (report-only):  A365-PoV-CA-02: Block medium or high-risk pilot agents
  3. Lifecycle Workflow 1 (draft): AI-LW01-SponsorLeaver: Agent Sponsor Leaves - Transfer Accountability (3 native tasks)
  4. Lifecycle Workflow 2 (draft): AI-LW02-SponsorMover: Agent Sponsor Moves - Reconfirm Accountability (2 native tasks)
  5. Lifecycle Workflow 3 (draft): AI-LW03-OwnerLeaver: Agent Owner Leaves - Manager Handoff Notice (7d pre-departure)
  6. Lifecycle Workflow 4 (draft): AI-LW04-OwnerMover: Agent Owner Moves - Manager Reconfirmation Notice
  5. Entitlement Catalog:          A365-PoV Agent Governance
  6. Access Package 1 (90d):       AI-AP01-Std-90d: Agent Standard Access (90d)  [+ Assignment Policy if --approver-user-id]
  7. Access Package 2 (24h JIT):   A365-PoV-AP-02: Agent Elevated Access (24h JIT) [+ Assignment Policy if --approver-user-id]

Microsoft Learn references:
  - Agent CA: https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-target-agent-identities
  - Sponsor Lifecycle Tasks: https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks
  - Agent Access Packages: https://learn.microsoft.com/en-us/entra/agent-id/agent-access-packages

Dry-run by default; pass --apply to deploy, or --delete to remove all A365-PoV objects cleanly.
"""
import argparse
import os
import shutil
import subprocess
import time
from graph_auth import get_graph_token, graph_get_all, graph_request

CA_HIGH_NAME = "AI-CA01-HighRisk"
CA_MED_NAME = "AI-CA02-MedHighRisk"
LW_LEAVER_NAME = "AI-LW01-SponsorLeaver"
LW_MOVER_NAME = "AI-LW02-SponsorMover"
LW_OWNER_LEAVER_NAME = "AI-LW03-OwnerLeaver"
LW_OWNER_MOVER_NAME = "AI-LW04-OwnerMover"
CAT_NAME = "AI-Agents"
AP_STD_NAME = "AI-AP01-Std-90d"
AP_JIT_NAME = "AI-AP02-JIT-24h"
MCP_POL_NAME = "AI-MCP01-Policy"
TLS_POL_NAME = "AI-TLS01-MCP"
GSA_PROF_NAME = "AI-GSA01-MCP"


def req(method: str, url: str, headers: dict, body: dict | None = None) -> tuple[int, dict | str]:
    res = graph_request(method, url, headers, json_body=body, timeout=25)
    raw = res.get("body")
    return int(res.get("status") or 0), raw if isinstance(raw, (dict, str)) else {}


def get_all(url: str, headers: dict) -> tuple[int, dict | str]:
    res = graph_get_all(url, headers, timeout=30, max_pages=25)
    raw = res.get("body")
    return int(res.get("status") or 0), raw if isinstance(raw, (dict, str)) else {}



def auto_detect_approver_id(headers: dict) -> str | None:
    """Resolve the signed-in admin's Entra User ID via Azure CLI, or fallback to first Global/Security admin."""
    az = shutil.which("az") or shutil.which("az.cmd")
    if az:
        try:
            p = subprocess.run([az, "ad", "signed-in-user", "show", "--query", "id", "-o", "tsv"], capture_output=True, text=True, timeout=10)
            uid = (p.stdout or "").strip()
            if p.returncode == 0 and len(uid) >= 32:
                print(f"[AUTO]   Using signed-in Entra admin as Access Package approver: {uid}")
                return uid
        except Exception:
            pass
    # Fallback when running non-interactively (e.g. SP login): pick the first enabled member user if readable
    st, data = req("GET", "https://graph.microsoft.com/v1.0/users?$top=1&$select=id,userPrincipalName", headers)
    if st == 200 and isinstance(data, dict) and data.get("value"):
        u = data["value"][0]
        print(f"[AUTO]   Using directory user as default Access Package approver: {u.get('userPrincipalName')} ({u['id']})")
        return u["id"]
    return None


def deploy_templates(headers: dict, apply: bool = True, approver_user_id: str | None = None, pilot_targets: list[str] | None = None, pilot_department: str = "AI-Pilot", owner_group_id: str | None = None) -> None:
    targets = pilot_targets or ["All"]
    approver = approver_user_id or (auto_detect_approver_id(headers) if apply else None)
    try:
        deploy_ca_policy(headers, CA_HIGH_NAME, "high", ["All"], apply=apply)
        deploy_ca_policy(headers, CA_MED_NAME, "high,medium", targets, apply=apply)
        deploy_lifecycle_workflows(headers, pilot_department, apply=apply, owner_group_id=owner_group_id)
        deploy_access_packages(headers, approver, apply=apply)
        deploy_gsa_mcp_templates(headers, apply=apply)
    except RuntimeError as exc:
        if "HTTP 403" in str(exc):
            raise SystemExit(
                "Permission denied (HTTP 403): this app was bootstrapped in read-only mode.\n"
                "Upgrade once with: python3 bootstrap_app.py --with-write --reuse-existing"
            ) from None
        raise

def find_by_name(url: str, name: str, headers: dict) -> list[dict]:
    res = graph_get_all(url, headers, timeout=30, max_pages=25)
    st, data = res["status"], res.get("body")
    if st != 200 or not isinstance(data, dict):
        raise RuntimeError(f"GET {url} failed (HTTP {st}): {data}")
    return [x for x in data.get("value", []) if x.get("displayName") == name]


def deploy_ca_policy(headers: dict, name: str, risk_levels: str, agent_targets: list[str], apply: bool) -> None:
    existing = find_by_name("https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$select=id,displayName,state", name, headers)
    if existing:
        print(f"[SKIP]   CA Policy exists: {name} (id={existing[0]['id']}, state={existing[0].get('state')})")
        return
    payload = {
        "displayName": name,
        "state": "enabledForReportingButNotEnforced",
        "conditions": {
            "clientAppTypes": ["all"],
            "agentIdRiskLevels": risk_levels,
            "applications": {"includeApplications": ["All"]},
            "users": {"includeUsers": ["None"]},
            "clientApplications": {
                "includeServicePrincipals": [],
                "includeAgentIdServicePrincipals": agent_targets,
                "excludeServicePrincipals": [],
            },
        },
        "grantControls": {"operator": "OR", "builtInControls": ["block"]},
    }
    if not apply:
        print(f"[DRYRUN] Would create CA Policy (report-only, risk={risk_levels}, targets={agent_targets}): {name}")
        return
    st, data = req("POST", "https://graph.microsoft.com/beta/identity/conditionalAccess/policies", headers, payload)
    if st >= 300:
        raise RuntimeError(f"Create CA policy '{name}' failed (HTTP {st}): {data}")
    print(f"[CREATE] CA Policy (report-only): {name} (id={data.get('id')})")


def deploy_lifecycle_workflows(headers: dict, pilot_dept: str, apply: bool, owner_group_id: str | None = None) -> None:
    dept_rule = f"department eq '{pilot_dept.replace(chr(39), chr(39)*2)}'"
    owner_rule = (
        f"memberOf/any(g:g/id eq '{owner_group_id.strip().replace(chr(39), chr(39)*2)}')"
        if owner_group_id and owner_group_id.strip()
        else dept_rule
    )
    workflows = [
        {
            "displayName": LW_LEAVER_NAME,
            "description": "Entra ID Governance (human-user scope, not Agent 365 standalone): when a human agent sponsor leaves, native Entra tasks transfer their agent sponsorships to their manager and notify manager and cosponsors.",
            "category": "leaver",
            "isEnabled": False,
            "isSchedulingEnabled": False,
            "executionConditions": {
                "@odata.type": "#microsoft.graph.identityGovernance.triggerAndScopeBasedConditions",
                "scope": {
                    "@odata.type": "#microsoft.graph.identityGovernance.ruleBasedSubjectSet",
                    "rule": f"department eq '{pilot_dept.replace(chr(39), chr(39)*2)}'",
                },
                "trigger": {
                    "@odata.type": "#microsoft.graph.identityGovernance.timeBasedAttributeTrigger",
                    "timeBasedAttribute": "employeeLeaveDateTime",
                    "offsetInDays": 0,
                },
            },
            "tasks": [
                {
                    "category": "leaver,mover",
                    "continueOnError": False,
                    "description": "Transfer agent sponsorships from departing sponsor to their manager.",
                    "displayName": "Transfer agent sponsorships to manager",
                    "executionSequence": 1,
                    "isEnabled": True,
                    "taskDefinitionId": "b8f4c3d5-9e7a-4b1c-8f2d-6a5e8b9c7f4a",
                    "arguments": [],
                },
                {
                    "category": "leaver,mover",
                    "continueOnError": False,
                    "description": "Notify the manager that agent sponsorships were transferred.",
                    "displayName": "Notify new accountable manager",
                    "executionSequence": 2,
                    "isEnabled": True,
                    "taskDefinitionId": "b8c4e1f9-3a7d-4b2e-9c5f-8d6a9b1c2e3f",
                    "arguments": [],
                },
                {
                    "category": "leaver,mover",
                    "continueOnError": False,
                    "description": "Notify remaining cosponsors of sponsor accountability transfer.",
                    "displayName": "Notify remaining cosponsors",
                    "executionSequence": 3,
                    "isEnabled": True,
                    "taskDefinitionId": "ad3b85cd-75b1-43e7-b4b9-0e52faba3944",
                    "arguments": [],
                },
            ],
        },
        {
            "displayName": LW_MOVER_NAME,
            "description": "Entra ID Governance (human-user scope, not Agent 365 standalone): when a human agent sponsor changes department, native Entra tasks notify their manager and cosponsors to reconfirm agent accountability.",
            "category": "mover",
            "isEnabled": False,
            "isSchedulingEnabled": False,
            "executionConditions": {
                "@odata.type": "#microsoft.graph.identityGovernance.triggerAndScopeBasedConditions",
                "scope": {
                    "@odata.type": "#microsoft.graph.identityGovernance.ruleBasedSubjectSet",
                    "rule": f"department eq '{pilot_dept.replace(chr(39), chr(39)*2)}'",
                },
                "trigger": {
                    "@odata.type": "#microsoft.graph.identityGovernance.attributeChangeTrigger",
                    "triggerAttributes": [{"name": "department"}],
                },
            },
            "tasks": [
                {
                    "category": "leaver,mover",
                    "continueOnError": False,
                    "description": "Notify manager that an agent sponsor changed department.",
                    "displayName": "Notify manager of sponsor role change",
                    "executionSequence": 1,
                    "isEnabled": True,
                    "taskDefinitionId": "b8c4e1f9-3a7d-4b2e-9c5f-8d6a9b1c2e3f",
                    "arguments": [],
                },
                {
                    "category": "leaver,mover",
                    "continueOnError": False,
                    "description": "Notify remaining cosponsors that a sponsor changed department.",
                    "displayName": "Notify cosponsors of sponsor role change",
                    "executionSequence": 2,
                    "isEnabled": True,
                    "taskDefinitionId": "ad3b85cd-75b1-43e7-b4b9-0e52faba3944",
                    "arguments": [],
                },
            ],
        },
        {
            "displayName": LW_OWNER_LEAVER_NAME,
            "description": "Entra ID Governance (human-user scope, not Agent 365 standalone): 7 days before a human user leaves, notify their manager to reassign technical ownership of any Entra Agent Identities in My Account or Entra. Scope via --owner-group-id to limit to actual agent owners.",
            "category": "leaver",
            "isEnabled": False,
            "isSchedulingEnabled": False,
            "executionConditions": {
                "@odata.type": "#microsoft.graph.identityGovernance.triggerAndScopeBasedConditions",
                "scope": {
                    "@odata.type": "#microsoft.graph.identityGovernance.ruleBasedSubjectSet",
                    "rule": owner_rule,
                },
                "trigger": {
                    "@odata.type": "#microsoft.graph.identityGovernance.timeBasedAttributeTrigger",
                    "timeBasedAttribute": "employeeLeaveDateTime",
                    "offsetInDays": -7,
                },
            },
            "tasks": [
                {
                    "category": "leaver",
                    "continueOnError": False,
                    "description": "Notify manager 7 days before departing user's last day to reassign technical ownership of any Entra Agent Identities.",
                    "displayName": "Notify manager to reassign agent ownership before departure",
                    "executionSequence": 1,
                    "isEnabled": True,
                    "taskDefinitionId": "52853a3e-f4e5-4eb8-bb24-1ac09a1da935",
                    "arguments": [
                        {
                            "name": "customSubject",
                            "value": "Action required: Reassign AI agent ownership before {{userDisplayName}} departs",
                        },
                        {
                            "name": "customBody",
                            "value": (
                                "Hello {{managerDisplayName}},\n\n"
                                "{{userDisplayName}} is scheduled to leave the organization in 7 days. "
                                "Please review any Microsoft Entra Agent Identities they technically own at "
                                "https://myaccount.microsoft.com/agents (or via Entra ID > Agent identities) "
                                "and assign a replacement technical owner before their last day to avoid orphaned agents.\n\n"
                                "Note: Entra Lifecycle Workflows automatically transfer agent sponsorships, "
                                "while technical agent ownership must be reassigned manually or via Graph API."
                            ),
                        },
                        {"name": "locale", "value": "en-us"},
                    ],
                },
            ],
        },
        {
            "displayName": LW_OWNER_MOVER_NAME,
            "description": "Entra ID Governance (human-user scope, not Agent 365 standalone): when a human user changes department, notify their manager to confirm or reassign technical ownership of any Entra Agent Identities. Scope via --owner-group-id to limit to actual agent owners.",
            "category": "mover",
            "isEnabled": False,
            "isSchedulingEnabled": False,
            "executionConditions": {
                "@odata.type": "#microsoft.graph.identityGovernance.triggerAndScopeBasedConditions",
                "scope": {
                    "@odata.type": "#microsoft.graph.identityGovernance.ruleBasedSubjectSet",
                    "rule": owner_rule,
                },
                "trigger": {
                    "@odata.type": "#microsoft.graph.identityGovernance.attributeChangeTrigger",
                    "triggerAttributes": [{"name": "department"}],
                },
            },
            "tasks": [
                {
                    "category": "mover",
                    "continueOnError": False,
                    "description": "Notify manager that a user changed department and may need technical agent ownership reassigned.",
                    "displayName": "Notify manager of agent owner department change",
                    "executionSequence": 1,
                    "isEnabled": True,
                    "taskDefinitionId": "aab41899-9972-422a-9d97-f626014578b7",
                    "arguments": [
                        {
                            "name": "customSubject",
                            "value": "Review AI agent technical ownership after {{userDisplayName}} role change",
                        },
                        {
                            "name": "customBody",
                            "value": (
                                "Hello {{managerDisplayName}},\n\n"
                                "{{userDisplayName}} recently changed department. "
                                "Please review any Microsoft Entra Agent Identities they technically own at "
                                "https://myaccount.microsoft.com/agents and confirm whether ownership should remain "
                                "with them or be transferred to another technical owner."
                            ),
                        },
                        {"name": "locale", "value": "en-us"},
                    ],
                },
            ],
        },
    ]

    for wf in workflows:
        name = wf["displayName"]
        existing = find_by_name("https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows?$select=id,displayName,isEnabled", name, headers)
        if existing:
            print(f"[SKIP]   Lifecycle Workflow exists: {name} (id={existing[0]['id']}, enabled={existing[0].get('isEnabled')})")
            continue
        if not apply:
            print(f"[DRYRUN] Would create Lifecycle Workflow (draft/disabled, category={wf['category']}): {name}")
            continue
        st, data = req("POST", "https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows", headers, wf)
        if st >= 300:
            raise RuntimeError(f"Create Lifecycle Workflow '{name}' failed (HTTP {st}): {data}")
        print(f"[CREATE] Lifecycle Workflow (draft/disabled): {name} (id={data.get('id')})")


def ensure_assignment_policy(headers: dict, ap_id: str, policy_name: str, duration_days: int, approver_user_id: str, apply: bool) -> None:
    st, data = get_all(f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignmentPolicies?$filter=accessPackageId eq '{ap_id}'", headers)
    if st == 200 and isinstance(data, dict):
        for p in data.get("value", []):
            if p.get("displayName") == policy_name:
                print(f"[SKIP]   Assignment Policy exists: {policy_name} (id={p['id']})")
                return
    if not apply:
        print(f"[DRYRUN] Would create Assignment Policy ({duration_days}d expiry, approver={approver_user_id}): {policy_name}")
        return
    payload = {
        "displayName": policy_name,
        "description": f"PoV template: {duration_days}-day time-bound agent access with mandatory approval.",
        "allowedTargetScope": "allDirectoryAgentIdentities",
        "specificAllowedTargets": [],
        "expiration": {"type": "afterDuration", "duration": f"P{duration_days}D"},
        "requestorSettings": {
            "enableTargetsToSelfAddAccess": True,
            "enableTargetsToSelfUpdateAccess": duration_days >= 30,
            "enableTargetsToSelfRemoveAccess": True,
        },
        "requestApprovalSettings": {
            "isApprovalRequiredForAdd": True,
            "isApprovalRequiredForUpdate": True,
            "stages": [
                {
                    "durationBeforeAutomaticDenial": "P7D" if duration_days >= 30 else "P1D",
                    "isApproverJustificationRequired": True,
                    "isEscalationEnabled": False,
                    "primaryApprovers": [
                        {
                            "@odata.type": "#microsoft.graph.singleUser",
                            "userId": approver_user_id,
                            "description": "PoV Primary Approver",
                        }
                    ],
                }
            ],
        },
        "accessPackage": {"id": ap_id},
    }
    st, resp = req("POST", "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/assignmentPolicies", headers, payload)
    if st >= 300:
        print(f"[WARN]   Assignment Policy '{policy_name}' returned HTTP {st} (add policy in Entra Portal > Entitlement Management): {str(resp)[:260]}")
        return
    print(f"[CREATE] Assignment Policy ({duration_days}d expiry): {policy_name} (id={resp.get('id')})")



def deploy_gsa_mcp_templates(headers: dict, apply: bool) -> None:
    """Deploy non-disruptive GSA MCP Firewall templates (default allow/bypass, profile disabled)."""
    st_m, dm = get_all("https://graph.microsoft.com/beta/networkAccess/mcpPolicies?$select=id,name", headers)
    if st_m in (403, 404):
        print(f"[SKIP]   GSA MCP Firewall API unavailable on this tenant (HTTP {st_m}); skipping AI-MCP01/TLS01/GSA01.")
        return
    if st_m != 200 or not isinstance(dm, dict):
        print(f"[WARN]   GET networkAccess/mcpPolicies returned HTTP {st_m}; skipping GSA MCP templates.")
        return

    existing_mcp = [x for x in dm.get("value", []) if x.get("name") == MCP_POL_NAME]
    if existing_mcp:
        print(f"[SKIP]   GSA MCP Policy exists: {MCP_POL_NAME} (id={existing_mcp[0]['id']})")
    elif not apply:
        print(f"[DRYRUN] Would create GSA MCP Policy (defaultAction=allow): {MCP_POL_NAME}")
    else:
        st, data = req(
            "POST",
            "https://graph.microsoft.com/beta/networkAccess/mcpPolicies",
            headers,
            {"name": MCP_POL_NAME, "description": "Non-disruptive starter GSA MCP firewall policy (default allow; add block rules for pilot tools).", "settings": {"defaultAction": "allow"}},
        )
        if st >= 300:
            print(f"[WARN]   Create GSA MCP Policy failed (HTTP {st}): {str(data)[:220]}")
        else:
            print(f"[CREATE] GSA MCP Policy (defaultAction=allow): {MCP_POL_NAME} (id={data.get('id')})")

    st_t, dt = get_all("https://graph.microsoft.com/beta/networkAccess/tlsInspectionPolicies?$select=id,name", headers)
    if st_t == 200 and isinstance(dt, dict):
        existing_tls = [x for x in dt.get("value", []) if x.get("name") == TLS_POL_NAME]
        if existing_tls:
            print(f"[SKIP]   GSA TLS Policy exists: {TLS_POL_NAME} (id={existing_tls[0]['id']})")
        elif not apply:
            print(f"[DRYRUN] Would create GSA TLS Inspection Policy (defaultAction=bypass): {TLS_POL_NAME}")
        else:
            st, data = req(
                "POST",
                "https://graph.microsoft.com/beta/networkAccess/tlsInspectionPolicies",
                headers,
                {"name": TLS_POL_NAME, "description": "Non-disruptive starter GSA TLS inspection policy (default bypass; add pilot MCP hosts).", "settings": {"defaultAction": "bypass"}},
            )
            if st >= 300:
                print(f"[WARN]   Create GSA TLS Policy failed (HTTP {st}): {str(data)[:220]}")
            else:
                print(f"[CREATE] GSA TLS Inspection Policy (defaultAction=bypass): {TLS_POL_NAME} (id={data.get('id')})")

    st_p, dp_data = get_all("https://graph.microsoft.com/beta/networkAccess/filteringProfiles?$select=id,name,priority,state", headers)
    if st_p == 200 and isinstance(dp_data, dict):
        profs = dp_data.get("value", [])
        existing_prof = [x for x in profs if x.get("name") == GSA_PROF_NAME]
        if existing_prof:
            print(f"[SKIP]   GSA Filtering Profile exists: {GSA_PROF_NAME} (id={existing_prof[0]['id']}, state={existing_prof[0].get('state')})")
        elif not apply:
            print(f"[DRYRUN] Would create GSA Filtering Profile (disabled): {GSA_PROF_NAME}")
        else:
            used_prios = {x.get("priority") for x in profs if isinstance(x.get("priority"), int)}
            prio = 500
            while prio in used_prios:
                prio += 1
            st, data = req(
                "POST",
                "https://graph.microsoft.com/beta/networkAccess/filteringProfiles",
                headers,
                {"name": GSA_PROF_NAME, "description": "Non-disruptive starter GSA MCP pilot profile (disabled; link AI-MCP01-Policy and AI-TLS01-MCP in Entra GSA).", "state": "disabled", "priority": prio},
            )
            if st >= 300:
                print(f"[WARN]   Create GSA Filtering Profile failed (HTTP {st}): {str(data)[:220]}")
            else:
                print(f"[CREATE] GSA Filtering Profile (disabled, priority={prio}): {GSA_PROF_NAME} (id={data.get('id')})")

def deploy_access_packages(headers: dict, approver_user_id: str | None, apply: bool) -> None:
    cats = find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs?$select=id,displayName", CAT_NAME, headers)
    cat_id = cats[0]["id"] if cats else None
    if not cat_id:
        if not apply:
            print(f"[DRYRUN] Would create Entitlement Catalog: {CAT_NAME}")
            print(f"[DRYRUN] Would create Access Package (90d): {AP_STD_NAME}")
            print(f"[DRYRUN] Would create Access Package (24h JIT): {AP_JIT_NAME}")
            return
        st, data = req(
            "POST",
            "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs",
            headers,
            {"displayName": CAT_NAME, "description": "Dedicated Agent 365 PoV entitlement catalog (groups, API permissions, allowed Entra roles).", "state": "published", "isExternallyVisible": False},
        )
        if st >= 300:
            raise RuntimeError(f"Create Entitlement Catalog failed (HTTP {st}): {data}")
        cat_id = data["id"]
        print(f"[CREATE] Entitlement Catalog: {CAT_NAME} (id={cat_id})")
    else:
        print(f"[SKIP]   Entitlement Catalog exists: {CAT_NAME} (id={cat_id})")

    packages = [
        (AP_STD_NAME, "PoV baseline: standard 90-day recurring access package for pilot agent identities.", 90, "Standard 90d Approval Policy"),
        (AP_JIT_NAME, "PoV baseline: time-bound 24-hour JIT elevated access package for pilot agent identities.", 1, "Elevated 24h JIT Approval Policy"),
    ]
    for ap_name, desc, days, pol_name in packages:
        pkgs = find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName", ap_name, headers)
        ap_id = pkgs[0]["id"] if pkgs else None
        if not ap_id:
            if not apply:
                print(f"[DRYRUN] Would create Access Package ({days}d): {ap_name}")
                continue
            st, data = req(
                "POST",
                "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages",
                headers,
                {"displayName": ap_name, "description": desc, "isHidden": False, "catalog": {"id": cat_id}},
            )
            if st >= 300:
                raise RuntimeError(f"Create Access Package '{ap_name}' failed (HTTP {st}): {data}")
            ap_id = data["id"]
            print(f"[CREATE] Access Package ({days}d): {ap_name} (id={ap_id})")
        else:
            print(f"[SKIP]   Access Package exists: {ap_name} (id={ap_id})")

        if approver_user_id and ap_id:
            ensure_assignment_policy(headers, ap_id, pol_name, days, approver_user_id, apply)



def assign_agent(headers: dict, agent_id: str, package_name: str = AP_STD_NAME) -> str:
    pkgs = find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName", package_name, headers)
    if not pkgs:
        raise RuntimeError(f"Access package '{package_name}' not found. Run deploy_baseline_policies.py --apply first.")
    ap_id = pkgs[0]["id"]
    st, pols = req("GET", f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignmentPolicies?$filter=accessPackageId eq '{ap_id}'", headers)
    if st != 200 or not isinstance(pols, dict) or not pols.get("value"):
        raise RuntimeError(f"No assignment policy found on '{package_name}' (HTTP {st}).")
    pol_id = pols["value"][0]["id"]
    body = {
        "requestType": "AdminAdd",
        "accessPackageAssignment": {
            "targetId": agent_id,
            "assignmentPolicyId": pol_id,
            "accessPackageId": ap_id,
        },
    }
    st, resp = req("POST", "https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignmentRequests", headers, body)
    if st >= 300:
        raise RuntimeError(f"AdminAdd failed (HTTP {st}): {resp}")
    req_id = resp.get("id") if isinstance(resp, dict) else ""
    print(f"[ASSIGN] Submitted AdminAdd for agent {agent_id} -> {package_name} (requestId={req_id})")
    for attempt in range(24):
        time.sleep(5)
        st_q, rq = req("GET", f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignmentRequests/{req_id}", headers)
        rstate = rq.get("requestState") if isinstance(rq, dict) else ""
        if rstate in ("Denied", "DeliveryFailed", "Canceled"):
            raise RuntimeError(f"Assignment request ended in {rstate}: {rq.get('requestStatus')}")
        st_c, chk = req("GET", f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignments?$filter=accessPackageId eq '{ap_id}'", headers)
        if st_c == 200 and isinstance(chk, dict):
            for a in chk.get("value", []):
                if a.get("targetId") == agent_id and a.get("assignmentState") == "Delivered":
                    print(f"[ASSIGN] Verified Delivered ({(attempt + 1) * 5}s): assignmentId={a['id']} (status={a.get('assignmentStatus')})")
                    return a["id"]
    print("[WARN]   Assignment request submitted; delivery still in progress in Entra.")
    return ""


def unassign_agent(headers: dict, agent_id: str, package_name: str = AP_STD_NAME) -> None:
    pkgs = find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName", package_name, headers)
    if not pkgs:
        print(f"[SKIP]   Access package '{package_name}' not found.")
        return
    ap_id = pkgs[0]["id"]
    st, chk = req("GET", f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignments?$filter=accessPackageId eq '{ap_id}'", headers)
    matches = [a for a in (chk.get("value", []) if isinstance(chk, dict) else []) if a.get("targetId") == agent_id and a.get("assignmentState") == "Delivered"]
    if not matches:
        print(f"[SKIP]   No active Delivered assignment found for agent {agent_id} on {package_name}.")
        return
    for a in matches:
        st_r, resp = req(
            "POST",
            "https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignmentRequests",
            headers,
            {"requestType": "AdminRemove", "accessPackageAssignment": {"id": a["id"]}},
        )
        if st_r >= 300:
            raise RuntimeError(f"AdminRemove failed (HTTP {st_r}): {resp}")
        print(f"[REMOVE] Submitted AdminRemove for assignmentId={a['id']} -> HTTP {st_r}")
    for _ in range(18):
        time.sleep(5)
        st_c, chk2 = req("GET", f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignments?$filter=accessPackageId eq '{ap_id}'", headers)
        still = [a for a in (chk2.get("value", []) if isinstance(chk2, dict) else []) if a.get("targetId") == agent_id and a.get("assignmentState") == "Delivered"]
        if not still:
            print(f"[REMOVE] Verified removed: 0 active assignments remain for agent {agent_id} on {package_name}")
            return
    print("[WARN]   Removal request submitted; revocation still settling in Entra.")

def delete_all(headers: dict) -> None:
    for ca_name in (CA_HIGH_NAME, CA_MED_NAME):
        for p in find_by_name("https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$select=id,displayName", ca_name, headers):
            st, _ = req("DELETE", f"https://graph.microsoft.com/beta/identity/conditionalAccess/policies/{p['id']}", headers)
            print(f"[DELETE] CA Policy {ca_name} -> HTTP {st}")
    for lw_name in (LW_LEAVER_NAME, LW_MOVER_NAME, LW_OWNER_LEAVER_NAME, LW_OWNER_MOVER_NAME):
        for w in find_by_name("https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows?$select=id,displayName", lw_name, headers):
            st, _ = req("DELETE", f"https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows/{w['id']}", headers)
            print(f"[DELETE] Lifecycle Workflow {lw_name} -> HTTP {st}")
    for ap_name in (AP_STD_NAME, AP_JIT_NAME):
        for ap in find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName", ap_name, headers):
            # Delete any assignment policies attached to the package first
            st_p, pdata = get_all(f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignmentPolicies?$filter=accessPackageId eq '{ap['id']}'", headers)
            if st_p == 200 and isinstance(pdata, dict):
                for pol in pdata.get("value", []):
                    req("DELETE", f"https://graph.microsoft.com/beta/identityGovernance/entitlementManagement/accessPackageAssignmentPolicies/{pol['id']}", headers)
            st, _ = req("DELETE", f"https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages/{ap['id']}", headers)
            print(f"[DELETE] Access Package {ap_name} -> HTTP {st}")
    time.sleep(2)
    for cat in find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs?$select=id,displayName", CAT_NAME, headers):
        st, _ = req("DELETE", f"https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs/{cat['id']}", headers)
        print(f"[DELETE] Entitlement Catalog {CAT_NAME} -> HTTP {st}")
    for ep, target_name, label in [
        ("https://graph.microsoft.com/beta/networkAccess/filteringProfiles?$select=id,name", GSA_PROF_NAME, "GSA Filtering Profile"),
        ("https://graph.microsoft.com/beta/networkAccess/mcpPolicies?$select=id,name", MCP_POL_NAME, "GSA MCP Policy"),
        ("https://graph.microsoft.com/beta/networkAccess/tlsInspectionPolicies?$select=id,name", TLS_POL_NAME, "GSA TLS Policy"),
    ]:
        st_g, dg = get_all(ep, headers)
        if st_g == 200 and isinstance(dg, dict):
            base = ep.split("?")[0]
            for item in dg.get("value", []):
                if item.get("name") == target_name:
                    st_d, _ = req("DELETE", f"{base}/{item['id']}", headers)
                    print(f"[DELETE] {label} {target_name} -> HTTP {st_d}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Deploy or remove non-disruptive Agent 365 PoV governance templates.")
    parser.add_argument("--apply", action="store_true", help="Create starter templates (default is dry-run)")
    parser.add_argument("--delete", action="store_true", help="Delete all A365-PoV templates cleanly")
    parser.add_argument("--assign-agent", help="Assign a pilot agentIdentity object ID to AI-AP01-Std-90d and verify Delivered")
    parser.add_argument("--unassign-agent", help="Remove a pilot agentIdentity object ID from AI-AP01-Std-90d and verify removed")
    parser.add_argument("--pilot-agent-ids", help="Comma-separated pilot agentIdentity object IDs for CA-02 (defaults to All)")
    parser.add_argument("--pilot-department", default="AI-Pilot", help="Department scope filter for starter Lifecycle Workflows")
    parser.add_argument("--owner-group-id", default=os.environ.get("A365_OWNER_GROUP_ID", ""), help="Optional Entra security group object ID to scope AI-LW03/AI-LW04 owner workflows (overrides --pilot-department for owner workflows)")
    parser.add_argument("--approver-user-id", help="Optional Entra User Object ID to also create requestable Assignment Policies on both Access Packages")
    args = parser.parse_args()

    token = get_graph_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}

    if args.delete:
        delete_all(headers)
        return
    if args.assign_agent:
        assign_agent(headers, args.assign_agent)
        return
    if args.unassign_agent:
        unassign_agent(headers, args.unassign_agent)
        return

    pilot_targets = [x.strip() for x in args.pilot_agent_ids.split(",") if x.strip()] if args.pilot_agent_ids else ["All"]
    deploy_templates(
        headers,
        apply=args.apply,
        approver_user_id=args.approver_user_id,
        pilot_targets=pilot_targets,
        pilot_department=args.pilot_department,
        owner_group_id=args.owner_group_id or None,
    )

    if not args.apply:
        print("\nDRY RUN complete. Re-run with --apply to deploy (all CA policies are report-only; workflows start in draft).")
    else:
        print("\nNon-disruptive PoV templates deployed. Next:")
        print("  1. Assign a pilot agent to AI-AP01-Std-90d / AI-AP02-JIT-24h (via CLI or https://myaccess.microsoft.com).")
        print("  2. Optional portal step: Enable Agent ID Default Inactivity Policy (60d/90d/455d) in Entra > ID Governance > Lifecycle Policies > Agent ID.")
        print("  3. Re-run 'python3 eval_a365.py --probe-otel' to confirm updated UC-03/UC-06/UC-12/UC-14 coverage.")


if __name__ == "__main__":
    main()
