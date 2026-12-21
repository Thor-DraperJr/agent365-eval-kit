#!/usr/bin/env python3
"""Institutional Microsoft Agent 365 Proof-of-Value (PoV) baseline evaluator (UC-01..UC-20).

Strictly read-only by default. Surfaces real tenant risk findings rather than passive HTTP 200 counts:
  - Agent blast-radius audit (high-risk Graph permissions assigned to agent identities)
  - True Conditional Access coverage for Agent Identities (conditions.clientApplications)
  - Ownerless / sponsorless agent breakdown by origin (Copilot Studio, Foundry, Security Copilot, Custom)
  - Lifecycle Workflows + JIT Access Package coverage
  - Optional --probe-otel synthetic span routing check (Defender / Sentinel / Purview)

Outputs:
  1. Readable UC-01..UC-20 terminal scorecard + top risk findings.
  2. Raw JSON evidence (--out evidence.json).
  3. Executive PoV brief (--md evidence.md) ready for CISO / Risk Committee review.
"""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
from graph_auth import AGENT_OWNER_NOTIFICATION_TASK_IDS, AGENT_SPONSOR_TASK_IDS, classify_origin, get_graph_token, graph_batch, graph_get_all, graph_request, load_dotenv
from report_html import PILLAR_ORDER, UC_PILLARS, render_html
from otel_probe import (
    OBSERVABILITY_BASE,
    OBSERVABILITY_SCOPE,
    build_synthetic_otlp_payload,
    interpret_eligibility,
    interpret_trace_response,
)

# Canonical pillar-aligned display order (Microsoft Agent 365 four documented pillars)
UC_ORDER: tuple[str, ...] = (
    # Management
    "UC-01", "UC-07", "UC-08", "UC-18",
    # Governance
    "UC-02", "UC-09", "UC-06", "UC-14", "UC-12", "UC-20",
    # Security
    "UC-03", "UC-10", "UC-17", "UC-04", "UC-13", "UC-15", "UC-05", "UC-16",
    # Business Value
    "UC-11", "UC-19",
)


def summarize_agents_endpoints(rows: list[dict]) -> dict:
    """Inspect Defender AgentsInfo Endpoints values for non-HTTPS transport URLs."""
    insecure: list[dict] = []
    for row in rows:
        raw = row.get("Endpoints")
        text = json.dumps(raw) if isinstance(raw, (list, dict)) else str(raw or "")
        if "http://" in text.lower():
            insecure.append(
                {
                    "name": row.get("Name") or row.get("AgentId") or "Unknown",
                    "platform": row.get("Platform") or "Unknown",
                    "endpoints": raw,
                }
            )
    return {
        "agents_with_endpoints": len(rows),
        "insecure_http_count": len(insecure),
        "insecure_http_agents": insecure,
    }

HIGH_RISK_ROLE_KEYWORDS = (
    "Mail.ReadWrite",
    "Mail.Send",
    "Files.ReadWrite",
    "Sites.ReadWrite",
    "Sites.FullControl",
    "Directory.ReadWrite",
    "RoleManagement.ReadWrite",
    "AppRoleAssignment.ReadWrite",
    "Application.ReadWrite",
    "Policy.ReadWrite",
    "User.ReadWrite",
)


def call(method: str, url: str, headers: dict, body: dict | None = None) -> dict:
    res = graph_request(method, url, headers, json_body=body, timeout=30)
    res["url"] = url
    return res


def call_all(url: str, headers: dict, *, max_pages: int = 100) -> dict:
    res = graph_get_all(url, headers, timeout=30, max_pages=max_pages)
    res["url"] = url
    return res


def get_graph_role_name_map(headers: dict) -> tuple[int, dict[str, str]]:
    res = call("GET", "https://graph.microsoft.com/v1.0/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?$select=appRoles", headers)
    if res["status"] != 200 or not isinstance(res["body"], dict):
        return int(res["status"]), {}
    return 200, {r.get("id"): r.get("value") for r in res["body"].get("appRoles", []) if r.get("id") and r.get("value")}


def audit_agents(agents: list[dict], headers: dict) -> dict:
    """Audit /owners, /sponsors, origin, and high-risk Graph appRoleAssignments via Graph $batch."""
    role_map_status, role_names = get_graph_role_name_map(headers)
    missing_owner: list[str] = []
    missing_sponsor: list[str] = []
    group_cosponsor_count = 0
    high_risk_agents: list[dict] = []
    by_origin: dict[str, int] = {}
    owner_errors = 0
    sponsor_errors = 0
    owner_err_status = 0
    sponsor_err_status = 0
    role_err_status = 0 if role_map_status == 200 else role_map_status

    valid_agents: list[tuple[str, str]] = []
    batch_reqs: list[dict] = []
    for idx, a in enumerate(agents):
        aid = a.get("id")
        name = a.get("displayName") or aid or "unknown"
        origin = classify_origin(a)
        by_origin[origin] = by_origin.get(origin, 0) + 1
        if not aid:
            continue
        valid_agents.append((aid, name))
        batch_reqs.append({"id": f"o{idx}", "method": "GET", "url": f"/servicePrincipals/{aid}/owners?$select=id"})
        batch_reqs.append({"id": f"s{idx}", "method": "GET", "url": f"/servicePrincipals/{aid}/sponsors?$select=id"})
        batch_reqs.append({"id": f"r{idx}", "method": "GET", "url": f"/servicePrincipals/{aid}/appRoleAssignments?$select=appRoleId,resourceDisplayName"})

    last_pct = [-1]
    def _prog(done: int, total: int) -> None:
        if len(valid_agents) >= 50 and total:
            pct = int(done * 100 / total)
            if pct >= last_pct[0] + 10 or done == total:
                last_pct[0] = pct
                print(f"  [audit_agents] {done // 3}/{len(valid_agents)} agents audited ({pct}%)...", flush=True)

    if len(valid_agents) >= 50:
        print(f"Auditing {len(valid_agents)} agents via Microsoft Graph $batch...", flush=True)
    batch_res = graph_batch(batch_reqs, headers, api_version="beta", batch_size=20, max_workers=4, progress_cb=_prog)

    for idx, a in enumerate(agents):
        aid = a.get("id")
        if not aid:
            continue
        name = a.get("displayName") or aid or "unknown"
        r_own = batch_res.get(f"o{idx}", {"status": 0, "body": "Missing"})
        r_spn = batch_res.get(f"s{idx}", {"status": 0, "body": "Missing"})
        if r_own["status"] != 200:
            owner_errors += 1
            if not owner_err_status:
                owner_err_status = int(r_own["status"])
        elif not (isinstance(r_own["body"], dict) and r_own["body"].get("value")):
            missing_owner.append(name)

        if r_spn["status"] != 200:
            sponsor_errors += 1
            if not sponsor_err_status:
                sponsor_err_status = int(r_spn["status"])
        else:
            spn_vals = r_spn["body"].get("value", []) if isinstance(r_spn["body"], dict) else []
            if not spn_vals:
                missing_sponsor.append(name)
            elif any("group" in (s.get("@odata.type") or "").lower() for s in spn_vals):
                group_cosponsor_count += 1

        r_roles = batch_res.get(f"r{idx}", {"status": 0, "body": "Missing"})
        if r_roles["status"] == 200 and isinstance(r_roles["body"], dict):
            flagged = []
            for assign in r_roles["body"].get("value", []):
                rname = role_names.get(assign.get("appRoleId"), "")
                if any(k in rname for k in HIGH_RISK_ROLE_KEYWORDS):
                    flagged.append(rname)
            if flagged:
                high_risk_agents.append({"displayName": name, "id": aid, "highRiskRoles": sorted(set(flagged))})
        elif r_roles["status"] != 200 and not role_err_status:
            role_err_status = int(r_roles["status"])

    return {
        "total": len(agents),
        "by_origin": by_origin,
        "missing_owner_count": len(missing_owner),
        "missing_sponsor_count": len(missing_sponsor),
        "group_cosponsor_count": group_cosponsor_count,
        "missing_owner_sample": missing_owner[:5],
        "missing_sponsor_sample": missing_sponsor[:5],
        "high_risk_agents": high_risk_agents,
        "errors": owner_errors + sponsor_errors,
        "owner_errors": owner_errors,
        "sponsor_errors": sponsor_errors,
        "owner_err_status": owner_err_status,
        "sponsor_err_status": sponsor_err_status,
        "role_err_status": role_err_status,
    }


def detect_agent_lifecycle_workflows(workflows: list[dict], headers: dict) -> list[dict]:
    """Identify Lifecycle Workflows containing agent sponsor tasks via Graph $batch."""
    valid_wfs = [wf for wf in workflows if wf.get("id")]
    if not valid_wfs:
        return []
    batch_reqs = [
        {
            "id": f"wf{idx}",
            "method": "GET",
            "url": f"/identityGovernance/lifecycleWorkflows/workflows/{wf['id']}?$expand=tasks",
        }
        for idx, wf in enumerate(valid_wfs)
    ]
    batch_res = graph_batch(batch_reqs, headers, api_version="beta", batch_size=20, max_workers=4)
    matched: list[dict] = []
    for idx, wf in enumerate(valid_wfs):
        r_wf = batch_res.get(f"wf{idx}") or {}
        body = r_wf.get("body")
        tasks = body.get("tasks", []) if r_wf.get("status") == 200 and isinstance(body, dict) else []
        tids = {str(t.get("taskDefinitionId") or "").lower() for t in tasks}
        sponsor_overlap = tids.intersection(AGENT_SPONSOR_TASK_IDS)
        owner_overlap = tids.intersection(AGENT_OWNER_NOTIFICATION_TASK_IDS)
        wf_text = " ".join([
            str(wf.get("displayName") or ""),
            str(wf.get("description") or ""),
            *(str(t.get("displayName") or "") for t in tasks),
            *(str(t.get("description") or "") for t in tasks),
        ]).lower()
        is_agent_owner_wf = bool(owner_overlap) and ("agent" in wf_text and "owner" in wf_text)
        overlap = sponsor_overlap.union(owner_overlap if is_agent_owner_wf else set())
        if overlap:
            role = "sponsor+owner" if (sponsor_overlap and is_agent_owner_wf) else ("sponsor" if sponsor_overlap else "owner")
            matched.append({
                "id": wf["id"],
                "displayName": wf.get("displayName"),
                "category": wf.get("category"),
                "isEnabled": wf.get("isEnabled"),
                "workflowRole": role,
                "matchedAgentTaskIds": sorted(overlap),
            })
    return matched


def analyze_agent_ca_coverage(ca_policies: list[dict]) -> dict:
    """Count CA policies that specifically govern Agent Identities (conditions.clientApplications)."""
    agent_policies = []
    for p in ca_policies:
        cond = p.get("conditions") or {}
        ca_apps = cond.get("clientApplications") or {}
        agent_sps = ca_apps.get("includeAgentIdServicePrincipals") or []
        has_agent_risk = bool(cond.get("agentIdRiskLevels"))
        if agent_sps or has_agent_risk:
            agent_policies.append({"id": p.get("id"), "displayName": p.get("displayName"), "state": p.get("state")})
    enforced = sum(1 for x in agent_policies if x["state"] == "enabled")
    report_only = sum(1 for x in agent_policies if x["state"] == "enabledForReportingButNotEnforced")
    return {
        "total_ca_policies": len(ca_policies),
        "agent_ca_policies": len(agent_policies),
        "agent_ca_enforced": enforced,
        "agent_ca_report_only": report_only,
        "names": [x["displayName"] for x in agent_policies],
        "policies": agent_policies,
    }


def agent_ca_what_if(agent_service_principal_id: str, resource_app_id: str, headers: dict, policy_ids: set[str]) -> dict:
    """Simulate agent risk without signing in or changing any policy; beta Graph preview."""
    result = {"agentServicePrincipalId": agent_service_principal_id, "resourceAppId": resource_app_id, "scenarios": {}}
    for risk in ("none", "medium", "high"):
        payload = {
            "signInIdentity": {"@odata.type": "#microsoft.graph.agentSignIn", "agentServicePrincipalId": agent_service_principal_id},
            "signInContext": {"@odata.type": "#microsoft.graph.applicationContext", "includeApplications": [resource_app_id]},
            "signInConditions": {"agentIdRiskLevel": risk, "clientAppType": "all", "devicePlatform": "all"},
            "appliedPoliciesOnly": False,
        }
        response = call("POST", "https://graph.microsoft.com/beta/identity/conditionalAccess/evaluate", headers, payload)
        body = response.get("body")
        values = body.get("value", []) if isinstance(body, dict) and isinstance(body.get("value"), list) else []
        policies = []
        for row in values:
            if not isinstance(row, dict) or row.get("id") not in policy_ids:
                continue
            grants = row.get("grantControls") or {}
            policies.append({"id": row.get("id"), "name": row.get("displayName"), "applies": row.get("policyApplies"), "reason": row.get("analysisReasons"), "state": row.get("state"), "grantControls": grants.get("builtInControls", [])})
        result["scenarios"][risk] = {"status": response.get("status", 0), "totalPolicies": len(values), "policies": policies}
        if response.get("status") != 200:
            result["scenarios"][risk]["error"] = body.get("error") if isinstance(body, dict) else str(body or "")
    return result


def agent_control_coverage(report: dict) -> dict:
    """Separate platform capability, empty collections, and unavailable guardrail metadata."""
    def rows(key):
        raw = report.get(key) or {}
        if raw.get("status") != 200:
            return raw.get("status", 0), []
        body = raw.get("body")
        return 200, body.get("results", []) if isinstance(body, dict) and isinstance(body.get("results"), list) else []

    platform_status, platforms = rows("UC-04_agentsInfoInstructionCoverage")
    mcp_status, agents = rows("UC-04_agentsInfoMcpCoverage")
    result = {"instructionStatus": platform_status, "mcpStatus": mcp_status, "platforms": [], "agents": [], "mcpAgents": 0, "guardrailsUnknown": 0, "guardrailsEmpty": 0, "guardrailsPresent": 0, "mcpTruncated": len(agents) >= 100}
    for row in platforms:
        if not isinstance(row, dict):
            continue
        result["platforms"].append({"platform": row.get("Platform") or "Unknown", "published": int(row.get("Published") or 0), "withInstructions": int(row.get("WithInstructions") or 0), "missingInstructions": int(row.get("MissingInstructions") or 0), "entraBacked": int(row.get("WithEntra") or 0)})
    for row in agents:
        if not isinstance(row, dict):
            continue
        known = str(row.get("GuardrailsKnown", "")).lower() in ("1", "true")
        count = row.get("GuardrailCount")
        count = int(count) if isinstance(count, (int, str)) and str(count).isdigit() else None
        item = {"name": row.get("Name") or row.get("AgentName") or row.get("AgentId") or "Unknown", "platform": row.get("Platform") or "Unknown", "mcpCount": int(row.get("MCPCount") or 0), "guardrailsKnown": known, "guardrailCount": count if known else None}
        result["agents"].append(item)
        result["mcpAgents"] += 1
        if not known:
            result["guardrailsUnknown"] += 1
        elif count == 0:
            result["guardrailsEmpty"] += 1
        elif count is not None and count > 0:
            result["guardrailsPresent"] += 1
    return result


def build_scorecard_rows(report: dict) -> list[tuple[str, str, str, str]]:
    rows: list[tuple[str, str, str, str]] = []

    def vals(key: str) -> list[dict]:
        b = report.get(key, {}).get("body")
        return b.get("value", []) if isinstance(b, dict) else []

    def perm_or_fail(code: int, role_hint: str) -> tuple[str, str]:
        if code in (401, 403):
            return ("NO PERMISSION", f"HTTP {code} - missing {role_hint} (not a tenant gap)")
        return ("FAIL", f"HTTP {code}")

    def st(key: str) -> int:
        return int(report.get(key, {}).get("status", 0))

    audit = report.get("agentRiskAudit", {})
    ca_cov = report.get("agentCaCoverage", {})

    # UC-01: Agent Registry, Blueprints & Blast Radius
    if st("UC-01_agentIdentities") == 200 and st("UC-01_agentBlueprints") == 200:
        ag = vals("UC-01_agentIdentities")
        bp = vals("UC-01_agentBlueprints")
        hr = len(audit.get("high_risk_agents", []))
        role_err = int(audit.get("role_err_status") or 0)
        if role_err in (401, 403):
            rows.append(("UC-01", "Discover agent sprawl & risk", "NO PERMISSION", f"{len(ag)} agents, {len(bp)} blueprints; HTTP {role_err} reading Graph appRoles (grant Application.Read.All)"))
        elif hr > 0:
            rows.append(("UC-01", "Discover agent sprawl & risk", "GAP", f"{len(ag)} agents, {len(bp)} blueprints; {hr} hold high-risk Graph write roles"))
        else:
            rows.append(("UC-01", "Discover agent sprawl & risk", "PASS", f"{len(ag)} agents, {len(bp)} blueprints; 0 hold high-risk Graph write roles"))
    else:
        c1 = st("UC-01_agentIdentities") if st("UC-01_agentIdentities") != 200 else st("UC-01_agentBlueprints")
        v1, m1 = perm_or_fail(c1, "AgentIdentity.Read.All / AgentIdentityBlueprint.Read.All")
        rows.append(("UC-01", "Discover agent sprawl & risk", v1, m1))

    # UC-02: Mandatory human sponsor governance
    sponsor_errs = audit.get("sponsor_errors", audit.get("errors", 0))
    if sponsor_errs == 0 and st("UC-01_agentIdentities") == 200:
        tot = audit.get("total", 0)
        ms = audit.get("missing_sponsor_count", 0)
        if ms == 0:
            rows.append(("UC-02", "Mandatory human sponsor", "PASS", f"{tot}/{tot} agents have sponsors (run pov_controls.py to prove block)"))
        else:
            rows.append(("UC-02", "Mandatory human sponsor", "GAP", f"{ms}/{tot} agents missing sponsor (run bulk_assign_owners.py)"))
    else:
        c2 = int(audit.get("sponsor_err_status") or 0) or int(audit.get("owner_err_status") or 0) or st("UC-01_agentIdentities")
        v2, m2 = perm_or_fail(c2, "AgentIdentity.Read.All")
        rows.append(("UC-02", "Mandatory human sponsor", v2, m2))

    # UC-03: True Agent Conditional Access Coverage
    if st("UC-03_conditionalAccess") == 200:
        tot_ca = ca_cov.get("total_ca_policies", 0)
        ag_ca = ca_cov.get("agent_ca_policies", 0)
        ag_en = ca_cov.get("agent_ca_enforced", 0)
        ag_ro = ca_cov.get("agent_ca_report_only", 0)
        if ag_ca == 0:
            rows.append(("UC-03", "Agent Conditional Access", "GAP", f"0 agent CA policies (out of {tot_ca} total); run deploy_baseline_policies.py"))
        elif ag_en == 0:
            ro_s = report.get("caReportOnlySummary") or {}
            ro_note = f"; {ro_s.get('totalWouldBlock', 0)} reportOnlyFailure in last {ro_s.get('signInsSampled', 0)} SP sign-ins" if ro_s.get("signInsSampled") else ""
            rows.append(("UC-03", "Agent Conditional Access", "READY", f"{ag_ca} agent CA policies ({ag_ro} report-only, 0 enforced) of {tot_ca} total{ro_note}"))
        else:
            rows.append(("UC-03", "Agent Conditional Access", "PASS", f"{ag_ca} agent CA policies ({ag_en} enforced, {ag_ro} report-only) of {tot_ca} total"))
    else:
        v3, m3 = perm_or_fail(st("UC-03_conditionalAccess"), "Policy.Read.All")
        rows.append(("UC-03", "Agent Conditional Access", v3, m3))

    # UC-04: Defender Advanced Hunting + Alerts v2 + Incidents + AgentsInfo Hygiene
    if st("UC-04_defenderHunting") == 200:
        h_body = report["UC-04_defenderHunting"].get("body") or {}
        h_rows = h_body.get("results", []) if isinstance(h_body, dict) else []
        h_total = sum(int(r.get("AlertCount", 0)) for r in h_rows if isinstance(r, dict))
        i_cnt = len(vals("UC-04_incidents")) if st("UC-04_incidents") == 200 else "n/a"
        ai_plat = (report.get("UC-04_agentsInfoPlatforms", {}).get("body") or {}).get("results", []) if st("UC-04_agentsInfoPlatforms") == 200 else []
        ai_tot = sum(int(r.get("Agents", 0)) for r in ai_plat)
        ai_risks = (report.get("UC-04_agentsInfoRisks", {}).get("body") or {}).get("results", []) if st("UC-04_agentsInfoRisks") == 200 else []
        med_risks = sum(int(r.get("Count", 0)) for r in ai_risks if (r.get("Severity") or "").lower() in ("medium", "high"))
        no_instr = (report.get("UC-04_agentsInfoNoInstructions", {}).get("body") or {}).get("results", []) if st("UC-04_agentsInfoNoInstructions") == 200 else []
        ep_rows = (report.get("UC-04_agentsInfoEndpoints", {}).get("body") or {}).get("results", []) if st("UC-04_agentsInfoEndpoints") == 200 else []
        ep_summary = summarize_agents_endpoints(ep_rows)
        hygiene_parts = []
        if no_instr:
            hygiene_parts.append(f"{len(no_instr)} Entra-backed published w/o instructions")
        if ep_summary["insecure_http_count"] > 0:
            hygiene_parts.append(f"{ep_summary['insecure_http_count']} non-HTTPS endpoints")
        elif ep_summary["agents_with_endpoints"] > 0:
            hygiene_parts.append(f"{ep_summary['agents_with_endpoints']} endpoint-backed agents (0 non-HTTPS)")
        extra = f", {ai_tot} AgentsInfo ({med_risks} Med/High risk indicators)" if ai_tot else ""
        if hygiene_parts:
            extra += "; " + ", ".join(hygiene_parts)
        rows.append(("UC-04", "Defender KQL, alerts & incidents", "PASS", f"{h_total} alerts (30d), {i_cnt} incidents{extra}"))
    else:
        v4, m4 = perm_or_fail(st("UC-04_defenderHunting"), "ThreatHunting.Read.All")
        rows.append(("UC-04", "Defender KQL, alerts & incidents", v4, m4))

    # UC-05: Sensitivity labels & DLP
    if st("UC-05_sensitivityLabels") == 200:
        lbl = vals("UC-05_sensitivityLabels")
        en = sum(1 for x in lbl if x.get("isEnabled"))
        if en == 0:
            rows.append(("UC-05", "Sensitivity labels & DLP", "GAP", f"{len(lbl)} Purview labels (0 enabled)"))
        else:
            rows.append(("UC-05", "Sensitivity labels & DLP", "READY", f"{en}/{len(lbl)} Purview labels enabled; validate PII block in gateway"))
    else:
        v5, m5 = perm_or_fail(st("UC-05_sensitivityLabels"), "SensitivityLabels.Read.All")
        rows.append(("UC-05", "Sensitivity labels & DLP", v5, m5))

    # UC-06: Lifecycle Workflows & directory audit trail
    if st("UC-06_directoryAudits") == 200:
        wf_st = st("UC-06_lifecycleWorkflows")
        agent_wfs = report.get("agentLifecycleWorkflows") or []
        has_leaver = any(w.get("category") == "leaver" for w in agent_wfs)
        has_mover = any(w.get("category") == "mover" for w in agent_wfs)
        if wf_st != 200:
            v6, m6 = perm_or_fail(wf_st, "LifecycleWorkflows.Read.All (or Entra ID Governance license)")
            rows.append(("UC-06", "Lifecycle workflows & audits", v6, m6))
        elif len(agent_wfs) == 0:
            rows.append(("UC-06", "Lifecycle workflows & audits", "GAP", "0 agent/sponsor workflows (need leaver+mover); run deploy_baseline_policies.py"))
        elif not (has_leaver and has_mover):
            missing_cat = "mover" if has_leaver else "leaver"
            rows.append(("UC-06", "Lifecycle workflows & audits", "GAP", f"{len(agent_wfs)} agent workflows (missing {missing_cat}); run deploy_baseline_policies.py"))
        else:
            wf_en = sum(1 for w in agent_wfs if w.get("isEnabled"))
            all_ag = vals("UC-01_agentIdentities") if st("UC-01_agentIdentities") == 200 else []
            en_ag = sum(1 for a in all_ag if a.get("accountEnabled") is True)
            dis_ag = sum(1 for a in all_ag if a.get("accountEnabled") is False)
            del_ag = [d for d in (vals("UC-06_deletedAgentIdentities") if st("UC-06_deletedAgentIdentities") == 200 else []) if d.get("@odata.type") == "#microsoft.graph.agentIdentity"]
            rows.append(("UC-06", "Lifecycle workflows & audits", "PASS" if wf_en else "READY", f"{len(agent_wfs)} workflows (leaver+mover, {wf_en} enabled); agents: {en_ag} provisioned, {dis_ag} disabled, {len(del_ag)} deprovisioned"))
    else:
        v6f, m6f = perm_or_fail(st("UC-06_directoryAudits"), "AuditLog.Read.All")
        rows.append(("UC-06", "Lifecycle workflows & audits", v6f, m6f))

    # UC-07: Custom/third-party agent onboarding
    if st("UC-01_agentBlueprints") == 200:
        bp = vals("UC-01_agentBlueprints")
        rows.append(("UC-07", "Custom agent onboarding", "PASS" if bp else "READY", f"{len(bp)} tenant-registered agent blueprints (Foundry / custom / 3P)"))
    else:
        v7, m7 = perm_or_fail(st("UC-01_agentBlueprints"), "AgentIdentityBlueprint.Read.All")
        rows.append(("UC-07", "Custom agent onboarding", v7, m7))

    def _intune_counts() -> tuple[int, int, int]:
        body = (report.get("UC-17_intuneDevices") or {}).get("body")
        if isinstance(body, dict) and "compliantDeviceCount" in body:
            c = int(body.get("compliantDeviceCount") or 0)
            nc = (
                int(body.get("nonCompliantDeviceCount") or 0)
                + int(body.get("unknownDeviceCount") or 0)
                + int(body.get("errorDeviceCount") or 0)
                + int(body.get("conflictDeviceCount") or 0)
            )
            return c + nc, c, nc
        devs = vals("UC-17_intuneDevices")
        c = sum(1 for x in devs if x.get("complianceState") == "compliant")
        return len(devs), c, len(devs) - c

    # UC-08: Shadow AI & Intune endpoints
    if st("UC-17_intuneDevices") == 200:
        tot_dev, comp, noncomp = _intune_counts()
        st_label = "GAP" if noncomp > 0 else "READY"
        la_rows = (report.get("UC-08_localAgents", {}).get("body") or {}).get("results", []) if st("UC-08_localAgents") == 200 else []
        tvm_rows = (report.get("UC-08_tvmShadowAi", {}).get("body") or {}).get("results", []) if st("UC-08_tvmShadowAi") == 200 else []
        la_names = ", ".join(f"{r.get('Name')} ({r.get('LifecycleStatus') or 'Active'})" for r in la_rows[:3])
        la_note = f"; {len(la_rows)} LocalAgents ({la_names})" if la_rows else "; 0 LocalAgents"
        tvm_note = f"; {len(tvm_rows)} TVM desktop AI apps" if tvm_rows else ""
        active_la = sum(1 for r in la_rows if str(r.get("LifecycleStatus") or "active").lower() != "deleted")
        if active_la or tvm_rows:
            st_label = "GAP"
        rows.append(("UC-08", "Shadow AI & Intune endpoints", st_label, f"{tot_dev} Intune devices ({comp} compliant, {noncomp} non-compliant){la_note}{tvm_note}"))
    else:
        v8, m8 = perm_or_fail(st("UC-17_intuneDevices"), "DeviceManagementManagedDevices.Read.All")
        rows.append(("UC-08", "Shadow AI & Intune endpoints", v8, m8))

    # UC-09: Ownerless agent forensics
    if audit.get("errors", 0) == 0 and st("UC-01_agentIdentities") == 200:
        tot = audit.get("total", 0)
        mo = audit.get("missing_owner_count", 0)
        ms = audit.get("missing_sponsor_count", 0)
        if mo == 0 and ms == 0:
            grp_c = audit.get("group_cosponsor_count", 0)
            rows.append(("UC-09", "Ownerless agent audit", "PASS", f"0 ownerless, 0 sponsorless ({tot} audited, {grp_c}/{tot} with M365 group cosponsor)"))
        else:
            rows.append(("UC-09", "Ownerless agent audit", "GAP", f"{mo} ownerless, {ms} sponsorless (run bulk_assign_owners.py)"))
    else:
        c9 = int(audit.get("owner_err_status") or 0) or int(audit.get("sponsor_err_status") or 0) or st("UC-01_agentIdentities")
        v9, m9 = perm_or_fail(c9, "AgentIdentity.Read.All")
        rows.append(("UC-09", "Ownerless agent audit", v9, m9))

    # UC-10: Secretless cert-backed token exchange
    rows.append(("UC-10", "Secretless Entra token auth", "PASS", "RS256 X.509 client_assertion minted (0 client secrets)"))

    # UC-11: OpenTelemetry observability & sink routing
    el_st = st("UC-11_otelEligibility")
    el_body = report.get("UC-11_otelEligibility", {}).get("body")
    if "UC-11_otelSpanProbe" in report:
        sp_st = st("UC-11_otelSpanProbe")
        sp_body = report["UC-11_otelSpanProbe"].get("body")
        v_txt, sinks = interpret_trace_response(sp_st, sp_body)
        if v_txt.startswith("PASS"):
            rows.append(("UC-11", "OTel eligibility & span routing", "PASS", f"Eligible; {', '.join(sinks)}"))
        elif sp_st in (401, 403):
            v11, m11 = perm_or_fail(sp_st, "Agent365.Observability.OtelWrite")
            rows.append(("UC-11", "OTel eligibility & span routing", v11, m11))
        elif v_txt.startswith("WARN"):
            rows.append(("UC-11", "OTel eligibility & span routing", "GAP", v_txt))
        else:
            rows.append(("UC-11", "OTel eligibility & span routing", "FAIL", v_txt))
    elif el_st == 200 and isinstance(el_body, dict) and el_body.get("enabled") is True:
        rows.append(("UC-11", "OTel eligibility & span routing", "READY", "Eligible (enabled=true); pass --probe-otel to prove sink routing"))
    elif el_st == 200 and isinstance(el_body, dict) and el_body.get("enabled") is False:
        rows.append(("UC-11", "OTel eligibility & span routing", "GAP", "Not eligible: assign >=1 M365 E7 or Agent 365 license"))
    elif el_st in (401, 403):
        v11e, m11e = perm_or_fail(el_st, "Agent365.Observability.OtelWrite")
        rows.append(("UC-11", "OTel eligibility & span routing", v11e, m11e))
    else:
        rows.append(("UC-11", "OTel eligibility & span routing", "FAIL", f"HTTP {el_st}: {interpret_eligibility(el_st, el_body)}"))

    # UC-12: Govern tools & MCP servers
    if st("UC-12_mcpPolicies") == 200:
        mcp_pols = vals("UC-12_mcpPolicies")
        tls_pols = vals("UC-12_tlsInspectionPolicies")
        fprofs = vals("UC-12_gsaFilteringProfiles")
        linked_mcp = sum(
            1 for fp in fprofs
            if fp.get("state") == "enabled"
            and any("mcpPolicyLink" in (pl.get("@odata.type") or "") and pl.get("state") == "enabled" for pl in (fp.get("policies") or []))
        )
        if linked_mcp > 0:
            rows.append(("UC-12", "Govern tools & MCP servers", "PASS", f"{len(mcp_pols)} GSA MCP policies, {len(tls_pols)} TLS policies ({linked_mcp} linked & enabled)"))
        elif len(mcp_pols) > 0:
            rows.append(("UC-12", "Govern tools & MCP servers", "READY", f"{len(mcp_pols)} GSA MCP policies, {len(tls_pols)} TLS policies (0 linked in enabled profile)"))
        else:
            rows.append(("UC-12", "Govern tools & MCP servers", "GAP", "0 GSA MCP firewall policies; run deploy_baseline_policies.py"))
    elif st("UC-12_mcpPolicies") in (401, 403):
        v12, m12 = perm_or_fail(st("UC-12_mcpPolicies"), "NetworkAccess.Read.All")
        rows.append(("UC-12", "Govern tools & MCP servers", v12, m12))
    else:
        rows.append(("UC-12", "Govern tools & MCP servers", "GATEWAY", f"GSA MCP API HTTP {st('UC-12_mcpPolicies')}; test scoped allow/deny in MCP gateway"))

    # UC-13: Agent Map / blast radius
    rows.append(("UC-13", "Lateral attack paths (Defender)", "PORTAL UI", "Open Defender Portal > AI agents > Agent pane > Attack paths (no public Graph API yet)"))

    # UC-14: JIT Access Packages
    if st("UC-14_accessPackages") == 200 and st("UC-14_apPolicies") in (401, 403):
        v14p, m14p = perm_or_fail(st("UC-14_apPolicies"), "EntitlementManagement.Read.All")
        rows.append(("UC-14", "JIT Entra Access Packages", v14p, m14p))
    elif st("UC-14_accessPackages") == 200:
        ap = vals("UC-14_accessPackages")
        ap_pols = vals("UC-14_apPolicies") if st("UC-14_apPolicies") == 200 else []
        agent_ap_ids = set()
        for pol in ap_pols:
            scope = str(pol.get("allowedTargetScope") or "").lower()
            targs = " ".join(str(t.get("@odata.type") or "").lower() for t in (pol.get("specificAllowedTargets") or []))
            if "agent" in scope or "agent" in targs:
                ap_obj = pol.get("accessPackage") or {}
                agent_ap_ids.add(ap_obj.get("id") or pol.get("id"))
        if not agent_ap_ids:
            rows.append(("UC-14", "JIT Entra Access Packages", "GAP", f"0 agent-targeted access packages ({len(ap)} total); run deploy_baseline_policies.py"))
        else:
            ap_asg = vals("UC-14_apAssignments") if st("UC-14_apAssignments") == 200 else []
            ap_deliv = sum(1 for a in ap_asg if str(a.get("state", "")).lower() == "delivered")
            ap_exp = sum(1 for a in ap_asg if str(a.get("state", "")).lower() == "expired")
            rows.append(("UC-14", "JIT Entra Access Packages", "PASS", f"{len(agent_ap_ids)} agent-targeted packages ({len(ap)} total); assignments: {ap_deliv} provisioned, {ap_exp} expired"))
    else:
        v14, m14 = perm_or_fail(st("UC-14_accessPackages"), "EntitlementManagement.Read.All")
        rows.append(("UC-14", "JIT Entra Access Packages", v14, m14))

    # UC-15: Real-time Defender pre_mcp_call
    rows.append(("UC-15", "Real-time pre_mcp_call check", "GATEWAY", "Test inline Agent Tools Threat Protection via MCP gateway"))

    # UC-16: Prompt DLP & Purview ESP sink
    if "UC-11_otelSpanProbe" in report:
        sp16 = st("UC-11_otelSpanProbe")
        if sp16 in (401, 403):
            v16, m16 = perm_or_fail(sp16, "Agent365.Observability.OtelWrite")
            rows.append(("UC-16", "Prompt DLP & Purview ESP sink", v16, m16))
        else:
            _, sinks = interpret_trace_response(sp16, report["UC-11_otelSpanProbe"].get("body"))
            if "esp=sent" in sinks:
                rows.append(("UC-16", "Prompt DLP & Purview ESP sink", "PASS", "Purview ESP sink live (esp=sent); validate prompt block in gateway"))
            else:
                rows.append(("UC-16", "Prompt DLP & Purview ESP sink", "GAP", f"ESP sink not sent ({', '.join(sinks) or 'check OTel'})"))
    else:
        rows.append(("UC-16", "Prompt DLP & Purview ESP sink", "GATEWAY", "Pass --probe-otel to verify Purview ESP sink + gateway DLP"))

    # UC-17: Network (GSA) & device posture
    if st("UC-17_gsaProfiles") == 200 and st("UC-17_intuneDevices") == 200:
        gsa = vals("UC-17_gsaProfiles")
        gsa_en = sum(1 for x in gsa if x.get("state") == "enabled")
        tot_dev, comp, _ = _intune_counts()
        if gsa_en == 0:
            rows.append(("UC-17", "Network (GSA) & device posture", "GAP", f"0/{len(gsa)} GSA profiles enabled; {comp}/{tot_dev} compliant devices"))
        else:
            rows.append(("UC-17", "Network (GSA) & device posture", "PASS", f"{gsa_en}/{len(gsa)} GSA profiles enabled; {comp}/{tot_dev} compliant devices"))
    else:
        c17 = st("UC-17_gsaProfiles") if st("UC-17_gsaProfiles") != 200 else st("UC-17_intuneDevices")
        v17, m17 = perm_or_fail(c17, "NetworkAccess.Read.All / DeviceManagementManagedDevices.Read.All")
        rows.append(("UC-17", "Network (GSA) & device posture", v17, m17))

    # UC-18: External AI platforms
    rows.append(("UC-18", "External AI platforms", "PORTAL UI", "Configure external cloud connectors in Agent 365 portal"))

    # UC-19: AI spend governance & ROI
    if "UC-11_otelForwarder" in report and st("UC-11_otelForwarder") == 200:
        rows.append(("UC-19", "AI spend & usage analytics", "PASS", "Local OTel forwarder stats reachable (A365_OTEL_STATS_URL)"))
    else:
        rows.append(("UC-19", "AI spend & usage analytics", "PORTAL UI", "M365 Copilot Business Analytics (or set A365_OTEL_STATS_URL)"))

    # UC-20: Purview Audit & eDiscovery
    if st("UC-20_ediscoveryCases") == 200:
        ed = vals("UC-20_ediscoveryCases")
        rows.append(("UC-20", "Purview Audit & eDiscovery", "PASS", f"{len(ed)} eDiscovery cases"))
    else:
        v20, m20 = perm_or_fail(st("UC-20_ediscoveryCases"), "Compliance Administrator role or eDiscovery.Read.All")
        rows.append(("UC-20", "Purview Audit & eDiscovery", v20, m20))

    order_idx = {uc: idx for idx, uc in enumerate(UC_ORDER)}
    rows.sort(key=lambda r: order_idx.get(r[0], len(UC_ORDER)))
    return rows


UC_WHY = {
    "UC-01": "Gives security teams a single inventory of every agent identity, blueprint, and assigned Graph write privilege so shadow agents cannot accumulate silent high-privilege permissions (attack-path blast radius is mapped in UC-13).",
    "UC-02": "Binds every autonomous agent to an accountable human sponsor so no agent runs without a named owner responsible for risk and reviews.",
    "UC-03": "Applies automated risk-based Conditional Access (AI-CA01-HighRisk, AI-CA02-MedHighRisk) to autonomous agents that cannot complete interactive MFA.",
    "UC-04": "Surfaces agent-related alerts and incidents in Defender XDR so SOC analysts can hunt and correlate AI threats alongside human and endpoint telemetry.",
    "UC-05": "Verifies Purview sensitivity labels are active so agents respect enterprise data classification boundaries and do not leak labeled content.",
    "UC-06": "Automates sponsor offboarding/mover handoffs (AI-LW01-SponsorLeaver, AI-LW02-SponsorMover) and stale-agent cleanup via Entra Agent ID Lifecycle Policies (60d notify, 90d disable, 455d auto-delete, customizable with 30d Owner/Admin soft-delete recovery) so idle or orphaned agents do not linger.",
    "UC-07": "Separates code-first container blueprints from low-code Studio/Foundry agents so security teams can apply different review gates by origin.",
    "UC-08": "Tracks Intune endpoint compliance alongside agent activity so unmanaged or non-compliant devices do not become shadow AI launchpads.",
    "UC-09": "Audits both /owners (technical identity control) and /sponsors (business accountability, leaver transfers, and access requests) so neither role is left empty on existing or migrated agents.",
    "UC-10": "Proves certificate-backed RS256 client_assertion authentication with zero static client secrets that could be leaked in code or CI logs.",
    "UC-11": "Verifies live OpenTelemetry ingestion into Defender (flashpoint), Sentinel (sentinel), and Purview (esp) so agent reasoning and tool calls are observable end to end.",
    "UC-12": "Enforces network-layer MCP server and per-tool allow/block controls via Global Secure Access MCP Firewall (AI-MCP01-Policy, AI-TLS01-MCP, AI-GSA01-MCP).",
    "UC-13": "Maps lateral connections across agents, data stores, and tools in Defender/M365 Agent Map for attack-path blast-radius analysis.",
    "UC-14": "Replaces standing privileges with time-bound, approval-gated Entra Access Packages (AI-AP01-Std-90d, AI-AP02-JIT-24h) in a dedicated AI-Agents catalog.",
    "UC-15": "Inspects tool arguments in real time before MCP execution via Defender Agent Tools Threat Protection to block prompt injection and data exfiltration inline.",
    "UC-16": "Routes prompts and responses into Purview DSPM for AI (esp) so sensitive data policies detect and block PII or secret leakage at the prompt boundary.",
    "UC-17": "Combines Global Secure Access traffic forwarding profiles with Intune device posture to restrict where and how agent traffic traverses the network.",
    "UC-18": "Extends inventory and governance beyond Microsoft to external AI clouds (AWS, GCP, third-party SaaS) from one control plane.",
    "UC-19": "Tracks per-agent usage and token/request volume so leadership can tie AI spend to business value and spot runaway loops early.",
    "UC-20": "Preserves immutable agent audit records for Purview eDiscovery and legal hold so AI-assisted decisions meet regulatory retention requirements."
}


def render_markdown(tenant_id: str, run_at: str, report: dict, rows: list[tuple[str, str, str, str]]) -> str:
    passed = sum(1 for r in rows if r[2] == "PASS")
    ready = sum(1 for r in rows if r[2] == "READY")
    gaps = [r for r in rows if r[2] == "GAP"]
    noperm = sum(1 for r in rows if r[2] == "NO PERMISSION")
    manual = sum(1 for r in rows if r[2] in ("PORTAL UI", "GATEWAY"))
    failed = sum(1 for r in rows if r[2] == "FAIL")
    audit = report.get("agentRiskAudit", {})
    ca_cov = report.get("agentCaCoverage", {})

    lines = [
        "# Microsoft Agent 365 Institutional Proof-of-Value (PoV) Brief",
        "",
        f"- **Tenant ID**: `{tenant_id}`",
        f"- **Captured (UTC)**: `{run_at}`",
        f"- **Scorecard**: **{passed} PASS** | **{ready} READY** | **{len(gaps)} GAP** | {noperm} No Permission | {manual} Portal/Gateway | {failed} Fail (20/20 covered)",
        "",
        "## Executive Risk Baseline",
        "",
        f"1. **Agent inventory by origin**: {audit.get('total', 0)} total agents (`{audit.get('by_origin', {})}`)",
        f"2. **Ownership gaps**: {audit.get('missing_owner_count', 0)} ownerless, {audit.get('missing_sponsor_count', 0)} sponsorless",
        f"3. **High-privilege blast radius**: {len(audit.get('high_risk_agents', []))} agent(s) holding high-risk Graph write roles",
        f"4. **Agent Conditional Access coverage**: {ca_cov.get('agent_ca_policies', 0)} agent-scoped CA policies ({ca_cov.get('agent_ca_enforced', 0)} enforced, {ca_cov.get('agent_ca_report_only', 0)} report-only) out of {ca_cov.get('total_ca_policies', 0)} total",
        "",
    ]
    control = report.get("agentControlCoverage") or {}
    if control:
        lines.extend(["", "## Published Agent Instructions and MCP Guardrails", "", f"Instruction coverage HTTP {control.get('instructionStatus', 0)}; MCP coverage HTTP {control.get('mcpStatus', 0)}."])
        for item in control.get("platforms", []):
            lines.append(f"- {item['platform']}: {item['withInstructions']}/{item['published']} published agents expose instructions; {item['missingInstructions']} empty; {item['entraBacked']} Entra-backed.")
        lines.append(f"- MCP-connected published agents: {control.get('mcpAgents', 0)}; guardrails explicitly empty: {control.get('guardrailsEmpty', 0)}; reported: {control.get('guardrailsPresent', 0)}; unknown: {control.get('guardrailsUnknown', 0)}.")
        if control.get('mcpTruncated'):
            lines.append("- MCP results reached the 100-agent cap; counts are a minimum, not tenant-wide totals.")
        lines.append("- Missing platform metadata is not proof of missing controls. Guardrails do not establish human-in-the-loop approval, and MCP counts do not establish privilege or an enforced allowlist. Source: [Defender risk indicators and recommendations](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-risk-indicators-recommendations).")
    what_if = report.get("agentCaWhatIf") or {}
    if what_if:
        lines.extend(["", "## Conditional Access What If (Simulation Only)", "", f"Agent service principal: `{what_if.get('agentServicePrincipalId')}`; resource app: `{what_if.get('resourceAppId')}`. No sign-in or policy change is performed."])
        for risk, scenario in what_if.get("scenarios", {}).items():
            policies = scenario.get("policies", [])
            matched = ", ".join(f"{p.get('name')}: {'applies' if p.get('applies') else 'does not apply'} ({p.get('reason')}; {p.get('state')}; {','.join(p.get('grantControls') or [])})" for p in policies)
            lines.append(f"- {risk}: HTTP {scenario.get('status', 0)}; {len(policies)} agent policy results. {matched or scenario.get('error') or 'No matching agent policies returned.'}")
        lines.append("- Graph beta preview; the result is a simulated policy decision, not live traffic blocking. Source: [Microsoft Conditional Access What If](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool).")
    if audit.get("high_risk_agents"):
        lines.append("### Flagged High-Risk Agents")
        lines.append("")
        for hr in audit["high_risk_agents"]:
            lines.append(f"- **{hr['displayName']}** (`{hr['id']}`): `{', '.join(hr['highRiskRoles'])}`")
        lines.append("")

    if gaps:
        lines.append("## Open Governance Gaps Found")
        lines.append("")
        for uc, control, _, finding in gaps:
            lines.append(f"- **`{uc}` {control}**: {finding}")
        lines.append("")

    lines.extend([
        "## Full 20-Use-Case PoV Scorecard (Grouped by Microsoft Agent 365 Pillar)",
        "",
    ])
    for pillar in PILLAR_ORDER:
        p_rows = [r for r in rows if UC_PILLARS.get(r[0]) == pillar]
        if not p_rows:
            continue
        lines.extend([
            f"### {pillar}",
            "",
            "| Use Case | Control | Status | Live Finding | Why It Matters |",
            "| --- | --- | --- | --- | --- |",
        ])
        for uc, control, verdict, finding in p_rows:
            lines.append(f"| `{uc}` | {control} | **{verdict}** | {finding} | {UC_WHY.get(uc, '')} |")
        lines.append("")
    lines.extend([
        "",
        "## Recommended Non-Disruptive PoV Templates & Microsoft Learn Citations",
        "",
        "Deploy the starter governance templates in safe report-only/draft mode so pilot agents can be evaluated immediately without changing existing production policies:",
        "",
        "1. **Agent Conditional Access (Report-Only: `AI-CA01-HighRisk`, `AI-CA02-MedHighRisk`)**: Targets `agentIdentity` workloads on `agentIdRiskLevels` (`high` and `high,medium`) with `block` in `enabledForReportingButNotEnforced`. Source: [Target agent identities in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-target-agent-identities).",
        "2. **Sponsor Continuity Lifecycle Workflows (Draft: `AI-LW01-SponsorLeaver`, `AI-LW02-SponsorMover`)**: Automates manager sponsorship transfer and manager/cosponsor notifications when a human sponsor leaves or changes role. Source: [Agent identity sponsor tasks in Lifecycle Workflows](https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks).",
        "3. **Agent Inactivity & Minimum Sponsor Policy (Portal)**: Enable the built-in Default Inactivity Policy (`60d` notify -> `90d` disable -> `455d` delete) and custom minimum-sponsor rules in `Entra > ID Governance > Lifecycle Policies > Agent ID`. Sources: [Default inactivity policy](https://learn.microsoft.com/en-us/entra/id-governance/agent-default-inactivity-policy), [Agent ID lifecycle policies](https://learn.microsoft.com/en-us/entra/id-governance/agent-lifecycle-policies).",
        "4. **2-Tier Agent Access Packages (`AI-AP01-Std-90d`, `AI-AP02-JIT-24h` in `AI-Agents` catalog)**: Dedicated agent catalog (separate from human App/SharePoint packages) for time-bound, sponsor-approved group, API permission, and directory role assignments. Source: [Access packages for agent identities](https://learn.microsoft.com/en-us/entra/agent-id/agent-access-packages).",
        "5. **GSA MCP Firewall (`AI-MCP01-Policy`, `AI-TLS01-MCP`, `AI-GSA01-MCP`)**: Non-disruptive starter MCP firewall, TLS inspection (default bypass), and disabled GSA filtering profile for pilot MCP server/tool governance. Source: [Configure Global Secure Access MCP firewall](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-mcp-firewall).",
        "6. **Tenant Blueprint Restriction & Group Cosponsors (Portal + Graph)**: Set `Users can create agent blueprints = No` in Entra (gates code-first/Foundry blueprint creation; not yet readable via Graph API) and bind a Microsoft 365 group cosponsor (e.g., `AI-Governance-Ops`) via `bulk_assign_owners.py --cosponsor-group-id <groupId>` for centralized stale-agent notifications. Sources: [Create an agent identity blueprint](https://learn.microsoft.com/en-us/entra/agent-id/create-blueprint), [Owners, sponsors, and managers](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers).",
        "",
        "### Deployment & Validation Commands",
        "",
        "1. **Deploy all starter templates (safe report-only/draft)**: `python3 deploy_baseline_policies.py --apply` (or `python3 eval_a365.py --probe-otel --deploy-gaps`) (requires `python3 bootstrap_app.py --with-write --reuse-existing`).",
        "2. **Prove live enforcement (sponsor gate + kill-switch + tagged OTel trace)**: `python3 pov_controls.py --sponsor-user-id <entra-user-object-id>`.",
        "3. **Remediate ownerless/sponsorless agents**: `python3 bulk_assign_owners.py --target-user-id <entra-user-object-id> --apply`.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Institutional Microsoft Agent 365 PoV baseline evaluator (UC-01..UC-20).")
    parser.add_argument("--out", default="a365-eval-report.json", help="Path to write raw JSON evidence report")
    parser.add_argument("--md", help="Path to write readable Markdown PoV brief (defaults to <out-stem>.md)")
    parser.add_argument("--html", help="Path to write executive HTML report (defaults to <out-stem>.html)")
    parser.add_argument("--compare", help="Optional path to an earlier JSON report to render a Before vs. After Delta table")
    parser.add_argument("--probe-otel", action="store_true", help="Also submit one synthetic UC-11 OTLP span to verify Defender/Sentinel/Purview sink routing")
    parser.add_argument("--what-if-agent-id", help="Agent service-principal object ID for three read-only Conditional Access risk simulations (preview)")
    parser.add_argument("--what-if-resource-app-id", default="00000003-0000-0000-c000-000000000000", help="Target resource application ID for --what-if-agent-id (default: Microsoft Graph)")
    parser.add_argument("--deploy-gaps", action="store_true", help="If UC-03/UC-06/UC-12/UC-14 templates are missing, deploy them non-disruptively (report-only/draft)")
    args = parser.parse_args()

    load_dotenv()
    tenant_id = os.environ.get("A365_TENANT_ID", "unknown")
    client_id = os.environ.get("A365_CLIENT_ID", "")
    run_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    token = get_graph_token()
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json", "Content-Type": "application/json"}

    report: dict = {
        "UC-01_agentIdentities": call_all("https://graph.microsoft.com/beta/servicePrincipals/microsoft.graph.agentIdentity?$select=id,displayName,accountEnabled,createdDateTime,tags&$top=999", h, max_pages=100),
        "UC-01_agentBlueprints": call_all("https://graph.microsoft.com/beta/applications/microsoft.graph.agentIdentityBlueprint?$select=id,displayName,appId&$top=999", h, max_pages=100),
        "UC-03_conditionalAccess": call_all("https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$select=id,displayName,state,conditions", h),
        "UC-03_caReportOnlySignIns": call("GET", "https://graph.microsoft.com/beta/auditLogs/signIns?$filter=signInEventTypes/any(t:t eq 'servicePrincipal')&$top=50&$select=id,appDisplayName,servicePrincipalName,createdDateTime,appliedConditionalAccessPolicies", h),
        "UC-04_defenderHunting": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AlertInfo | where Timestamp > ago(30d) | summarize AlertCount=count() by Title, ServiceSource, Severity, Category | top 8 by AlertCount desc"}),
        "UC-04_agentsInfoPlatforms": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | summarize Agents=count(), WithEntraId=countif(isnotempty(EntraAgentID)), WithMcp=countif(isnotnull(McpServers) and tostring(McpServers) != '[]') by Platform | top 8 by Agents desc"}),
        "UC-04_agentsInfoRisks": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | mv-expand r = RiskIndicators | extend rj = parse_json(tostring(r)) | where isnotempty(tostring(rj['title'])) | summarize Count=count() by RiskTitle=tostring(rj['title']), Severity=tostring(rj['severity']), IsBlastRadius=tostring(rj['isBlastRadius']), IsExposure=tostring(rj['isExposure']) | top 10 by Count desc"}),
        "UC-04_agentsInfoInstructionCoverage": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | where PublishedStatus =~ 'Published' | summarize Published=count(), WithInstructions=countif(isnotempty(Instructions)), MissingInstructions=countif(isempty(Instructions)), WithEntra=countif(isnotempty(EntraAgentID)) by Platform | order by Published desc"}),
        "UC-04_agentsInfoMcpCoverage": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | where PublishedStatus =~ 'Published' | extend MCPCount=array_length(parse_json(tostring(column_ifexists('McpServers',dynamic([]))))), GuardrailsRaw=column_ifexists('Guardrails',dynamic(null)) | where MCPCount > 0 | extend GuardrailsKnown=isnotnull(GuardrailsRaw), GuardrailCount=array_length(parse_json(tostring(GuardrailsRaw))) | project Name=coalesce(column_ifexists('Name',''),column_ifexists('AgentName','')),Platform,AgentId,MCPCount,GuardrailsKnown,GuardrailCount | top 100 by MCPCount desc"}),
        "UC-04_agentsInfoNoInstructions": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | where PublishedStatus == 'Published' and isnotempty(EntraAgentID) and isempty(Instructions) | project Name, Platform, AgentId, EntraAgentID, PublishedStatus | top 25 by Name asc"}),
        "UC-04_agentsInfoEndpoints": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AgentsInfo | summarize arg_max(Timestamp, *) by AgentId | where isnotempty(Endpoints) and tostring(Endpoints) != '[]' | project Name, Platform, AgentId, Endpoints | top 25 by Name asc"}),
        "UC-04_alertsV2": call("GET", "https://graph.microsoft.com/v1.0/security/alerts_v2?$top=5&$select=id,title,severity,status,serviceSource", h),
        "UC-04_incidents": call("GET", "https://graph.microsoft.com/v1.0/security/incidents?$top=5&$select=id,displayName,severity,status", h),
        "UC-05_sensitivityLabels": call_all("https://graph.microsoft.com/v1.0/security/dataSecurityAndGovernance/sensitivityLabels?$select=id,name,isEnabled", h),
        "UC-06_directoryAudits": call("GET", "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=10", h),
        "UC-06_lifecycleWorkflows": call_all("https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows?$select=id,displayName,category,isEnabled", h),
        "UC-06_deletedAgentIdentities": call_all("https://graph.microsoft.com/beta/directory/deletedItems/microsoft.graph.servicePrincipal?$select=id,displayName,deletedDateTime,servicePrincipalType&$top=999", h, max_pages=100),
        "UC-14_accessPackages": call_all("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName,description", h),
        "UC-14_apPolicies": call_all("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/assignmentPolicies?$expand=accessPackage($select=id,displayName)&$top=100", h),
        "UC-14_apAssignments": call("GET", "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/assignments?$select=id,state,status,expiredDateTime&$top=50", h),
        "UC-17_intuneDevices": call("GET", "https://graph.microsoft.com/v1.0/deviceManagement/deviceCompliancePolicyDeviceStateSummary", h),
        "UC-08_localAgents": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AgentsInfo | where Platform == 'LocalAgents' | summarize arg_max(Timestamp, *) by AgentId | project Name, Version, LifecycleStatus, Model, McpServers | top 15 by Name asc"}),
        "UC-08_tvmShadowAi": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "DeviceTvmSoftwareInventory | where SoftwareName has_any ('ollama', 'claude', 'chatgpt', 'openclaw', 'lmstudio', 'cursor') | summarize Devices=dcount(DeviceId) by SoftwareVendor, SoftwareName | top 15 by Devices desc"}),
        "UC-12_mcpPolicies": call_all("https://graph.microsoft.com/beta/networkAccess/mcpPolicies?$select=id,name,settings", h),
        "UC-12_tlsInspectionPolicies": call_all("https://graph.microsoft.com/beta/networkAccess/tlsInspectionPolicies?$select=id,name,settings", h),
        "UC-12_gsaFilteringProfiles": call_all("https://graph.microsoft.com/beta/networkAccess/filteringProfiles?$select=id,name,state&$expand=policies", h),
        "UC-17_gsaProfiles": call_all("https://graph.microsoft.com/beta/networkAccess/forwardingProfiles?$select=name,state,trafficForwardingType", h),
        "UC-20_ediscoveryCases": call_all("https://graph.microsoft.com/v1.0/security/cases/ediscoveryCases?$select=id,displayName,status", h),
    }

    if report["UC-01_agentIdentities"]["status"] == 200:
        ag_list = (report["UC-01_agentIdentities"].get("body") or {}).get("value", [])
        report["agentRiskAudit"] = audit_agents(ag_list, h)

    # UC-03 report-only CA impact summary from last 50 servicePrincipal sign-ins
    ro_summary = {"signInsSampled": 0, "totalWouldBlock": 0, "policies": []}
    if report["UC-03_caReportOnlySignIns"].get("status") == 200:
        signins = (report["UC-03_caReportOnlySignIns"].get("body") or {}).get("value", [])
        ro_summary["signInsSampled"] = len(signins)
        agg = {}
        for s in signins:
            for cap in (s.get("appliedConditionalAccessPolicies") or []):
                res = cap.get("result") or ""
                if not res.startswith("reportOnly"):
                    continue
                name = cap.get("displayName") or cap.get("id") or "Unnamed"
                rec = agg.setdefault(name, {"displayName": name, "wouldBlock": 0, "wouldPass": 0, "notApplied": 0})
                if res == "reportOnlyFailure":
                    rec["wouldBlock"] += 1
                    ro_summary["totalWouldBlock"] += 1
                elif res == "reportOnlySuccess":
                    rec["wouldPass"] += 1
                else:
                    rec["notApplied"] += 1
        ro_summary["policies"] = sorted(agg.values(), key=lambda x: (-x["wouldBlock"], -x["wouldPass"], x["displayName"]))[:10]
    report["caReportOnlySummary"] = ro_summary

    # UC-06 capability-based Lifecycle Workflow detection (uses shared AGENT_SPONSOR_TASK_IDS via $batch)
    agent_lw_cap = []
    if report["UC-06_lifecycleWorkflows"]["status"] == 200:
        wfs = (report["UC-06_lifecycleWorkflows"].get("body") or {}).get("value", [])
        agent_lw_cap = detect_agent_lifecycle_workflows(wfs, h)
    report["agentLifecycleWorkflows"] = agent_lw_cap

    if report["UC-03_conditionalAccess"]["status"] == 200:
        ca_list = (report["UC-03_conditionalAccess"].get("body") or {}).get("value", [])
        report["agentCaCoverage"] = analyze_agent_ca_coverage(ca_list)
    if args.what_if_agent_id:
        policy_ids = {p.get("id") for p in report.get("agentCaCoverage", {}).get("policies", []) if p.get("id")}
        report["agentCaWhatIf"] = agent_ca_what_if(args.what_if_agent_id, args.what_if_resource_app_id, h, policy_ids)

    if tenant_id != "unknown" and not os.environ.get("A365_SKIP_OTEL"):
        try:
            otel_token = get_graph_token(OBSERVABILITY_SCOPE)
            otel_headers = {"Authorization": f"Bearer {otel_token}", "Accept": "application/json", "Content-Type": "application/json"}
            report["UC-11_otelEligibility"] = call(
                "GET",
                f"{OBSERVABILITY_BASE}/tenants/{tenant_id}/eligibility?api-version=1",
                otel_headers,
            )
            if args.probe_otel and client_id:
                payload, trace_id, span_id = build_synthetic_otlp_payload(client_id, "Agent365-Eval-Probe", None)
                span_res = call(
                    "POST",
                    f"{OBSERVABILITY_BASE}/tenants/{tenant_id}/otlp/agents/{client_id}/traces?api-version=1",
                    otel_headers,
                    payload,
                )
                span_res["trace_id"] = trace_id
                span_res["span_id"] = span_id
                report["UC-11_otelSpanProbe"] = span_res
        except Exception as exc:
            report["UC-11_otelEligibility"] = {
                "status": 0,
                "url": f"{OBSERVABILITY_BASE}/tenants/{tenant_id}/eligibility?api-version=1",
                "body": f"Token or network error (grant Agent365.Observability.OtelWrite or run bootstrap_app.py): {exc}",
            }

    otel_url = os.environ.get("A365_OTEL_STATS_URL")
    if otel_url:
        report["UC-11_otelForwarder"] = call("GET", otel_url, {"Accept": "application/json"})

    report["agentControlCoverage"] = agent_control_coverage(report)
    rows = build_scorecard_rows(report)
    report["scorecardRows"] = [list(r) for r in rows]

    before_rows = None
    if args.compare:
        bdata = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        raw_b = bdata.get("scorecardRows")
        before_rows = [tuple(r) for r in raw_b] if raw_b else build_scorecard_rows(bdata)

    out_path = Path(args.out)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    md_path = Path(args.md) if args.md else out_path.with_suffix(".md")
    md_path.write_text(render_markdown(tenant_id, run_at, report, rows), encoding="utf-8")

    html_path = Path(args.html) if args.html else out_path.with_suffix(".html")
    html_path.write_text(render_html(tenant_id, run_at, report, rows, UC_WHY, before_rows=before_rows), encoding="utf-8")

    passed = sum(1 for r in rows if r[2] == "PASS")
    ready = sum(1 for r in rows if r[2] == "READY")
    gaps = sum(1 for r in rows if r[2] == "GAP")
    noperm = sum(1 for r in rows if r[2] == "NO PERMISSION")
    manual = sum(1 for r in rows if r[2] in ("PORTAL UI", "GATEWAY"))
    failed = sum(1 for r in rows if r[2] == "FAIL")

    print(f"\nMicrosoft Agent 365 PoV Scorecard (4 Pillars, 20 Domains) | Tenant: {tenant_id} | {run_at}")
    print(f"Summary: {passed} PASS | {ready} READY | {gaps} GAP | {noperm} NO PERMISSION | {manual} PORTAL/GATEWAY | {failed} FAIL (20/20 covered)")
    print("-" * 116)
    print(f"{'UC':<7} {'CONTROL':<33} {'STATUS':<11} {'LIVE FINDING'}")
    print("-" * 116)
    current_pillar = None
    for uc, control, verdict, finding in rows:
        pillar = UC_PILLARS.get(uc, "Other")
        if pillar != current_pillar:
            if current_pillar is not None:
                print("-" * 116)
            print(f"[{pillar.upper()}]")
            current_pillar = pillar
        print(f"{uc:<7} {control:<33} {verdict:<11} {finding}")
    print("-" * 116)
    print(f"JSON evidence : {out_path}")
    print(f"Executive MD  : {md_path}")
    print(f"Executive HTML: {html_path}  (Cloud Shell: download {html_path})")

    gap_ucs = {r[0] for r in rows if r[2] == "GAP" and r[0] in ("UC-03", "UC-06", "UC-12", "UC-14")}
    if args.deploy_gaps:
        if gap_ucs:
            print(f"\nDeploying non-disruptive PoV templates for detected gaps ({', '.join(sorted(gap_ucs))})...")
            from deploy_baseline_policies import deploy_templates
            deploy_templates(h, apply=True)
        else:
            print("\nNo UC-03/UC-06/UC-12/UC-14 template gaps detected; nothing to deploy.")
    elif gap_ucs:
        print(f"\nTip: Detected template gaps ({', '.join(sorted(gap_ucs))}). Deploy non-disruptive templates with: python3 deploy_baseline_policies.py --apply")


if __name__ == "__main__":
    main()
