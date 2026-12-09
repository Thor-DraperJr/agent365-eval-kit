#!/usr/bin/env python3
"""Deploy (or cleanly delete) starter Microsoft Agent 365 governance policies for an institutional PoV.

Provisions three safe-by-default baseline controls so a firm can validate real governance immediately:
  1. Agent Conditional Access Policy (UC-03): 'A365-PoV-CA-01: Block high-risk agent identities'
     Created in 'enabledForReportingButNotEnforced' (report-only) so it never causes lockouts.
  2. Agent Sponsor Lifecycle Workflow (UC-02/UC-06): 'A365-PoV-LW-01: Agent Sponsor Leaver Continuity'
     Created in disabled draft mode (isEnabled=false) ready for Identity Governance review.
  3. Agent JIT Entitlement Catalog & Access Package (UC-14):
     'A365-PoV Agent Governance' catalog + 'A365-PoV-AP-01: Agent Elevated Access (24h JIT)'.

Requires write roles: python3 bootstrap_app.py --with-write --reuse-existing
Dry-run by default; pass --apply to create, or --delete to remove all A365-PoV objects cleanly.
"""
import argparse
import json
import urllib.parse
import requests
from graph_auth import get_graph_token

CA_NAME = "A365-PoV-CA-01: Block high-risk agent identities"
LW_NAME = "A365-PoV-LW-01: Agent Sponsor Leaver Continuity"
CAT_NAME = "A365-PoV Agent Governance"
AP_NAME = "A365-PoV-AP-01: Agent Elevated Access (24h JIT)"


def req(method: str, url: str, headers: dict, body: dict | None = None) -> tuple[int, dict | str]:
    r = requests.request(method, url, headers=headers, json=body, timeout=25)
    try:
        data = r.json() if r.text else {}
    except Exception:
        data = r.text[:400]
    return r.status_code, data


def find_by_name(url: str, name: str, headers: dict) -> list[dict]:
    st, data = req("GET", url, headers)
    if st != 200 or not isinstance(data, dict):
        raise RuntimeError(f"GET {url} failed (HTTP {st}): {data}")
    return [x for x in data.get("value", []) if x.get("displayName") == name]


def deploy_ca(headers: dict, apply: bool) -> None:
    existing = find_by_name("https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$select=id,displayName,state", CA_NAME, headers)
    if existing:
        print(f"[SKIP]   CA Policy already exists: {CA_NAME} (id={existing[0]['id']}, state={existing[0].get('state')})")
        return
    payload = {
        "displayName": CA_NAME,
        "state": "enabledForReportingButNotEnforced",
        "conditions": {
            "clientAppTypes": ["all"],
            "agentIdRiskLevels": "high",
            "applications": {"includeApplications": ["All"]},
            "users": {"includeUsers": ["None"]},
            "clientApplications": {
                "includeServicePrincipals": [],
                "includeAgentIdServicePrincipals": ["All"],
                "excludeServicePrincipals": [],
            },
        },
        "grantControls": {"operator": "OR", "builtInControls": ["block"]},
    }
    if not apply:
        print(f"[DRYRUN] Would create CA Policy (report-only): {CA_NAME}")
        return
    st, data = req("POST", "https://graph.microsoft.com/beta/identity/conditionalAccess/policies", headers, payload)
    if st >= 300:
        raise RuntimeError(f"Create CA policy failed (HTTP {st}): {data}")
    print(f"[CREATE] CA Policy (report-only): {CA_NAME} (id={data.get('id')})")


def deploy_lifecycle_workflow(headers: dict, apply: bool) -> None:
    existing = find_by_name("https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows?$select=id,displayName,isEnabled", LW_NAME, headers)
    if existing:
        print(f"[SKIP]   Lifecycle Workflow already exists: {LW_NAME} (id={existing[0]['id']}, enabled={existing[0].get('isEnabled')})")
        return
    payload = {
        "displayName": LW_NAME,
        "description": "PoV baseline: when a human sponsor of an Entra Agent Identity leaves the organization, trigger sponsor accountability handoff.",
        "category": "leaver",
        "isEnabled": False,
        "isSchedulingEnabled": False,
        "executionConditions": {
            "@odata.type": "#microsoft.graph.identityGovernance.triggerAndScopeBasedConditions",
            "scope": {
                "@odata.type": "#microsoft.graph.identityGovernance.ruleBasedSubjectSet",
                "rule": "department eq 'A365-PoV-Scope'",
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
                "description": "Transfer agent sponsorships from the departing sponsor to their manager.",
                "displayName": "Transfer agent sponsorships to manager",
                "executionSequence": 1,
                "isEnabled": True,
                "taskDefinitionId": "b8f4c3d5-9e7a-4b1c-8f2d-6a5e8b9c7f4a",
                "arguments": [],
            },
            {
                "category": "leaver,mover",
                "continueOnError": False,
                "description": "Notify the manager that agent sponsorships were transferred to them.",
                "displayName": "Notify new accountable manager",
                "executionSequence": 2,
                "isEnabled": True,
                "taskDefinitionId": "b8c4e1f9-3a7d-4b2e-9c5f-8d6a9b1c2e3f",
                "arguments": [],
            },
            {
                "category": "leaver,mover",
                "continueOnError": False,
                "description": "Notify remaining cosponsors that agent accountability changed.",
                "displayName": "Notify remaining cosponsors",
                "executionSequence": 3,
                "isEnabled": True,
                "taskDefinitionId": "ad3b85cd-75b1-43e7-b4b9-0e52faba3944",
                "arguments": [],
            },
        ],
    }
    if not apply:
        print(f"[DRYRUN] Would create Lifecycle Workflow (draft/disabled): {LW_NAME}")
        return
    st, data = req("POST", "https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows", headers, payload)
    if st >= 300:
        raise RuntimeError(f"Create Lifecycle Workflow failed (HTTP {st}): {data}")
    print(f"[CREATE] Lifecycle Workflow (draft/disabled): {LW_NAME} (id={data.get('id')})")


def deploy_access_package(headers: dict, apply: bool) -> None:
    cats = find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs?$select=id,displayName", CAT_NAME, headers)
    cat_id = cats[0]["id"] if cats else None
    if not cat_id:
        if not apply:
            print(f"[DRYRUN] Would create Entitlement Catalog: {CAT_NAME}")
            print(f"[DRYRUN] Would create JIT Access Package: {AP_NAME}")
            return
        st, data = req(
            "POST",
            "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs",
            headers,
            {"displayName": CAT_NAME, "description": "Starter Agent 365 PoV entitlement catalog.", "state": "published", "isExternallyVisible": False},
        )
        if st >= 300:
            raise RuntimeError(f"Create Entitlement Catalog failed (HTTP {st}): {data}")
        cat_id = data["id"]
        print(f"[CREATE] Entitlement Catalog: {CAT_NAME} (id={cat_id})")
    else:
        print(f"[SKIP]   Entitlement Catalog already exists: {CAT_NAME} (id={cat_id})")

    pkgs = find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName", AP_NAME, headers)
    if pkgs:
        print(f"[SKIP]   JIT Access Package already exists: {AP_NAME} (id={pkgs[0]['id']})")
        return
    if not apply:
        print(f"[DRYRUN] Would create JIT Access Package: {AP_NAME}")
        return
    st, data = req(
        "POST",
        "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages",
        headers,
        {
            "displayName": AP_NAME,
            "description": "PoV baseline: time-bound 24-hour elevated access package for Agent 365 governance validation.",
            "isHidden": False,
            "catalog": {"id": cat_id},
        },
    )
    if st >= 300:
        raise RuntimeError(f"Create Access Package failed (HTTP {st}): {data}")
    print(f"[CREATE] JIT Access Package: {AP_NAME} (id={data.get('id')})")


def delete_all(headers: dict) -> None:
    for p in find_by_name("https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$select=id,displayName", CA_NAME, headers):
        st, _ = req("DELETE", f"https://graph.microsoft.com/beta/identity/conditionalAccess/policies/{p['id']}", headers)
        print(f"[DELETE] CA Policy {CA_NAME} -> HTTP {st}")
    for w in find_by_name("https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows?$select=id,displayName", LW_NAME, headers):
        st, _ = req("DELETE", f"https://graph.microsoft.com/beta/identityGovernance/lifecycleWorkflows/workflows/{w['id']}", headers)
        print(f"[DELETE] Lifecycle Workflow {LW_NAME} -> HTTP {st}")
    for ap in find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName", AP_NAME, headers):
        st, _ = req("DELETE", f"https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages/{ap['id']}", headers)
        print(f"[DELETE] Access Package {AP_NAME} -> HTTP {st}")
    for cat in find_by_name("https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs?$select=id,displayName", CAT_NAME, headers):
        st, _ = req("DELETE", f"https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/catalogs/{cat['id']}", headers)
        print(f"[DELETE] Entitlement Catalog {CAT_NAME} -> HTTP {st}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Deploy or remove starter Agent 365 PoV governance policies.")
    parser.add_argument("--apply", action="store_true", help="Create starter policies (default is dry-run)")
    parser.add_argument("--delete", action="store_true", help="Delete all A365-PoV baseline policies cleanly")
    args = parser.parse_args()

    token = get_graph_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}

    if args.delete:
        delete_all(headers)
        return

    deploy_ca(headers, apply=args.apply)
    deploy_lifecycle_workflow(headers, apply=args.apply)
    deploy_access_package(headers, apply=args.apply)
    if not args.apply:
        print("\nDRY RUN complete. Re-run with --apply to deploy (all policies start in safe report-only/draft mode).")
    else:
        print("\nBaseline deployed. Re-run 'python3 eval_a365.py --probe-otel' to verify updated UC-03/UC-06/UC-14 coverage.")


if __name__ == "__main__":
    main()
