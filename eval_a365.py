#!/usr/bin/env python3
"""Run read-only programmatic checks across Microsoft Agent 365 governance use cases."""
import argparse
import json
import os
import requests
from graph_auth import get_graph_token


def call(method: str, url: str, headers: dict, body: dict | None = None) -> dict:
    r = requests.request(method, url, headers=headers, json=body, timeout=25)
    try:
        payload = r.json() if r.text else None
    except Exception:
        payload = r.text[:400]
    return {"status": r.status_code, "url": url, "body": payload}


def main() -> None:
    parser = argparse.ArgumentParser(description="Programmatic Microsoft Agent 365 evaluation harness.")
    parser.add_argument("--out", default="a365-eval-report.json", help="Path to write JSON evidence report")
    args = parser.parse_args()

    token = get_graph_token()
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json", "Content-Type": "application/json"}

    report = {
        "UC-01_agentIdentities": call("GET", "https://graph.microsoft.com/beta/servicePrincipals/microsoft.graph.agentIdentity?$select=id,displayName,accountEnabled,createdDateTime", h),
        "UC-01_agentBlueprints": call("GET", "https://graph.microsoft.com/beta/applications/microsoft.graph.agentIdentityBlueprint?$select=id,displayName,appId", h),
        "UC-03_conditionalAccess": call("GET", "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$select=id,displayName,state", h),
        "UC-04_defenderHunting": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AlertInfo | where Timestamp > ago(30d) | summarize AlertCount=count() by ServiceSource, Severity"}),
        "UC-04_alertsV2": call("GET", "https://graph.microsoft.com/v1.0/security/alerts_v2?$top=5", h),
        "UC-06_directoryAudits": call("GET", "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=10", h),
        "UC-14_accessPackages": call("GET", "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName,description", h),
        "UC-17_intuneDevices": call("GET", "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=deviceName,operatingSystem,complianceState", h),
        "UC-17_gsaProfiles": call("GET", "https://graph.microsoft.com/beta/networkAccess/forwardingProfiles?$select=name,state,trafficForwardingType", h),
        "UC-20_ediscoveryCases": call("GET", "https://graph.microsoft.com/v1.0/security/cases/ediscoveryCases?$select=id,displayName,status", h),
    }

    otel_url = os.environ.get("A365_OTEL_STATS_URL")
    if otel_url:
        report["UC-11_otelForwarder"] = call("GET", otel_url, {"Accept": "application/json"})

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    for k, v in report.items():
        print(f"{k:28s} -> HTTP {v['status']}")
    print(f"Saved full evidence bundle to {args.out}")


if __name__ == "__main__":
    main()
