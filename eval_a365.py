#!/usr/bin/env python3
"""Run read-only programmatic checks across Microsoft Agent 365 governance use cases.

Produces:
  1. A readable executive scorecard in the terminal.
  2. Raw JSON evidence (--out evidence.json) for audit/CI archival.
  3. A clean Markdown summary (--md evidence.md) ready to share in a PoC brief or email.
"""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import requests
from graph_auth import get_graph_token, load_dotenv
from otel_probe import (
    OBSERVABILITY_BASE,
    OBSERVABILITY_SCOPE,
    build_synthetic_otlp_payload,
    interpret_eligibility,
    interpret_trace_response,
)


def call(method: str, url: str, headers: dict, body: dict | None = None) -> dict:
    r = requests.request(method, url, headers=headers, json=body, timeout=25)
    try:
        payload = r.json() if r.text else None
    except Exception:
        payload = r.text[:400]
    return {"status": r.status_code, "url": url, "body": payload}


def summarize_check(key: str, res: dict) -> tuple[str, str, str, str]:
    """Return (use_case, control, verdict, finding) for a single check result."""
    st = res.get("status", 0)
    body = res.get("body")
    vals = body.get("value", []) if isinstance(body, dict) else []

    labels = {
        "UC-01_agentIdentities": ("UC-01", "Entra Agent Identities"),
        "UC-01_agentBlueprints": ("UC-01", "Entra Agent Blueprints"),
        "UC-03_conditionalAccess": ("UC-03", "Conditional Access Policies"),
        "UC-04_defenderHunting": ("UC-04", "Defender Advanced Hunting (30d)"),
        "UC-04_alertsV2": ("UC-04", "Defender Security Alerts v2"),
        "UC-04_incidents": ("UC-04", "Defender Security Incidents"),
        "UC-05_sensitivityLabels": ("UC-05", "Purview Sensitivity Labels"),
        "UC-06_directoryAudits": ("UC-06", "Entra Directory Audit Logs"),
        "UC-06_auditLogQueries": ("UC-06", "Purview Audit Log Queries"),
        "UC-11_otelEligibility": ("UC-11", "Agent 365 OTel Eligibility"),
        "UC-11_otelSpanProbe": ("UC-11", "Agent 365 OTel Span Routing"),
        "UC-11_otelForwarder": ("UC-11", "Local OTel Forwarder Stats"),
        "UC-14_accessPackages": ("UC-14", "Entra Access Packages"),
        "UC-17_intuneDevices": ("UC-17", "Intune Managed Devices"),
        "UC-17_gsaProfiles": ("UC-17", "Global Secure Access Profiles"),
        "UC-20_ediscoveryCases": ("UC-20", "Purview eDiscovery Cases"),
    }
    uc, control = labels.get(key, (key.split("_")[0], key))

    if key == "UC-20_ediscoveryCases" and st == 401:
        return uc, control, "ACTION NEEDED", "HTTP 401: Purview data-plane SP registration required (see README)"
    if key == "UC-11_otelEligibility":
        if st == 200 and isinstance(body, dict) and body.get("enabled") is True:
            return uc, control, "PASS", "Eligible (enabled=true)"
        if st == 200 and isinstance(body, dict) and body.get("enabled") is False:
            return uc, control, "ACTION NEEDED", "Not eligible (assign >=1 M365 E7 or Agent 365 license)"
        return uc, control, "FAIL", f"HTTP {st}: {interpret_eligibility(st, body)}"
    if key == "UC-11_otelSpanProbe":
        verdict_text, sinks = interpret_trace_response(st, body)
        if verdict_text.startswith("PASS"):
            return uc, control, "PASS", ", ".join(sinks) if sinks else "HTTP 200 sent"
        if verdict_text.startswith("WARN"):
            return uc, control, "WARN", verdict_text
        return uc, control, "FAIL", verdict_text

    if st == 403:
        return uc, control, "ACTION NEEDED", "HTTP 403: Missing Graph role or admin consent"
    if st != 200:
        return uc, control, "FAIL", f"HTTP {st}"

    if key == "UC-01_agentIdentities":
        enabled = sum(1 for x in vals if x.get("accountEnabled"))
        return uc, control, "PASS", f"{len(vals)} identities ({enabled} enabled)"
    if key == "UC-01_agentBlueprints":
        return uc, control, "PASS", f"{len(vals)} blueprints"
    if key == "UC-03_conditionalAccess":
        en = sum(1 for x in vals if x.get("state") == "enabled")
        ro = sum(1 for x in vals if x.get("state") == "enabledForReportingButNotEnforced")
        return uc, control, "PASS", f"{len(vals)} policies ({en} enabled, {ro} report-only)"
    if key == "UC-04_defenderHunting":
        rows = body.get("results", []) if isinstance(body, dict) else []
        total_alerts = sum(int(r.get("AlertCount", 0)) for r in rows if isinstance(r, dict))
        return uc, control, "PASS", f"{total_alerts} alerts across {len(rows)} source/severity groups"
    if key == "UC-04_alertsV2":
        return uc, control, "PASS", f"{len(vals)} recent alerts returned (top 5)"
    if key == "UC-04_incidents":
        return uc, control, "PASS", f"{len(vals)} recent incidents returned (top 5)"
    if key == "UC-05_sensitivityLabels":
        en = sum(1 for x in vals if x.get("isEnabled"))
        return uc, control, "PASS", f"{len(vals)} labels ({en} enabled)"
    if key == "UC-06_directoryAudits":
        return uc, control, "PASS", f"{len(vals)} recent audit events returned (top 10)"
    if key == "UC-06_auditLogQueries":
        return uc, control, "PASS", f"{len(vals)} saved audit queries returned"
    if key == "UC-14_accessPackages":
        return uc, control, "PASS", f"{len(vals)} access packages"
    if key == "UC-17_intuneDevices":
        comp = sum(1 for x in vals if x.get("complianceState") == "compliant")
        return uc, control, "PASS", f"{len(vals)} managed devices ({comp} compliant)"
    if key == "UC-17_gsaProfiles":
        en = sum(1 for x in vals if x.get("state") == "enabled")
        return uc, control, "PASS", f"{len(vals)} forwarding profiles ({en} enabled)"
    if key == "UC-20_ediscoveryCases":
        return uc, control, "PASS", f"{len(vals)} eDiscovery cases"
    return uc, control, "PASS", "HTTP 200 OK"


def render_markdown(tenant_id: str, run_at: str, rows: list[tuple[str, str, str, str]]) -> str:
    passed = sum(1 for r in rows if r[2] == "PASS")
    action = sum(1 for r in rows if r[2] == "ACTION NEEDED")
    failed = sum(1 for r in rows if r[2] == "FAIL")
    lines = [
        "# Microsoft Agent 365 Programmatic Evaluation Summary",
        "",
        f"- **Tenant ID**: `{tenant_id}`",
        f"- **Captured (UTC)**: `{run_at}`",
        f"- **Scorecard**: **{passed}/{len(rows)} PASS** | {action} Action Needed | {failed} Fail",
        "",
        "| Use Case | Control | Status | Live Finding |",
        "| --- | --- | --- | --- |",
    ]
    for uc, control, verdict, finding in rows:
        lines.append(f"| `{uc}` | {control} | **{verdict}** | {finding} |")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Programmatic Microsoft Agent 365 evaluation harness.")
    parser.add_argument("--out", default="a365-eval-report.json", help="Path to write raw JSON evidence report")
    parser.add_argument("--md", help="Path to write readable Markdown summary (defaults to <out-stem>.md)")
    parser.add_argument("--probe-otel", action="store_true", help="Also submit one synthetic UC-11 OTLP span to verify Defender/Sentinel/Purview sink routing")
    args = parser.parse_args()

    load_dotenv()
    tenant_id = os.environ.get("A365_TENANT_ID", "unknown")
    client_id = os.environ.get("A365_CLIENT_ID", "")
    run_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    token = get_graph_token()
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json", "Content-Type": "application/json"}

    report: dict = {
        "UC-01_agentIdentities": call("GET", "https://graph.microsoft.com/beta/servicePrincipals/microsoft.graph.agentIdentity?$select=id,displayName,accountEnabled,createdDateTime", h),
        "UC-01_agentBlueprints": call("GET", "https://graph.microsoft.com/beta/applications/microsoft.graph.agentIdentityBlueprint?$select=id,displayName,appId", h),
        "UC-03_conditionalAccess": call("GET", "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$select=id,displayName,state", h),
        "UC-04_defenderHunting": call("POST", "https://graph.microsoft.com/v1.0/security/runHuntingQuery", h, {"Query": "AlertInfo | where Timestamp > ago(30d) | summarize AlertCount=count() by ServiceSource, Severity"}),
        "UC-04_alertsV2": call("GET", "https://graph.microsoft.com/v1.0/security/alerts_v2?$top=5&$select=id,title,severity,status,serviceSource", h),
        "UC-04_incidents": call("GET", "https://graph.microsoft.com/v1.0/security/incidents?$top=5&$select=id,displayName,severity,status", h),
        "UC-05_sensitivityLabels": call("GET", "https://graph.microsoft.com/v1.0/security/dataSecurityAndGovernance/sensitivityLabels?$select=id,name,isEnabled", h),
        "UC-06_directoryAudits": call("GET", "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits?$top=10", h),
        "UC-06_auditLogQueries": call("GET", "https://graph.microsoft.com/beta/security/auditLog/queries?$top=5&$select=id,displayName,status", h),
        "UC-14_accessPackages": call("GET", "https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement/accessPackages?$select=id,displayName,description", h),
        "UC-17_intuneDevices": call("GET", "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=deviceName,operatingSystem,complianceState", h),
        "UC-17_gsaProfiles": call("GET", "https://graph.microsoft.com/beta/networkAccess/forwardingProfiles?$select=name,state,trafficForwardingType", h),
        "UC-20_ediscoveryCases": call("GET", "https://graph.microsoft.com/v1.0/security/cases/ediscoveryCases?$select=id,displayName,status", h),
    }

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

    out_path = Path(args.out)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    rows = [summarize_check(k, v) for k, v in report.items()]
    md_path = Path(args.md) if args.md else out_path.with_suffix(".md")
    md_path.write_text(render_markdown(tenant_id, run_at, rows), encoding="utf-8")

    passed = sum(1 for r in rows if r[2] == "PASS")
    action = sum(1 for r in rows if r[2] == "ACTION NEEDED")
    failed = sum(1 for r in rows if r[2] == "FAIL")

    print(f"\nMicrosoft Agent 365 Evaluation Scorecard | Tenant: {tenant_id} | {run_at}")
    print(f"Summary: {passed}/{len(rows)} PASS | {action} ACTION NEEDED | {failed} FAIL")
    print("-" * 104)
    print(f"{'UC':<7} {'CONTROL':<32} {'STATUS':<14} {'LIVE FINDING'}")
    print("-" * 104)
    for uc, control, verdict, finding in rows:
        print(f"{uc:<7} {control:<32} {verdict:<14} {finding}")
    print("-" * 104)
    print(f"JSON evidence : {out_path}")
    print(f"Markdown brief: {md_path}")
    if not args.probe_otel:
        print("Tip: Pass --probe-otel (or run 'python3 otel_probe.py') to test live Defender/Sentinel/Purview span routing.")


if __name__ == "__main__":
    main()
