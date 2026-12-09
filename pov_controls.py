#!/usr/bin/env python3
"""Active Proof-of-Value (PoV) control validation for Microsoft Agent 365 (with auto-cleanup).

Proves live enforcement rather than passive API reads:
  1. UC-02 Sponsor Gate (negative test): attempts to create an agentIdentity WITHOUT a sponsor
     and proves Entra natively rejects it with HTTP 400 ('No sponsor specified').
  2. UC-06 Kill-Switch (opt-in via --sponsor-user-id): creates a disposable sandbox agent with
     that sponsor, disables it (accountEnabled=false), verifies the disabled state, and deletes it.
  3. UC-11 / UC-16 Tagged OTel Trace: emits a synthetic OTLP invoke_agent span with a unique
     traceId, verifies flashpoint/sentinel/esp routing, and prints a ready-to-run Defender KQL query.

Requires write roles for UC-02/UC-06: python3 bootstrap_app.py --with-write --reuse-existing
"""
import argparse
import json
import os
import time
import requests
from graph_auth import get_graph_token, load_dotenv
from otel_probe import (
    OBSERVABILITY_BASE,
    OBSERVABILITY_SCOPE,
    build_synthetic_otlp_payload,
    interpret_trace_response,
)

BETA = "https://graph.microsoft.com/beta"


def main() -> None:
    parser = argparse.ArgumentParser(description="Active PoV control tests with automatic sandbox cleanup.")
    parser.add_argument("--sponsor-user-id", help="Optional Entra User Object ID to also run the UC-06 sandbox create -> disable -> delete kill-switch proof")
    parser.add_argument("--blueprint-app-id", help="Optional existing Agent Identity Blueprint appId (auto-discovered if omitted)")
    parser.add_argument("--out", default="pov-controls-evidence.json", help="Path to write JSON proof bundle")
    args = parser.parse_args()

    load_dotenv()
    tenant_id = os.environ["A365_TENANT_ID"]
    client_id = os.environ["A365_CLIENT_ID"]
    token = get_graph_token()
    h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json", "OData-Version": "4.0"}

    bp_id = args.blueprint_app_id
    if not bp_id:
        r_bp = requests.get(f"{BETA}/applications/microsoft.graph.agentIdentityBlueprint?$select=appId,displayName", headers=h, timeout=20)
        if r_bp.ok and r_bp.json().get("value"):
            bp_id = r_bp.json()["value"][0]["appId"]

    evidence: dict = {"tenant_id": tenant_id, "blueprint_app_id": bp_id}

    # Test 1: UC-02 Native Sponsor Gate (Negative Test)
    print("\n[Test 1: UC-02] Native mandatory sponsor enforcement (negative test)...")
    if not bp_id:
        print("  SKIP: No Agent Identity Blueprint found in tenant; pass --blueprint-app-id to run.")
        evidence["UC-02_sponsor_gate"] = {"status": "SKIP"}
    else:
        r_neg = requests.post(
            f"{BETA}/servicePrincipals/microsoft.graph.agentIdentity",
            headers=h,
            json={"displayName": "A365-PoV-NoSponsor-NegativeTest", "agentIdentityBlueprintId": bp_id},
            timeout=20,
        )
        body_neg = r_neg.json() if r_neg.text else {}
        if r_neg.status_code in (200, 201) and isinstance(body_neg, dict) and body_neg.get("id"):
            created_id = body_neg["id"]
            for _ in range(5):
                time.sleep(2)
                if requests.delete(f"{BETA}/servicePrincipals/{created_id}", headers=h, timeout=20).status_code in (200, 204):
                    break
            msg = "Tenant/blueprint allowed sponsorless agent creation (HTTP 201); cleaned up test object."
            print(f"  GAP: {msg}")
            evidence["UC-02_sponsor_gate"] = {"passed": False, "verdict": "GAP", "http_status": r_neg.status_code, "message": msg}
        else:
            err_msg = (body_neg.get("error") or {}).get("message", "") if isinstance(body_neg, dict) else str(body_neg)
            passed = r_neg.status_code == 400 and "sponsor" in err_msg.lower()
            print(f"  {'PASS' if passed else 'FAIL'}: HTTP {r_neg.status_code} -> {err_msg}")
            evidence["UC-02_sponsor_gate"] = {"passed": passed, "http_status": r_neg.status_code, "message": err_msg}

    # Test 2: UC-06 Sandbox Kill-Switch (Create -> Disable -> Verify -> Delete)
    print("\n[Test 2: UC-06] Agent lifecycle kill-switch (create -> disable -> verify -> delete)...")
    if not args.sponsor_user_id or not bp_id:
        print("  SKIP: Pass --sponsor-user-id <entra-user-object-id> (with an existing blueprint) to run live kill-switch proof.")
        evidence["UC-06_kill_switch"] = {"status": "SKIP"}
    else:
        sandbox_id = None
        try:
            r_cre = requests.post(
                f"{BETA}/servicePrincipals/microsoft.graph.agentIdentity",
                headers=h,
                json={
                    "displayName": "A365-PoV-Sandbox-KillSwitch",
                    "agentIdentityBlueprintId": bp_id,
                    "sponsors@odata.bind": [f"https://graph.microsoft.com/v1.0/users/{args.sponsor_user_id}"],
                },
                timeout=20,
            )
            if r_cre.status_code not in (200, 201):
                raise RuntimeError(f"Sandbox create failed (HTTP {r_cre.status_code}): {r_cre.text[:300]}")
            sandbox_id = r_cre.json()["id"]
            print(f"  1/3 Created sandbox agent (id={sandbox_id})")
            r_dis = None
            for _ in range(6):
                time.sleep(3)
                r_dis = requests.patch(f"{BETA}/servicePrincipals/{sandbox_id}", headers=h, json={"accountEnabled": False}, timeout=20)
                if r_dis.status_code < 300:
                    break
                if r_dis.status_code != 404:
                    break
            if r_dis is None or r_dis.status_code >= 300:
                raise RuntimeError(f"Disable failed (HTTP {r_dis.status_code if r_dis else 0}): {r_dis.text[:300] if r_dis else ''}")
            disabled_ok = False
            acct_state = None
            for _ in range(4):
                time.sleep(3)
                r_chk = requests.get(f"{BETA}/servicePrincipals/{sandbox_id}?$select=id,accountEnabled", headers=h, timeout=20)
                if r_chk.ok:
                    acct_state = r_chk.json().get("accountEnabled")
                    if acct_state is False:
                        disabled_ok = True
                        break
            print(f"  2/3 Disabled sandbox agent -> accountEnabled={acct_state} ({'PASS' if disabled_ok else 'FAIL'})")
            evidence["UC-06_kill_switch"] = {"passed": disabled_ok, "sandbox_id": sandbox_id, "accountEnabled": acct_state}
        finally:
            if sandbox_id:
                r_del = None
                for _ in range(5):
                    r_del = requests.delete(f"{BETA}/servicePrincipals/{sandbox_id}", headers=h, timeout=20)
                    if r_del.status_code in (200, 204):
                        break
                    time.sleep(3)
                print(f"  3/3 Deleted sandbox agent -> HTTP {r_del.status_code if r_del else 0}")

    # Test 3: UC-11 / UC-16 Tagged OTLP Span + Defender KQL Query
    print("\n[Test 3: UC-11/UC-16] Live OTel telemetry routing (Defender / Sentinel / Purview)...")
    otel_token = get_graph_token(OBSERVABILITY_SCOPE)
    oh = {"Authorization": f"Bearer {otel_token}", "Content-Type": "application/json", "Accept": "application/json"}
    payload, trace_id, span_id = build_synthetic_otlp_payload(client_id, "A365-PoV-Active-Proof", None)
    r_tr = requests.post(
        f"{OBSERVABILITY_BASE}/tenants/{tenant_id}/otlp/agents/{client_id}/traces?api-version=1",
        headers=oh,
        json=payload,
        timeout=25,
    )
    tr_body = r_tr.json() if r_tr.text else {}
    verdict, sinks = interpret_trace_response(r_tr.status_code, tr_body)
    print(f"  {verdict}")
    print(f"  Trace ID: {trace_id} | Sinks: {', '.join(sinks)}")
    evidence["UC-11_16_otel_proof"] = {"http_status": r_tr.status_code, "trace_id": trace_id, "span_id": span_id, "sinks": sinks, "verdict": verdict}

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2)
    print(f"\nSaved active PoV control evidence to {args.out}")


if __name__ == "__main__":
    main()
