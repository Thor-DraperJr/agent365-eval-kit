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
from graph_auth import get_graph_token, graph_request, load_dotenv
from otel_probe import (
    OBSERVABILITY_BASE,
    OBSERVABILITY_SCOPE,
    build_synthetic_otlp_payload,
    interpret_trace_response,
)

BETA = "https://graph.microsoft.com/beta"


def _delete_sandbox_sp(sp_id: str, headers: dict[str, str], attempts: int = 5, delay_s: float = 3.0) -> int:
    """Best-effort retry delete for temporary sandbox service principals."""
    last_status = 0
    for idx in range(attempts):
        res = graph_request("DELETE", f"{BETA}/servicePrincipals/{sp_id}", headers, timeout=20)
        last_status = int(res.get("status") or 0)
        if last_status in (200, 204, 404):
            return last_status
        if idx < attempts - 1 and delay_s > 0:
            time.sleep(delay_s)
    return last_status


def discover_blueprint_app_id(headers: dict[str, str]) -> str | None:
    res = graph_request(
        "GET",
        f"{BETA}/applications/microsoft.graph.agentIdentityBlueprint?$select=appId,displayName",
        headers,
        timeout=20,
    )
    body = res.get("body")
    if res.get("status") == 200 and isinstance(body, dict) and body.get("value"):
        return body["value"][0].get("appId")
    return None


def run_sponsor_gate(bp_id: str | None, headers: dict[str, str], *, cleanup_delay_s: float = 2.0) -> dict:
    """Test 1 (UC-02): Attempt sponsorless agentIdentity creation and verify Entra rejects it."""
    print("\n[Test 1: UC-02] Native mandatory sponsor enforcement (negative test)...")
    if not bp_id:
        print("  SKIP: No Agent Identity Blueprint found in tenant; pass --blueprint-app-id to run.")
        return {"status": "SKIP"}

    res = graph_request(
        "POST",
        f"{BETA}/servicePrincipals/microsoft.graph.agentIdentity",
        headers,
        {"displayName": "A365-PoV-NoSponsor-NegativeTest", "agentIdentityBlueprintId": bp_id},
        timeout=20,
    )
    status = int(res.get("status") or 0)
    body = res.get("body")
    if status in (200, 201) and isinstance(body, dict) and body.get("id"):
        created_id = body["id"]
        if cleanup_delay_s > 0:
            time.sleep(cleanup_delay_s)
        del_status = _delete_sandbox_sp(created_id, headers, attempts=5, delay_s=cleanup_delay_s)
        msg = "Tenant/blueprint allowed sponsorless agent creation (HTTP 201); cleaned up test object."
        print(f"  GAP: {msg} (cleanup HTTP {del_status})")
        return {"passed": False, "verdict": "GAP", "http_status": status, "cleanup_status": del_status, "message": msg}

    err_msg = (body.get("error") or {}).get("message", "") if isinstance(body, dict) else str(body or "")
    passed = status == 400 and "sponsor" in err_msg.lower()
    print(f"  {'PASS' if passed else 'FAIL'}: HTTP {status} -> {err_msg}")
    return {"passed": passed, "http_status": status, "message": err_msg}


def run_kill_switch(
    bp_id: str | None,
    sponsor_user_id: str | None,
    headers: dict[str, str],
    *,
    poll_delay_s: float = 3.0,
) -> dict:
    """Test 2 (UC-06): Create disposable sandbox agent, disable it, verify, and always delete."""
    print("\n[Test 2: UC-06] Agent lifecycle kill-switch (create -> disable -> verify -> delete)...")
    if not sponsor_user_id or not bp_id:
        print("  SKIP: Pass --sponsor-user-id <entra-user-object-id> (with an existing blueprint) to run live kill-switch proof.")
        return {"status": "SKIP"}

    sandbox_id = None
    try:
        r_cre = graph_request(
            "POST",
            f"{BETA}/servicePrincipals/microsoft.graph.agentIdentity",
            headers,
            {
                "displayName": "A365-PoV-Sandbox-KillSwitch",
                "agentIdentityBlueprintId": bp_id,
                "sponsors@odata.bind": [f"https://graph.microsoft.com/v1.0/users/{sponsor_user_id}"],
            },
            timeout=20,
        )
        cre_status = int(r_cre.get("status") or 0)
        cre_body = r_cre.get("body")
        if cre_status not in (200, 201) or not isinstance(cre_body, dict) or not cre_body.get("id"):
            raise RuntimeError(f"Sandbox create failed (HTTP {cre_status}): {str(cre_body)[:300]}")
        sandbox_id = cre_body["id"]
        print(f"  1/3 Created sandbox agent (id={sandbox_id})")

        dis_status = 0
        dis_body: object = ""
        for _ in range(6):
            if poll_delay_s > 0:
                time.sleep(poll_delay_s)
            r_dis = graph_request(
                "PATCH",
                f"{BETA}/servicePrincipals/{sandbox_id}",
                headers,
                {"accountEnabled": False},
                timeout=20,
            )
            dis_status = int(r_dis.get("status") or 0)
            dis_body = r_dis.get("body")
            if 200 <= dis_status < 300:
                break
            if dis_status != 404:
                break
        if not (200 <= dis_status < 300):
            raise RuntimeError(f"Disable failed (HTTP {dis_status}): {str(dis_body)[:300]}")

        disabled_ok = False
        acct_state = None
        for _ in range(4):
            if poll_delay_s > 0:
                time.sleep(poll_delay_s)
            r_chk = graph_request(
                "GET",
                f"{BETA}/servicePrincipals/{sandbox_id}?$select=id,accountEnabled",
                headers,
                timeout=20,
            )
            chk_body = r_chk.get("body")
            if r_chk.get("status") == 200 and isinstance(chk_body, dict):
                acct_state = chk_body.get("accountEnabled")
                if acct_state is False:
                    disabled_ok = True
                    break
        print(f"  2/3 Disabled sandbox agent -> accountEnabled={acct_state} ({'PASS' if disabled_ok else 'FAIL'})")
        return {"passed": disabled_ok, "sandbox_id": sandbox_id, "accountEnabled": acct_state}
    finally:
        if sandbox_id:
            del_status = _delete_sandbox_sp(sandbox_id, headers, attempts=5, delay_s=poll_delay_s)
            print(f"  3/3 Deleted sandbox agent -> HTTP {del_status}")


def run_otel_proof(tenant_id: str, client_id: str, otel_headers: dict[str, str]) -> dict:
    """Test 3 (UC-11/UC-16): Emit tagged synthetic OTLP span and interpret sink routing."""
    print("\n[Test 3: UC-11/UC-16] Live OTel telemetry routing (Defender / Sentinel / Purview)...")
    payload, trace_id, span_id = build_synthetic_otlp_payload(client_id, "A365-PoV-Active-Proof", None)
    r_tr = graph_request(
        "POST",
        f"{OBSERVABILITY_BASE}/tenants/{tenant_id}/otlp/agents/{client_id}/traces?api-version=1",
        otel_headers,
        payload,
        timeout=25,
    )
    tr_status = int(r_tr.get("status") or 0)
    tr_body = r_tr.get("body")
    verdict, sinks = interpret_trace_response(tr_status, tr_body)
    print(f"  {verdict}")
    print(f"  Trace ID: {trace_id} | Sinks: {', '.join(sinks)}")
    return {"http_status": tr_status, "trace_id": trace_id, "span_id": span_id, "sinks": sinks, "verdict": verdict}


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

    bp_id = args.blueprint_app_id or discover_blueprint_app_id(h)
    evidence: dict = {"tenant_id": tenant_id, "blueprint_app_id": bp_id}

    evidence["UC-02_sponsor_gate"] = run_sponsor_gate(bp_id, h)
    evidence["UC-06_kill_switch"] = run_kill_switch(bp_id, args.sponsor_user_id, h)

    otel_token = get_graph_token(OBSERVABILITY_SCOPE)
    oh = {"Authorization": f"Bearer {otel_token}", "Content-Type": "application/json", "Accept": "application/json"}
    evidence["UC-11_16_otel_proof"] = run_otel_proof(tenant_id, client_id, oh)

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2)
    print(f"\nSaved active PoV control evidence to {args.out}")


if __name__ == "__main__":
    main()
