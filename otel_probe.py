#!/usr/bin/env python3
"""Evaluate UC-11 (Agent 365 OpenTelemetry observability) and interpret sink routing results.

Runs two live checks against the Agent 365 Observability Service (9b975845-388f-4429-889e-eab1ef63949c):
1. GET  /observabilityService/tenants/{tenantId}/eligibility?api-version=1
2. POST /observabilityService/tenants/{tenantId}/otlp/agents/{agentId}/traces?api-version=1
   with one minimal spec-compliant OTLP/HTTP+JSON invoke_agent span.
"""
import argparse
import json
import os
import secrets
import time
from graph_auth import get_graph_token, graph_request, load_dotenv

OBSERVABILITY_SCOPE = "9b975845-388f-4429-889e-eab1ef63949c/.default"
OBSERVABILITY_BASE = "https://agent365.svc.cloud.microsoft/observabilityService"


def build_synthetic_otlp_payload(agent_id: str, agent_name: str, user_id: str | None) -> tuple[dict, str, str]:
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    end_ns = time.time_ns()
    start_ns = end_ns - 250_000_000  # 250ms synthetic run

    attrs = [
        {"key": "gen_ai.operation.name", "value": {"stringValue": "invoke_agent"}},
        {"key": "gen_ai.agent.id", "value": {"stringValue": agent_id}},
        {"key": "gen_ai.agent.name", "value": {"stringValue": agent_name}},
        {"key": "microsoft.a365.agent.blueprint.id", "value": {"stringValue": agent_id}},
        {"key": "gen_ai.conversation.id", "value": {"stringValue": f"eval-probe-{trace_id[:8]}"}},
        {"key": "microsoft.channel.name", "value": {"stringValue": "eval-kit"}},
        {"key": "gen_ai.input.messages", "value": {"stringValue": '[{"role":"user","content":"UC-11 OTel connectivity probe"}]'}},
        {"key": "gen_ai.output.messages", "value": {"stringValue": '[{"role":"assistant","content":"Probe acknowledged"}]'}},
    ]
    if user_id:
        attrs.append({"key": "user.id", "value": {"stringValue": user_id}})

    payload = {
        "resourceSpans": [
            {
                "scopeSpans": [
                    {
                        "scope": {"name": "agent365-eval-kit", "version": "1.0.0"},
                        "spans": [
                            {
                                "traceId": trace_id,
                                "spanId": span_id,
                                "parentSpanId": "",
                                "name": "invoke_agent",
                                "kind": 1,
                                "startTimeUnixNano": str(start_ns),
                                "endTimeUnixNano": str(end_ns),
                                "status": {"code": 1},
                                "attributes": attrs,
                            }
                        ],
                    }
                ]
            }
        ]
    }
    return payload, trace_id, span_id


def interpret_eligibility(status: int, body: dict | str | None) -> str:
    if status == 200 and isinstance(body, dict) and body.get("enabled") is True:
        return "PASS: Tenant is eligible for Agent 365 observability."
    if status == 200 and isinstance(body, dict) and body.get("enabled") is False:
        return (
            "FAIL (tenant not eligible): Assign at least one Microsoft 365 E7 or Agent 365 user license "
            "in this tenant before expecting spans to land in Defender, Sentinel, or Purview."
        )
    if status == 401:
        return "FAIL (401 Unauthorized): Token acquisition or audience failed for 9b975845-388f-4429-889e-eab1ef63949c."
    if status == 403:
        return (
            "FAIL (403 Forbidden): Grant and admin-consent the Agent365.Observability.OtelWrite application role "
            "on resource 9b975845-388f-4429-889e-eab1ef63949c, and confirm A365_TENANT_ID matches the token tid."
        )
    if status == 503:
        return "WARN (503 Service Unavailable): Eligibility service temporarily unavailable; retry after 30s."
    return f"WARN (HTTP {status}): Unexpected eligibility response."


def interpret_trace_response(status: int, body: dict | str | None) -> tuple[str, list[str]]:
    notes: list[str] = []
    if status == 401:
        return "FAIL (401 Unauthorized): Invalid or expired Observability token.", notes
    if status == 403:
        return (
            "FAIL (403 Forbidden / insufficient_scope): For a standard Entra app, grant admin-consented "
            "Agent365.Observability.OtelWrite. For an Agent Identity, ensure the agent is registered in Agent 365 "
            "and {agentId} matches the token appid/azp claim.",
            notes,
        )
    if status != 200 or not isinstance(body, dict):
        return f"FAIL (HTTP {status}): OTLP ingestion did not return 200 JSON.", notes

    rejected_count = (body.get("partialSuccess") or {}).get("rejectedSpans", 0)
    results = body.get("results") or []
    if not results:
        return (
            f"WARN (HTTP 200, rejectedSpans={rejected_count}): Response had no per-span sink results array. "
            "Verify ingestion in Defender -> Assets -> AI agents.",
            notes,
        )

    sent_sinks = []
    rejected_sinks = []
    not_routed_sinks = []
    for entry in results:
        for sink_name, sink_info in (entry.get("sinks") or {}).items():
            st = sink_info.get("status", "unknown")
            reason = sink_info.get("reason", "")
            label = f"{sink_name}={st}" + (f" ({reason})" if reason else "")
            notes.append(label)
            if st == "sent":
                sent_sinks.append(sink_name)
            elif st == "rejected":
                rejected_sinks.append((sink_name, reason))
            elif st == "not_routed":
                not_routed_sinks.append((sink_name, reason))

    if rejected_sinks:
        reasons = sorted({r for _, r in rejected_sinks if r})
        return (
            f"FAIL (HTTP 200 but sinks rejected, rejectedSpans={rejected_count}): reasons={reasons}. "
            "Note: Agent 365 can return HTTP 200 with rejectedSpans=0 when whole-request routing rejects "
            "spans (for example tenant_not_licensed). Fix the cited reason before trusting UC-11.",
            notes,
        )
    if sent_sinks:
        verdict = (
            f"PASS: Synthetic OTel span routed to sinks {sent_sinks} (rejectedSpans={rejected_count}). "
            "Confirm visibility in Microsoft Defender -> Assets -> AI agents."
        )
        if not_routed_sinks:
            verdict += f" Non-selected sinks: {not_routed_sinks}."
        return verdict, notes
    return f"WARN (HTTP 200): No sinks reported status='sent'. Details: {notes}", notes


def run_otel_probe(
    tenant_id: str,
    agent_id: str,
    headers: dict[str, str],
    *,
    agent_name: str = "Agent365-Eval-Probe",
    user_id: str | None = None,
    eligibility_only: bool = False,
) -> dict:
    """Execute UC-11 eligibility check and optional synthetic OTLP trace probe via shared retry client."""
    elig_url = f"{OBSERVABILITY_BASE}/tenants/{tenant_id}/eligibility?api-version=1"
    elig_res = graph_request("GET", elig_url, headers, timeout=25)
    elig_status = int(elig_res.get("status") or 0)
    elig_body = elig_res.get("body")
    if elig_body == {}:
        elig_body = None

    elig_verdict = interpret_eligibility(elig_status, elig_body)
    print(f"[Step 1] Eligibility  -> HTTP {elig_status}")
    print(f"         {elig_verdict}")

    report: dict = {
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "eligibility": {
            "url": elig_url,
            "status": elig_status,
            "body": elig_body,
            "verdict": elig_verdict,
        },
    }

    if not eligibility_only:
        payload, trace_id, span_id = build_synthetic_otlp_payload(agent_id, agent_name, user_id)
        traces_url = f"{OBSERVABILITY_BASE}/tenants/{tenant_id}/otlp/agents/{agent_id}/traces?api-version=1"
        tr_res = graph_request("POST", traces_url, headers, payload, timeout=25)
        tr_status = int(tr_res.get("status") or 0)
        tr_body = tr_res.get("body")
        if tr_body == {}:
            tr_body = None

        tr_verdict, sink_notes = interpret_trace_response(tr_status, tr_body)
        print(f"[Step 2] OTLP Traces  -> HTTP {tr_status} (traceId={trace_id}, spanId={span_id})")
        if sink_notes:
            print(f"         Sinks: {', '.join(sink_notes)}")
        print(f"         {tr_verdict}")

        report["otlp_trace_probe"] = {
            "url": traces_url,
            "trace_id": trace_id,
            "span_id": span_id,
            "status": tr_status,
            "body": tr_body,
            "sinks": sink_notes,
            "verdict": tr_verdict,
        }

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Probe Agent 365 OpenTelemetry eligibility and OTLP/HTTP+JSON span routing (UC-11).")
    parser.add_argument("--agent-id", help="Agent appId in the OTLP URL (defaults to A365_CLIENT_ID)")
    parser.add_argument("--agent-name", default="Agent365-Eval-Probe", help="gen_ai.agent.name attribute on synthetic span")
    parser.add_argument("--user-id", help="Optional Entra user object ID for user.id span attribute")
    parser.add_argument("--eligibility-only", action="store_true", help="Only query tenant eligibility without posting a synthetic span")
    parser.add_argument("--out", default="uc11-otel-evidence.json", help="Path to write JSON evidence report")
    args = parser.parse_args()

    load_dotenv()
    tenant_id = os.environ["A365_TENANT_ID"]
    agent_id = args.agent_id or os.environ["A365_CLIENT_ID"]

    token = get_graph_token(OBSERVABILITY_SCOPE)
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json", "Content-Type": "application/json"}

    report = run_otel_probe(
        tenant_id,
        agent_id,
        headers,
        agent_name=args.agent_name,
        user_id=args.user_id,
        eligibility_only=args.eligibility_only,
    )

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"Saved UC-11 OTel evidence to {args.out}")


if __name__ == "__main__":
    main()
