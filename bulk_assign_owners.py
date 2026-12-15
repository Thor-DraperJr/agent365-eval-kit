#!/usr/bin/env python3
"""Audit ownerless/sponsorless Entra Agent Identities, classify origin, and bulk-assign a target Entra user."""
from __future__ import annotations

import argparse
import csv
import time
from graph_auth import get_graph_token, graph_batch, graph_get_all

BASE = "https://graph.microsoft.com/beta"


def fetch_all(url: str, headers: dict[str, str]) -> list[dict]:
    res = graph_get_all(url, headers, timeout=30)
    if res["status"] != 200 or not isinstance(res.get("body"), dict):
        raise RuntimeError(f"Graph GET failed (HTTP {res['status']}) for {url}: {str(res.get('body'))[:400]}")
    return list(res["body"].get("value") or [])


def classify_origin(display_name: str, bp_name: str) -> str:
    dn = (display_name or "").lower()
    bp = (bp_name or "").lower()
    if "copilot studio" in dn:
        return "Microsoft Copilot Studio (first-party blueprint)"
    if "securitycopilot" in dn or "security copilot" in dn:
        return "Microsoft Security Copilot (first-party blueprint)"
    if "foundry" in dn or "ai-project" in dn or "foundry" in bp:
        return "Azure AI Foundry project"
    return f"Custom blueprint ({bp_name})"


def audit_agent_assignments(
    agents: list[dict],
    bps: dict[str, str],
    headers: dict[str, str],
    *,
    cosponsor_group_id: str | None = None,
    batch_size: int = 20,
    max_workers: int = 4,
) -> dict:
    """Audit /owners and /sponsors for all agents via Microsoft Graph $batch with 429 retry."""
    batch_reqs: list[dict] = []
    for idx, a in enumerate(agents):
        aid = a.get("id")
        bp_name = bps.get(a.get("agentIdentityBlueprintId") or "", a.get("agentIdentityBlueprintId") or "unknown")
        a["_origin"] = classify_origin(a.get("displayName") or "", bp_name)
        if not aid:
            continue
        batch_reqs.append({
            "id": f"o{idx}",
            "method": "GET",
            "url": f"/servicePrincipals/{aid}/owners?$select=id,userPrincipalName,displayName",
        })
        batch_reqs.append({
            "id": f"s{idx}",
            "method": "GET",
            "url": f"/servicePrincipals/{aid}/sponsors?$select=id,userPrincipalName,displayName",
        })

    batch_res = graph_batch(
        batch_reqs,
        headers,
        api_version="beta",
        batch_size=batch_size,
        max_workers=max_workers,
    )

    missing_owner: list[dict] = []
    missing_sponsor: list[dict] = []
    missing_cosponsor_group: list[dict] = []
    errors: list[dict] = []

    for idx, a in enumerate(agents):
        aid = a.get("id")
        if not aid:
            continue
        r_own = batch_res.get(f"o{idx}", {"status": 0, "body": "Missing batch response"})
        r_spn = batch_res.get(f"s{idx}", {"status": 0, "body": "Missing batch response"})

        if r_own["status"] != 200 or not isinstance(r_own.get("body"), dict):
            errors.append({"agent_id": aid, "endpoint": "owners", "status": r_own["status"], "body": r_own.get("body")})
            a["_owners"] = []
        else:
            own_vals = r_own["body"].get("value") or []
            a["_owners"] = [
                o.get("userPrincipalName") or o.get("displayName") or o.get("id") or ""
                for o in own_vals
            ]
            if not own_vals:
                missing_owner.append(a)

        if r_spn["status"] != 200 or not isinstance(r_spn.get("body"), dict):
            errors.append({"agent_id": aid, "endpoint": "sponsors", "status": r_spn["status"], "body": r_spn.get("body")})
            a["_sponsors"] = []
        else:
            spn_vals = r_spn["body"].get("value") or []
            a["_sponsors"] = [
                s.get("userPrincipalName") or s.get("displayName") or s.get("id") or ""
                for s in spn_vals
            ]
            if not spn_vals:
                missing_sponsor.append(a)
            if cosponsor_group_id and not any(s.get("id") == cosponsor_group_id for s in spn_vals):
                missing_cosponsor_group.append(a)

    return {
        "missing_owner": missing_owner,
        "missing_sponsor": missing_sponsor,
        "missing_cosponsor_group": missing_cosponsor_group,
        "errors": errors,
    }


def export_audit_csv(
    agents: list[dict],
    csv_path: str,
    missing_owner: list[dict],
    missing_sponsor: list[dict],
) -> int:
    """Write a full inventory CSV of all agents (owned and ownerless) with current owners/sponsors."""
    mo_ids = {a.get("id") for a in missing_owner}
    ms_ids = {a.get("id") for a in missing_sponsor}
    fields = [
        "id",
        "displayName",
        "accountEnabled",
        "createdDateTime",
        "origin",
        "owners",
        "sponsors",
        "needs_owner",
        "needs_sponsor",
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for a in agents:
            aid = a.get("id") or ""
            writer.writerow({
                "id": aid,
                "displayName": a.get("displayName") or "",
                "accountEnabled": a.get("accountEnabled"),
                "createdDateTime": a.get("createdDateTime") or "",
                "origin": a.get("_origin") or "",
                "owners": "; ".join(a.get("_owners") or []),
                "sponsors": "; ".join(a.get("_sponsors") or []),
                "needs_owner": aid in mo_ids,
                "needs_sponsor": aid in ms_ids,
            })
    return len(agents)


def apply_assignments(
    *,
    missing_owner: list[dict],
    missing_sponsor: list[dict],
    missing_cosponsor_group: list[dict],
    headers: dict[str, str],
    target_user_id: str | None = None,
    cosponsor_group_id: str | None = None,
    owners_only: bool = False,
    sponsors_only: bool = False,
    batch_size: int = 20,
    max_workers: int = 4,
) -> dict:
    """Execute owner/sponsor /$ref POST writes via Microsoft Graph $batch with per-item 429 retry."""
    write_reqs: list[dict] = []
    meta: dict[str, tuple[str, dict]] = {}
    json_headers = {"Content-Type": "application/json"}

    if target_user_id and not sponsors_only:
        for idx, a in enumerate(missing_owner):
            rid = f"wo{idx}"
            write_reqs.append({
                "id": rid,
                "method": "POST",
                "url": f"/servicePrincipals/{a['id']}/owners/$ref",
                "headers": json_headers,
                "body": {"@odata.id": f"https://graph.microsoft.com/v1.0/directoryObjects/{target_user_id}"},
            })
            meta[rid] = ("POST /owners/$ref", a)

    if target_user_id and not owners_only:
        for idx, a in enumerate(missing_sponsor):
            rid = f"ws{idx}"
            write_reqs.append({
                "id": rid,
                "method": "POST",
                "url": f"/servicePrincipals/{a['id']}/microsoft.graph.agentIdentity/sponsors/$ref",
                "headers": json_headers,
                "body": {"@odata.id": f"https://graph.microsoft.com/v1.0/users/{target_user_id}"},
            })
            meta[rid] = ("POST /sponsors/$ref", a)

    if cosponsor_group_id:
        for idx, a in enumerate(missing_cosponsor_group):
            rid = f"wg{idx}"
            write_reqs.append({
                "id": rid,
                "method": "POST",
                "url": f"/servicePrincipals/{a['id']}/microsoft.graph.agentIdentity/sponsors/$ref",
                "headers": json_headers,
                "body": {"@odata.id": f"https://graph.microsoft.com/v1.0/groups/{cosponsor_group_id}"},
            })
            meta[rid] = ("POST /sponsors/$ref (group)", a)

    if not write_reqs:
        return {"succeeded": 0, "failed": []}

    batch_res = graph_batch(
        write_reqs,
        headers,
        api_version="beta",
        batch_size=batch_size,
        max_workers=max_workers,
    )

    succeeded = 0
    failed: list[dict] = []
    for req in write_reqs:
        rid = req["id"]
        label, agent = meta[rid]
        sub = batch_res.get(rid, {"status": 0, "body": "Missing batch response"})
        st = int(sub.get("status") or 0)
        if 200 <= st < 300:
            succeeded += 1
            print(f"  -> {label} ({agent['displayName']}) HTTP {st}")
        else:
            failed.append({"agent_id": agent["id"], "displayName": agent.get("displayName"), "op": label, "status": st, "body": sub.get("body")})
            print(f"  -> FAILED {label} ({agent['displayName']}) HTTP {st}: {str(sub.get('body'))[:200]}")

    return {"succeeded": succeeded, "failed": failed}


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit and bulk-assign owners/sponsors for Entra Agent Identities.")
    parser.add_argument("--target-user-id", help="Entra User Object ID to assign to missing /owners and /sponsors")
    parser.add_argument("--cosponsor-group-id", help="Entra Microsoft 365 or dynamic Group Object ID (e.g. AI-Governance-Ops) to bind as cosponsor on /sponsors")
    parser.add_argument("--apply", action="store_true", help="Write changes (default is dry-run)")
    parser.add_argument("--owners-only", action="store_true", help="Only backfill missing /owners")
    parser.add_argument("--sponsors-only", action="store_true", help="Only backfill missing /sponsors")
    parser.add_argument("--csv", help="Write full agent inventory (owned and ownerless) to a CSV file")
    args = parser.parse_args()
    if args.apply and not args.target_user_id and not args.cosponsor_group_id:
        parser.error("--apply requires --target-user-id, --cosponsor-group-id, or both.")

    token = get_graph_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}

    bps = {
        b["appId"]: b["displayName"]
        for b in fetch_all(
            f"{BASE}/applications/microsoft.graph.agentIdentityBlueprint?$select=id,appId,displayName&$top=999",
            headers,
        )
    }

    agents = fetch_all(
        f"{BASE}/servicePrincipals/microsoft.graph.agentIdentity?$select=id,displayName,accountEnabled,createdDateTime,agentIdentityBlueprintId&$top=999",
        headers,
    )

    audit = audit_agent_assignments(agents, bps, headers, cosponsor_group_id=args.cosponsor_group_id)
    missing_owner = audit["missing_owner"]
    missing_sponsor = audit["missing_sponsor"]
    missing_grp = audit["missing_cosponsor_group"]
    audit_errors = audit["errors"]

    print(
        f"Total agents: {len(agents)} | Missing owner: {len(missing_owner)} | "
        f"Missing sponsor: {len(missing_sponsor)} | Audit errors: {len(audit_errors)}"
    )

    if args.csv:
        rows = export_audit_csv(agents, args.csv, missing_owner, missing_sponsor)
        print(f"Wrote {rows} agent(s) to {args.csv}")

    show_owner_gaps = not args.sponsors_only and (bool(args.target_user_id) or not args.cosponsor_group_id)
    show_sponsor_gaps = not args.owners_only and (bool(args.target_user_id) or not args.cosponsor_group_id)

    if show_owner_gaps:
        for a in missing_owner:
            print(f"[MISSING OWNER]   {a['displayName']} | origin={a['_origin']} | id={a['id']}")

    if show_sponsor_gaps:
        for a in missing_sponsor:
            print(f"[MISSING SPONSOR] {a['displayName']} | origin={a['_origin']} | id={a['id']}")

    if args.cosponsor_group_id:
        assigned = len(agents) - len(missing_grp)
        print(f"Cosponsor group {args.cosponsor_group_id}: {assigned}/{len(agents)} assigned ({len(missing_grp)} missing)")
        for a in missing_grp:
            print(f"[MISSING COSPONSOR GROUP] {a['displayName']} | origin={a['_origin']} | id={a['id']}")

    if args.apply:
        result = apply_assignments(
            missing_owner=missing_owner,
            missing_sponsor=missing_sponsor,
            missing_cosponsor_group=missing_grp,
            headers=headers,
            target_user_id=args.target_user_id,
            cosponsor_group_id=args.cosponsor_group_id,
            owners_only=args.owners_only,
            sponsors_only=args.sponsors_only,
        )
        if result["failed"]:
            raise RuntimeError(f"{len(result['failed'])} Graph assignment(s) failed; see output above.")
        print(f"Applied {result['succeeded']} assignment(s). Waiting 10s for Entra directory replication...")
        time.sleep(10)
        print("Done. Re-run without --apply to verify 0 remaining gaps.")


if __name__ == "__main__":
    main()
