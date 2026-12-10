#!/usr/bin/env python3
"""Audit ownerless/sponsorless Entra Agent Identities, classify origin, and bulk-assign a target Entra user."""
import argparse
import time
import requests
from graph_auth import get_graph_token

BASE = "https://graph.microsoft.com/beta"


def graph_get_all(url: str, headers: dict) -> list[dict]:
    items: list[dict] = []
    next_url: str | None = url
    while next_url:
        r = requests.get(next_url, headers=headers, timeout=20)
        if not r.ok:
            raise RuntimeError(f"Graph GET failed (HTTP {r.status_code}) for {next_url}: {r.text[:400]}")
        data = r.json()
        items.extend(data.get("value", []))
        next_url = data.get("@odata.nextLink")
    return items


def classify_origin(display_name: str, bp_name: str) -> str:
    dn = display_name.lower()
    bp = (bp_name or "").lower()
    if "copilot studio" in dn:
        return "Microsoft Copilot Studio (first-party blueprint)"
    if "securitycopilot" in dn or "security copilot" in dn:
        return "Microsoft Security Copilot (first-party blueprint)"
    if "foundry" in dn or "ai-project" in dn or "foundry" in bp:
        return "Azure AI Foundry project"
    return f"Custom blueprint ({bp_name})"


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit and bulk-assign owners/sponsors for Entra Agent Identities.")
    parser.add_argument("--target-user-id", help="Entra User Object ID to assign to missing /owners and /sponsors")
    parser.add_argument("--cosponsor-group-id", help="Entra Microsoft 365 or dynamic Group Object ID (e.g. AI-Governance-Ops) to bind as cosponsor on /sponsors")
    parser.add_argument("--apply", action="store_true", help="Write changes (default is dry-run)")
    parser.add_argument("--owners-only", action="store_true", help="Only backfill missing /owners")
    parser.add_argument("--sponsors-only", action="store_true", help="Only backfill missing /sponsors")
    args = parser.parse_args()
    if not args.target_user_id and not args.cosponsor_group_id:
        parser.error("Provide --target-user-id, --cosponsor-group-id, or both.")

    token = get_graph_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}

    bps = {
        b["appId"]: b["displayName"]
        for b in graph_get_all(
            f"{BASE}/applications/microsoft.graph.agentIdentityBlueprint?$select=id,appId,displayName&$top=999",
            headers,
        )
    }

    agents = graph_get_all(
        f"{BASE}/servicePrincipals/microsoft.graph.agentIdentity?$select=id,displayName,accountEnabled,createdDateTime,agentIdentityBlueprintId&$top=999",
        headers,
    )

    missing_owner, missing_sponsor = [], []
    for a in agents:
        aid = a["id"]
        owners = graph_get_all(f"{BASE}/servicePrincipals/{aid}/owners?$select=id,userPrincipalName,displayName", headers)
        sponsors = graph_get_all(f"{BASE}/servicePrincipals/{aid}/sponsors?$select=id,userPrincipalName,displayName", headers)
        bp_name = bps.get(a.get("agentIdentityBlueprintId"), a.get("agentIdentityBlueprintId") or "unknown")
        origin = classify_origin(a["displayName"], bp_name)
        a["_origin"] = origin
        if not owners:
            missing_owner.append(a)
        if not sponsors:
            missing_sponsor.append(a)

    print(f"Total agents: {len(agents)} | Missing owner: {len(missing_owner)} | Missing sponsor: {len(missing_sponsor)}")

    if args.target_user_id and not args.sponsors_only:
        for a in missing_owner:
            print(f"[MISSING OWNER]   {a['displayName']} | origin={a['_origin']} | id={a['id']}")
            if args.apply:
                r = requests.post(
                    f"{BASE}/servicePrincipals/{a['id']}/owners/$ref",
                    headers=headers,
                    json={"@odata.id": f"https://graph.microsoft.com/v1.0/directoryObjects/{args.target_user_id}"},
                    timeout=20,
                )
                r.raise_for_status()
                print(f"  -> POST /owners/$ref HTTP {r.status_code}")

    if args.target_user_id and not args.owners_only:
        for a in missing_sponsor:
            print(f"[MISSING SPONSOR] {a['displayName']} | origin={a['_origin']} | id={a['id']}")
            if args.apply:
                r = requests.post(
                    f"{BASE}/servicePrincipals/{a['id']}/microsoft.graph.agentIdentity/sponsors/$ref",
                    headers=headers,
                    json={"@odata.id": f"https://graph.microsoft.com/v1.0/users/{args.target_user_id}"},
                    timeout=20,
                )
                r.raise_for_status()
                print(f"  -> POST /sponsors/$ref HTTP {r.status_code}")

    if args.cosponsor_group_id:
        missing_grp = []
        for a in agents:
            spn = graph_get_all(f"{BASE}/servicePrincipals/{a['id']}/microsoft.graph.agentIdentity/sponsors?$select=id", headers)
            if not any(s.get("id") == args.cosponsor_group_id for s in spn):
                missing_grp.append(a)
        print(f"Cosponsor group {args.cosponsor_group_id}: {len(agents) - len(missing_grp)}/{len(agents)} assigned ({len(missing_grp)} missing)")
        for a in missing_grp:
            print(f"[MISSING COSPONSOR GROUP] {a['displayName']} | origin={a['_origin']} | id={a['id']}")
            if args.apply:
                r = requests.post(
                    f"{BASE}/servicePrincipals/{a['id']}/microsoft.graph.agentIdentity/sponsors/$ref",
                    headers=headers,
                    json={"@odata.id": f"https://graph.microsoft.com/v1.0/groups/{args.cosponsor_group_id}"},
                    timeout=20,
                )
                r.raise_for_status()
                print(f"  -> POST /sponsors/$ref (group) HTTP {r.status_code}")

    if args.apply:
        print("Waiting 10s for Entra directory replication...")
        time.sleep(10)
        print("Done. Re-run without --apply to verify 0 remaining gaps.")


if __name__ == "__main__":
    main()
