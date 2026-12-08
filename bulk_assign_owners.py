#!/usr/bin/env python3
"""Audit ownerless/sponsorless Agent Identities and bulk-assign a target Entra user."""
import argparse
import time
import requests
from graph_auth import get_graph_token

BASE = "https://graph.microsoft.com/beta"


def main() -> None:
    parser = argparse.ArgumentParser(description="Find and bulk-assign owners/sponsors for Entra Agent Identities.")
    parser.add_argument("--target-user-id", required=True, help="Entra User Object ID to assign")
    parser.add_argument("--apply", action="store_true", help="Write changes (default is dry-run)")
    args = parser.parse_args()

    token = get_graph_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json"}

    agents = requests.get(
        f"{BASE}/servicePrincipals/microsoft.graph.agentIdentity?$select=id,displayName,accountEnabled",
        headers=headers,
        timeout=20,
    ).json().get("value", [])

    missing_owner, missing_sponsor = [], []
    for a in agents:
        aid = a["id"]
        owners = requests.get(f"{BASE}/servicePrincipals/{aid}/owners?$select=id", headers=headers, timeout=20).json().get("value", [])
        sponsors = requests.get(f"{BASE}/servicePrincipals/{aid}/sponsors?$select=id", headers=headers, timeout=20).json().get("value", [])
        if not owners:
            missing_owner.append(a)
        if not sponsors:
            missing_sponsor.append(a)

    print(f"Total agents: {len(agents)} | Missing owner: {len(missing_owner)} | Missing sponsor: {len(missing_sponsor)}")

    for a in missing_owner:
        print(f"[OWNER]   {a['displayName']} ({a['id']}) -> {args.target_user_id}")
        if args.apply:
            r = requests.post(
                f"{BASE}/servicePrincipals/{a['id']}/owners/$ref",
                headers=headers,
                json={"@odata.id": f"https://graph.microsoft.com/v1.0/directoryObjects/{args.target_user_id}"},
                timeout=20,
            )
            r.raise_for_status()

    for a in missing_sponsor:
        print(f"[SPONSOR] {a['displayName']} ({a['id']}) -> {args.target_user_id}")
        if args.apply:
            r = requests.post(
                f"{BASE}/servicePrincipals/{a['id']}/microsoft.graph.agentIdentity/sponsors/$ref",
                headers=headers,
                json={"@odata.id": f"https://graph.microsoft.com/v1.0/users/{args.target_user_id}"},
                timeout=20,
            )
            r.raise_for_status()

    if args.apply:
        print("Waiting 3s for Entra directory replication...")
        time.sleep(3)
        print("Done. Re-run without --apply to verify 0 remaining gaps.")


if __name__ == "__main__":
    main()
