#!/usr/bin/env python3
"""One-command single-tenant Entra ID app bootstrap for the Agent 365 Eval Kit.

Creates (or updates with --reuse-existing) a certificate-backed single-tenant Entra
app registration inside your own tenant, attaches exact application role IDs from
permissions.json (Microsoft Graph + Agent 365 Observability Service), uploads the
public X.509 certificate, grants admin consent via Graph appRoleAssignments (with
automatic one-click browser URL fallback), writes .env, and verifies token minting.
"""
import argparse
import base64
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

AZ_BIN: str | None = None


def run_az(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    assert AZ_BIN is not None
    cmd = [AZ_BIN, *args]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        err = proc.stderr.strip()
        if any(k in err.lower() for k in ("authorization_requestdenied", "insufficient privileges", "forbidden", "403", "access is denied")):
            print("\n[NO PERMISSION] Your Entra account cannot register applications or grant admin consent.")
            print("IAM Handoff (no Global Administrator required):")
            print("  1. Register app: Cloud Application Administrator or Application Administrator runs `python3 bootstrap_app.py --browser-consent`")
            print("  2. Approve consent: Privileged Role Administrator (15-min PIM) opens the generated consent link and clicks Accept")
            print("  3. Optional UC-20: Privileged Role Administrator assigns Compliance Administrator to the app service principal")
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{err}")
    return proc


def az_graph_json(
    method: str,
    path: str,
    body: dict | None = None,
    *,
    check: bool = True,
) -> tuple[bool, dict | str]:
    url = path if path.startswith("https://") else f"https://graph.microsoft.com/v1.0{path}"
    args = ["rest", "--method", method, "--url", url, "--headers", "Content-Type=application/json"]
    if body is not None:
        args.extend(["--body", json.dumps(body)])
    proc = run_az(args, check=check)
    if proc.returncode != 0:
        return False, proc.stderr.strip() or proc.stdout.strip()
    text = proc.stdout.strip()
    if not text:
        return True, {}
    try:
        return True, json.loads(text)
    except json.JSONDecodeError:
        return True, text


def generate_self_signed_cert(cert_dir: Path, common_name: str, days: int) -> tuple[Path, Path, bytes]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cert_dir, 0o700)
    except OSError:
        pass
    cert_path = cert_dir / "app-cert.pem"
    key_path = cert_dir / "app-key.pem"

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .sign(key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_path.write_bytes(cert_pem)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as kf:
        kf.write(key_pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return cert_path.resolve(), key_path.resolve(), cert_der


def ensure_service_principal(app_id: str, *, create_if_missing: bool = True) -> dict | None:
    flt = urllib.parse.quote(f"appId eq '{app_id}'")
    ok, res = az_graph_json("GET", f"/servicePrincipals?$filter={flt}&$select=id,appId,displayName,appRoles", check=False)
    if ok and isinstance(res, dict) and res.get("value"):
        return res["value"][0]
    if not create_if_missing:
        return None
    for attempt in range(8):
        ok, sp = az_graph_json("POST", "/servicePrincipals", {"appId": app_id}, check=False)
        if ok and isinstance(sp, dict) and sp.get("id"):
            return sp
        err_text = str(sp)
        if attempt < 7 and any(k in err_text for k in ("NoBackingApplicationObject", "404", "409", "Request_ResourceNotFound")):
            time.sleep(2.5)
            ok2, res2 = az_graph_json("GET", f"/servicePrincipals?$filter={flt}&$select=id,appId,displayName,appRoles", check=False)
            if ok2 and isinstance(res2, dict) and res2.get("value"):
                return res2["value"][0]
            continue
        return None
    return None


def resolve_app_roles(
    resource_app_id: str,
    desired_names: list[str],
    *,
    create_sp_if_missing: bool = False,
) -> tuple[str | None, list[dict], list[str]]:
    sp = ensure_service_principal(resource_app_id, create_if_missing=create_sp_if_missing)
    if not sp or "appRoles" not in sp:
        return None, [], list(desired_names)

    role_map = {
        r.get("value"): r.get("id")
        for r in sp.get("appRoles", [])
        if r.get("isEnabled") and "Application" in (r.get("allowedMemberTypes") or [])
    }
    found, missing = [], []
    for name in desired_names:
        role_id = role_map.get(name)
        if role_id:
            found.append({"id": role_id, "type": "Role", "_name": name})
        else:
            missing.append(name)
    return sp["id"], found, missing


def find_apps_by_display_name(display_name: str) -> list[dict]:
    escaped = display_name.replace("'", "''")
    flt = urllib.parse.quote(f"displayName eq '{escaped}'")
    ok, res = az_graph_json("GET", f"/applications?$filter={flt}&$select=id,appId,displayName", check=True)
    if ok and isinstance(res, dict):
        return res.get("value", [])
    return []


def grant_app_roles(sp_id: str, grants: list[tuple[str, str, str]]) -> tuple[int, list[str]]:
    """Assign each (resource_sp_id, role_id, role_name) via Graph appRoleAssignments."""
    granted = 0
    failed: list[str] = []
    for resource_sp_id, role_id, role_name in grants:
        payload = {"principalId": sp_id, "resourceId": resource_sp_id, "appRoleId": role_id}
        assigned = False
        last_err = ""
        for attempt in range(4):
            ok, resp = az_graph_json("POST", f"/servicePrincipals/{sp_id}/appRoleAssignments", payload, check=False)
            if ok:
                assigned = True
                break
            last_err = str(resp)
            if "Permission being assigned already exists" in last_err or "already exists" in last_err.lower():
                assigned = True
                break
            if attempt < 3 and any(k in last_err for k in ("Request_ResourceNotFound", "404", "does not exist")):
                time.sleep(2.5)
                continue
            break
        if assigned:
            granted += 1
        else:
            failed.append(f"{role_name}: {last_err.splitlines()[0] if last_err else 'denied'}")
    return granted, failed


def main() -> None:
    global AZ_BIN
    parser = argparse.ArgumentParser(description="Bootstrap a single-tenant certificate-backed Entra app for Agent 365 evaluation.")
    parser.add_argument("--display-name", default="Agent365-Eval-Kit", help="Entra application display name")
    parser.add_argument("--tenant-id", help="Override target Entra tenant GUID (defaults to active az login tenant)")
    parser.add_argument("--with-write", action="store_true", help="Also request ReadWrite Graph roles (only needed for bulk_assign_owners.py --apply or policy writes)")
    parser.add_argument("--full", action="store_true", help="Deprecated alias (all 16 read-only Graph roles are now included by default)")
    parser.add_argument("--no-otel", action="store_true", help="Skip requesting Agent365.Observability.OtelWrite")
    parser.add_argument("--cert-dir", default=".a365-certs", help="Directory to store generated X.509 certificate and private key")
    parser.add_argument("--cert-days", type=int, default=365, help="Self-signed certificate validity in days")
    parser.add_argument("--reuse-existing", action="store_true", help="Update cert and roles on an existing app with the same --display-name")
    parser.add_argument("--delete", action="store_true", help="Delete the Entra app matching --display-name (clean teardown after PoC)")
    parser.add_argument("--browser-consent", action="store_true", help="Print the tenant-scoped admin consent URL instead of granting via Graph")
    parser.add_argument("--skip-verify", action="store_true", help="Skip the post-bootstrap token minting check")
    parser.add_argument("--dry-run", action="store_true", help="Preview resolved permissions without creating Entra objects")
    args = parser.parse_args()

    AZ_BIN = shutil.which("az") or shutil.which("az.cmd")
    if not AZ_BIN:
        sys.exit("ERROR: Azure CLI ('az') is required. Install from https://learn.microsoft.com/cli/azure/install-azure-cli and run 'az login --allow-no-subscriptions'.")

    acct = run_az(["account", "show", "--output", "json"], check=False)
    if acct.returncode != 0:
        sys.exit(
            "ERROR: Not logged into Azure CLI. Run:\n"
            "  az login --tenant <your-tenant-guid> --allow-no-subscriptions\n"
            "as a Global Admin or Cloud Application Admin, then re-run."
        )
    account_info = json.loads(acct.stdout)
    tenant_id = args.tenant_id or account_info.get("tenantId") or account_info.get("homeTenantId")
    if not tenant_id:
        sys.exit("ERROR: Could not determine tenantId from 'az account show'. Pass --tenant-id <your-tenant-guid>.")

    existing_apps = find_apps_by_display_name(args.display_name)
    if args.delete:
        if not existing_apps:
            print(f"No Entra app found with displayName '{args.display_name}'. Nothing to delete.")
            return
        for app in existing_apps:
            az_graph_json("DELETE", f"/applications/{app['id']}", check=True)
            print(f"Deleted Entra app '{app['displayName']}' (appId={app['appId']}, objectId={app['id']})")
        return

    if existing_apps and not args.reuse_existing and not args.dry_run:
        ids = ", ".join(a["appId"] for a in existing_apps)
        sys.exit(
            f"ERROR: Entra app '{args.display_name}' already exists (appId={ids}).\n"
            "Pass --reuse-existing to rotate its cert and refresh roles, --display-name <new-name> for a separate app, or --delete to remove it."
        )

    repo_dir = Path(__file__).resolve().parent
    perms = json.loads((repo_dir / "permissions.json").read_text(encoding="utf-8"))
    graph_resource = perms["microsoft_graph_resource"]
    graph_roles = list(perms["readonly_eval_roles"])
    if args.with_write:
        for role_name in perms["optional_write_roles"]:
            if role_name not in graph_roles:
                graph_roles.append(role_name)

    required_resource_access = []
    role_grants: list[tuple[str, str, str]] = []

    graph_sp_id, graph_found, graph_missing = resolve_app_roles(graph_resource, graph_roles, create_sp_if_missing=False)
    if graph_found and graph_sp_id:
        required_resource_access.append(
            {
                "resourceAppId": graph_resource,
                "resourceAccess": [{"id": r["id"], "type": "Role"} for r in graph_found],
            }
        )
        for r in graph_found:
            role_grants.append((graph_sp_id, r["id"], r["_name"]))

    otel_missing: list[str] = []
    otel_found: list[dict] = []
    if not args.no_otel:
        otel_resource = perms["agent365_observability_resource"]
        otel_sp_id, otel_found, otel_missing = resolve_app_roles(
            otel_resource,
            perms["agent365_observability_roles"],
            create_sp_if_missing=not args.dry_run,
        )
        if otel_found and otel_sp_id:
            required_resource_access.append(
                {
                    "resourceAppId": otel_resource,
                    "resourceAccess": [{"id": r["id"], "type": "Role"} for r in otel_found],
                }
            )
            for r in otel_found:
                role_grants.append((otel_sp_id, r["id"], r["_name"]))

    mode = "READ-WRITE (--with-write)" if args.with_write else "READ-ONLY (default, zero write roles)"
    print(f"Target tenant: {tenant_id} | Mode: {mode}")
    print(f"Resolved Microsoft Graph roles ({len(graph_found)}): {[r['_name'] for r in graph_found]}")
    if graph_missing:
        print(f"WARN: Graph roles not found in tenant: {graph_missing}")
    if not args.no_otel:
        print(f"Resolved Agent 365 Observability roles ({len(otel_found)}): {[r['_name'] for r in otel_found]}")
        if otel_missing:
            print(f"WARN: Observability roles not found (Agent 365 Observability SP may not be provisioned yet): {otel_missing}")

    if args.dry_run:
        if existing_apps:
            print(f"NOTE: Existing app '{args.display_name}' found (appId={existing_apps[0]['appId']}); pass --reuse-existing to update it.")
        print("DRY RUN: No Entra objects, certificates, or .env files were created.")
        return

    cert_dir_path = repo_dir / args.cert_dir
    existing_cert = cert_dir_path / "app-cert.pem"
    existing_key = cert_dir_path / "app-key.pem"
    if args.reuse_existing and existing_cert.is_file() and existing_key.is_file():
        cert_path = existing_cert.resolve()
        key_path = existing_key.resolve()
        cert_der = x509.load_pem_x509_certificate(cert_path.read_bytes()).public_bytes(serialization.Encoding.DER)
        print(f"Reusing existing local X.509 keypair: {cert_path}")
    else:
        cert_path, key_path, cert_der = generate_self_signed_cert(cert_dir_path, args.display_name, args.cert_days)
        print(f"Generated X.509 keypair: {cert_path} (private key: {key_path})")

    key_cred = {
        "type": "AsymmetricX509Cert",
        "usage": "Verify",
        "displayName": f"{args.display_name}-cert",
        "key": base64.b64encode(cert_der).decode("ascii"),
    }

    if existing_apps and args.reuse_existing:
        app = existing_apps[0]
        app_id = app["appId"]
        app_object_id = app["id"]
        az_graph_json(
            "PATCH",
            f"/applications/{app_object_id}",
            {"requiredResourceAccess": required_resource_access, "keyCredentials": [key_cred]},
            check=True,
        )
        print(f"Updated existing single-tenant Entra app: {args.display_name} (appId={app_id}, objectId={app_object_id})")
    else:
        app_payload = {
            "displayName": args.display_name,
            "signInAudience": "AzureADMyOrg",
            "requiredResourceAccess": required_resource_access,
            "keyCredentials": [key_cred],
        }
        _, app = az_graph_json("POST", "/applications", app_payload, check=True)
        assert isinstance(app, dict)
        app_id = app["appId"]
        app_object_id = app["id"]
        print(f"Created single-tenant Entra app: {args.display_name} (appId={app_id}, objectId={app_object_id})")

    sp = ensure_service_principal(app_id, create_if_missing=True)
    if not sp:
        sys.exit(f"ERROR: Could not create or locate Enterprise Application (servicePrincipal) for appId={app_id}.")
    sp_id = sp["id"]
    print(f"Enterprise Application ready (servicePrincipal id={sp_id})")

    consent_url = f"https://login.microsoftonline.com/{tenant_id}/adminconsent?client_id={app_id}"
    if args.browser_consent:
        print(f"Open this URL as a tenant admin to grant consent in one click:\n  {consent_url}")
    else:
        print(f"Granting {len(role_grants)} application role assignment(s) via Microsoft Graph...")
        granted, failed = grant_app_roles(sp_id, role_grants)
        if not failed:
            print(f"Admin consent granted for all {granted}/{len(role_grants)} application roles.")
        else:
            print(f"WARN: Granted {granted}/{len(role_grants)} roles; {len(failed)} failed (common with PIM or non-Global Admin callers):")
            for item in failed[:5]:
                print(f"  - {item}")
            print(f"Open this URL as a tenant admin to grant remaining consent in one click:\n  {consent_url}")

    env_path = repo_dir / ".env"
    env_path.write_text(
        f'A365_TENANT_ID="{tenant_id}"\n'
        f'A365_CLIENT_ID="{app_id}"\n'
        f'A365_CERT_PATH="{cert_path}"\n'
        f'A365_KEY_PATH="{key_path}"\n',
        encoding="utf-8",
    )
    print(f"Wrote {env_path}")

    if not args.browser_consent and not args.skip_verify:
        print("Waiting 8s for Entra certificate and role replication, then verifying token minting...")
        time.sleep(8)
        sys.path.insert(0, str(repo_dir))
        import graph_auth

        os.environ["A365_TENANT_ID"] = tenant_id
        os.environ["A365_CLIENT_ID"] = app_id
        os.environ["A365_CERT_PATH"] = str(cert_path)
        os.environ["A365_KEY_PATH"] = str(key_path)
        verified = False
        last_exc: Exception | None = None
        for attempt in range(4):
            try:
                graph_auth.get_graph_token("https://graph.microsoft.com/.default")
                verified = True
                break
            except Exception as exc:
                last_exc = exc
                time.sleep(4)
        if verified:
            print("Verified: certificate-backed Microsoft Graph token minted cleanly.")
        else:
            print(f"WARN: Token verification did not succeed yet (Entra replication can take 30-60s): {last_exc}")

    print("\nNext commands:")
    print("  python3 eval_a365.py --probe-otel --out evidence.json")
    print(f"  python3 bootstrap_app.py --delete --display-name \"{args.display_name}\"  # optional PoC teardown")


if __name__ == "__main__":
    main()
