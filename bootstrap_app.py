#!/usr/bin/env python3
"""One-command single-tenant Entra ID app bootstrap for the Agent 365 Eval Kit.

Creates a certificate-backed single-tenant Entra app registration inside your own
tenant, attaches exact application role IDs from permissions.json (Microsoft Graph +
Agent 365 Observability Service), uploads the public X.509 certificate, triggers
admin consent (CLI or tenant-scoped browser URL), and writes .env.
"""
import argparse
import base64
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def run_az(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    cmd = ["az", *args]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr.strip()}")
    return proc


def az_graph_json(method: str, path: str, body: dict | None = None, *, check: bool = True) -> dict | None:
    url = path if path.startswith("https://") else f"https://graph.microsoft.com/v1.0{path}"
    args = ["rest", "--method", method, "--url", url, "--headers", "Content-Type=application/json"]
    if body is not None:
        args.extend(["--body", json.dumps(body)])
    proc = run_az(args, check=check)
    if proc.returncode != 0:
        return None
    text = proc.stdout.strip()
    return json.loads(text) if text else {}


def generate_self_signed_cert(cert_dir: Path, common_name: str, days: int) -> tuple[Path, Path, bytes]:
    cert_dir.mkdir(parents=True, exist_ok=True)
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
    key_path.write_bytes(key_pem)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return cert_path.resolve(), key_path.resolve(), cert_der


def resolve_app_roles(resource_app_id: str, desired_names: list[str]) -> tuple[list[dict], list[str]]:
    sp = az_graph_json(
        "GET",
        f"/servicePrincipals(appId='{resource_app_id}')?$select=id,displayName,appRoles",
        check=False,
    )
    if not sp or "appRoles" not in sp:
        return [], desired_names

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
    return found, missing


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap a single-tenant certificate-backed Entra app for Agent 365 evaluation.")
    parser.add_argument("--display-name", default="Agent365-Eval-Kit", help="Entra application display name")
    parser.add_argument("--tenant-id", help="Override target Entra tenant GUID (defaults to active az login tenant)")
    parser.add_argument("--full", action="store_true", help="Include the 5 optional read-only Graph roles for full REST parity")
    parser.add_argument("--no-otel", action="store_true", help="Skip requesting Agent365.Observability.OtelWrite")
    parser.add_argument("--cert-dir", default=".a365-certs", help="Directory to store generated X.509 certificate and private key")
    parser.add_argument("--cert-days", type=int, default=365, help="Self-signed certificate validity in days")
    parser.add_argument("--browser-consent", action="store_true", help="Print the tenant-scoped admin consent URL instead of running CLI consent")
    parser.add_argument("--dry-run", action="store_true", help="Preview resolved permissions and manifest without creating Entra objects")
    args = parser.parse_args()

    if not shutil.which("az"):
        sys.exit("ERROR: Azure CLI ('az') is required. Install from https://learn.microsoft.com/cli/azure/install-azure-cli and run 'az login'.")

    acct = run_az(["account", "show", "--output", "json"], check=False)
    if acct.returncode != 0:
        sys.exit("ERROR: Not logged into Azure CLI. Run 'az login --tenant <your-tenant-guid>' as Global Admin or Cloud Application Admin, then re-run.")
    account_info = json.loads(acct.stdout)
    tenant_id = args.tenant_id or account_info["tenantId"]

    repo_dir = Path(__file__).resolve().parent
    perms = json.loads((repo_dir / "permissions.json").read_text(encoding="utf-8"))
    graph_resource = perms["microsoft_graph_resource"]
    graph_roles = list(perms["core_active_roles"])
    if args.full:
        graph_roles.extend(perms["additional_readonly_roles_for_full_rest_parity"])

    required_resource_access = []
    graph_found, graph_missing = resolve_app_roles(graph_resource, graph_roles)
    if graph_found:
        required_resource_access.append(
            {
                "resourceAppId": graph_resource,
                "resourceAccess": [{"id": r["id"], "type": "Role"} for r in graph_found],
            }
        )

    otel_missing: list[str] = []
    otel_found: list[dict] = []
    if not args.no_otel:
        otel_resource = perms["agent365_observability_resource"]
        otel_found, otel_missing = resolve_app_roles(otel_resource, perms["agent365_observability_roles"])
        if otel_found:
            required_resource_access.append(
                {
                    "resourceAppId": otel_resource,
                    "resourceAccess": [{"id": r["id"], "type": "Role"} for r in otel_found],
                }
            )

    print(f"Target tenant: {tenant_id}")
    print(f"Resolved Microsoft Graph roles ({len(graph_found)}): {[r['_name'] for r in graph_found]}")
    if graph_missing:
        print(f"WARN: Graph roles not found in tenant: {graph_missing}")
    if not args.no_otel:
        print(f"Resolved Agent 365 Observability roles ({len(otel_found)}): {[r['_name'] for r in otel_found]}")
        if otel_missing:
            print(f"WARN: Observability roles not found (Agent 365 Observability SP may not be provisioned yet): {otel_missing}")

    if args.dry_run:
        print("DRY RUN: No Entra objects, certificates, or .env files were created.")
        return

    cert_path, key_path, cert_der = generate_self_signed_cert(repo_dir / args.cert_dir, args.display_name, args.cert_days)
    print(f"Generated X.509 keypair: {cert_path} (private key: {key_path})")

    app_payload = {
        "displayName": args.display_name,
        "signInAudience": "AzureADMyOrg",
        "requiredResourceAccess": required_resource_access,
        "keyCredentials": [
            {
                "type": "AsymmetricX509Cert",
                "usage": "Verify",
                "displayName": f"{args.display_name}-cert",
                "key": base64.b64encode(cert_der).decode("ascii"),
            }
        ],
    }
    app = az_graph_json("POST", "/applications", app_payload)
    assert app is not None
    app_id = app["appId"]
    app_object_id = app["id"]
    print(f"Created single-tenant Entra app: {args.display_name} (appId={app_id}, objectId={app_object_id})")

    sp = az_graph_json("POST", "/servicePrincipals", {"appId": app_id})
    assert sp is not None
    print(f"Created Enterprise Application (servicePrincipal id={sp['id']})")

    consent_url = f"https://login.microsoftonline.com/{tenant_id}/adminconsent?client_id={app_id}"
    if args.browser_consent:
        print(f"Open this URL as a tenant admin to grant consent in one click:\n  {consent_url}")
    else:
        print("Granting tenant admin consent via Azure CLI...")
        consent = run_az(["ad", "app", "permission", "admin-consent", "--id", app_id], check=False)
        if consent.returncode == 0:
            print("Admin consent granted successfully.")
        else:
            print("WARN: CLI admin-consent did not complete (common with PIM or Conditional Access).")
            print(f"Open this URL as a tenant admin to grant consent in one click:\n  {consent_url}")

    env_path = repo_dir / ".env"
    env_path.write_text(
        f'A365_TENANT_ID="{tenant_id}"\n'
        f'A365_CLIENT_ID="{app_id}"\n'
        f'A365_CERT_PATH="{cert_path}"\n'
        f'A365_KEY_PATH="{key_path}"\n',
        encoding="utf-8",
    )
    print(f"Wrote {env_path}")
    print("\nNext commands:")
    print("  python3 eval_a365.py --out evidence.json")
    print("  python3 otel_probe.py --out uc11-otel-evidence.json")


if __name__ == "__main__":
    main()
