"""Certificate-backed app-only Microsoft Entra token helper."""
import base64
import os
import time
import uuid
from pathlib import Path
import jwt
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes

REQUIRED_ENV_VARS = ("A365_TENANT_ID", "A365_CLIENT_ID", "A365_CERT_PATH", "A365_KEY_PATH")


def load_dotenv(env_path: Path | None = None) -> None:
    """Load key=value pairs from .env without overriding existing environment variables."""
    candidates = [env_path] if env_path else [Path.cwd() / ".env", Path(__file__).resolve().parent / ".env"]
    for path in candidates:
        if not path or not path.is_file():
            continue
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
        return


def get_graph_token(scope: str = "https://graph.microsoft.com/.default") -> str:
    load_dotenv()
    missing = [k for k in REQUIRED_ENV_VARS if not os.environ.get(k)]
    if missing:
        raise RuntimeError(
            f"Missing required environment variable(s): {', '.join(missing)}. "
            "Run 'python3 bootstrap_app.py --full' to generate .env, or export them manually."
        )

    tenant_id = os.environ["A365_TENANT_ID"]
    client_id = os.environ["A365_CLIENT_ID"]
    cert_pem = Path(os.environ["A365_CERT_PATH"]).read_bytes()
    key_pem = Path(os.environ["A365_KEY_PATH"]).read_bytes()

    cert = x509.load_pem_x509_certificate(cert_pem)
    x5t = base64.urlsafe_b64encode(cert.fingerprint(hashes.SHA1())).rstrip(b"=").decode()
    token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    now = int(time.time())
    assertion = jwt.encode(
        {
            "aud": token_url,
            "iss": client_id,
            "sub": client_id,
            "jti": str(uuid.uuid4()),
            "nbf": now - 30,
            "exp": now + 300,
        },
        key_pem,
        algorithm="RS256",
        headers={"x5t": x5t},
    )
    resp = requests.post(
        token_url,
        data={
            "client_id": client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion,
            "scope": scope,
            "grant_type": "client_credentials",
        },
        timeout=20,
    )
    if not resp.ok:
        try:
            detail = resp.json().get("error_description") or resp.text[:400]
        except Exception:
            detail = resp.text[:400]
        raise RuntimeError(f"Entra token request failed (HTTP {resp.status_code}) for scope '{scope}': {detail}")
    return resp.json()["access_token"]
