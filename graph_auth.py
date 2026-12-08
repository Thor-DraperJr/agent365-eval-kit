"""Certificate-backed app-only Microsoft Graph token helper."""
import base64
import hashlib
import os
import time
import uuid
import jwt
import requests
from cryptography import x509


def get_graph_token() -> str:
    tenant_id = os.environ["A365_TENANT_ID"]
    client_id = os.environ["A365_CLIENT_ID"]
    cert_pem = open(os.environ["A365_CERT_PATH"], "rb").read()
    key_pem = open(os.environ["A365_KEY_PATH"], "rb").read()

    cert = x509.load_pem_x509_certificate(cert_pem)
    x5t = base64.urlsafe_b64encode(cert.fingerprint(hashlib.sha1())).rstrip(b"=").decode()
    token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    now = int(time.time())
    assertion = jwt.encode(
        {
            "aud": token_url,
            "iss": client_id,
            "sub": client_id,
            "jti": str(uuid.uuid4()),
            "nbf": now,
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
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        },
        timeout=20,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]
