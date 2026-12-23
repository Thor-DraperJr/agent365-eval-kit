"""Certificate-backed app-only Microsoft Entra token helper and shared Graph HTTP client."""
from __future__ import annotations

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

# Official Microsoft Entra Lifecycle Workflow taskDefinitionIds for Agent Sponsor governance
AGENT_SPONSOR_TASK_IDS: frozenset[str] = frozenset({
    "b8f4c3d5-9e7a-4b1c-8f2d-6a5e8b9c7f4a",  # Transfer agent sponsorship to manager
    "b8c4e1f9-3a7d-4b2e-9c5f-8d6a9b1c2e3f",  # Notify manager of sponsor
    "ad3b85cd-75b1-43e7-b4b9-0e52faba3944",  # Notify cosponsors
})

# Official Microsoft Entra Lifecycle Workflow built-in manager notification taskDefinitionIds
# used for Agent Owner leaver/mover handoff workflows (Entra does not yet ship native owner-transfer tasks)
AGENT_OWNER_NOTIFICATION_TASK_IDS: frozenset[str] = frozenset({
    "52853a3e-f4e5-4eb8-bb24-1ac09a1da935",  # Send email to manager before user's last day (Leaver)
    "6f22ddd4-b3a5-47a4-a846-0d7c201a49ce",  # Send email to user's manager after their last day (Leaver)
    "aab41899-9972-422a-9d97-f626014578b7",  # Send email to notify manager of user move (Mover)
})

from concurrent.futures import ThreadPoolExecutor, as_completed
from requests.adapters import HTTPAdapter

_SESSION = requests.Session()
_ADAPTER = HTTPAdapter(pool_connections=16, pool_maxsize=16)
_SESSION.mount("https://", _ADAPTER)
_SESSION.mount("http://", _ADAPTER)


def classify_origin(agent: dict) -> str:
    """Classify an agentIdentity servicePrincipal by its originating platform/builder."""
    tags = {str(t).lower() for t in (agent.get("tags") or [])}
    dn = (agent.get("displayName") or "").lower()
    if "copilotstudio" in tags or "powervirtualagents" in tags or "copilot studio" in dn:
        return "Copilot Studio"
    if "securitycopilot" in tags or "security copilot" in dn:
        return "Security Copilot"
    if "azureaifoundry" in tags or "foundry" in dn or "aifoundry" in tags:
        return "Azure AI Foundry"
    if "agenticapp" in tags or "microsoft365copilot" in tags or "m365" in dn:
        return "Microsoft 365 / Agentic App"
    return "Custom Blueprint / Other"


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
            "Run 'python3 bootstrap_app.py' to generate .env, or export them manually."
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
    resp = _SESSION.post(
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


def graph_request(
    method: str,
    url: str,
    headers: dict[str, str],
    json_body: dict | None = None,
    *,
    timeout: int = 30,
    retries: int = 3,
) -> dict:
    """Execute a Graph/Defender HTTP request with 429/503/504 backoff and safe error capture."""
    for attempt in range(retries):
        try:
            resp = _SESSION.request(method, url, headers=headers, json=json_body, timeout=timeout)
        except requests.RequestException as exc:
            if attempt < retries - 1:
                time.sleep(min(2 ** attempt, 5))
                continue
            return {"status": 0, "body": str(exc)}

        if resp.status_code in (429, 503, 504) and attempt < retries - 1:
            ra = resp.headers.get("Retry-After")
            try:
                wait_s = min(max(int(ra), 1), 15) if ra else min(2 ** attempt, 8)
            except ValueError:
                wait_s = min(2 ** attempt, 8)
            time.sleep(wait_s)
            continue

        try:
            body: object = resp.json() if resp.text else {}
        except Exception:
            body = resp.text[:1000]
        return {"status": resp.status_code, "body": body}

    return {"status": 0, "body": "Exhausted retries"}


def graph_get_all(
    url: str,
    headers: dict[str, str],
    *,
    timeout: int = 30,
    max_pages: int = 100,
) -> dict:
    """Follow @odata.nextLink; mark page caps, repeated links and later malformed pages as truncated."""
    items: list = []
    next_url: str | None = url
    seen: set[str] = set()
    pages = 0
    truncated = False
    last_error_status = 0
    while next_url:
        if pages >= max_pages or next_url in seen:
            truncated = True
            break
        seen.add(next_url)
        res = graph_request("GET", next_url, headers, timeout=timeout)
        if res["status"] != 200:
            if pages == 0:
                return res
            truncated = True
            last_error_status = res["status"]
            break
        body = res.get("body")
        if not isinstance(body, dict) or not isinstance(body.get("value"), list):
            if pages == 0:
                return res
            truncated = True
            last_error_status = res["status"]
            break
        items.extend(body["value"])
        next_url = body.get("@odata.nextLink")
        if next_url is not None and not isinstance(next_url, str):
            truncated = True
            last_error_status = res["status"]
            break
        pages += 1
    out: dict = {"value": items}
    if truncated:
        out["truncated"] = True
        if last_error_status:
            out["last_error_status"] = last_error_status
    return {"status": 200, "body": out}


def graph_batch(
    requests_list: list[dict],
    headers: dict[str, str],
    *,
    api_version: str = "beta",
    batch_size: int = 20,
    max_workers: int = 4,
    timeout: int = 45,
    retries: int = 4,
    progress_cb=None,
) -> dict[str, dict]:
    """Execute Graph $batch calls; retry reads and explicit per-item 429s, never ambiguous writes."""
    if not requests_list:
        return {}
    batch_url = f"https://graph.microsoft.com/{api_version}/$batch"
    chunks = [requests_list[i : i + batch_size] for i in range(0, len(requests_list), batch_size)]

    def _run_chunk(chunk: list[dict]) -> dict[str, dict]:
        pending = list(chunk)
        out: dict[str, dict] = {}
        for attempt in range(retries):
            if not pending:
                break
            res = graph_request("POST", batch_url, headers, {"requests": pending}, timeout=timeout,
                                retries=retries if all(str(r.get("method", "GET")).upper() == "GET" for r in pending) else 1)
            # A batch transport failure can hide completed subrequests; never replay a write envelope.
            if res["status"] != 200 or not isinstance(res.get("body"), dict):
                for item in pending:
                    sid = str(item["id"])
                    status = int(res.get("status") or 0)
                    out[sid] = {"status": status, "body": res.get("body")}
                    if str(item.get("method", "GET")).upper() != "GET" and (status == 0 or status >= 500):
                        out[sid]["retry_safe"] = False
                break
            retry_items: list[dict] = []
            req_by_id = {str(r["id"]): r for r in pending}
            max_wait = 0
            responses = res["body"].get("responses")
            if not isinstance(responses, list):
                responses = []
            seen_sub: set[str] = set()
            for sub in responses:
                if not isinstance(sub, dict):
                    continue
                sid = str(sub.get("id", ""))
                if sid not in req_by_id or sid in seen_sub:
                    continue
                try:
                    st = int(sub.get("status") or 0)
                except (TypeError, ValueError):
                    continue
                if st <= 0:
                    continue
                seen_sub.add(sid)
                if st in (503, 504) and str(req_by_id[sid].get("method", "GET")).upper() != "GET":
                    out[sid] = {"status": st, "body": sub.get("body"), "retry_safe": False}
                elif st in (429, 503, 504) and attempt < retries - 1:
                    retry_items.append(req_by_id[sid])
                    sub_headers = sub.get("headers")
                    if not isinstance(sub_headers, dict):
                        sub_headers = {}
                    ra = sub_headers.get("Retry-After") or sub_headers.get("retry-after")
                    try:
                        w = min(max(int(ra), 1), 15) if ra else min(2 ** attempt, 8)
                    except (TypeError, ValueError):
                        w = min(2 ** attempt, 8)
                    max_wait = max(max_wait, w)
                else:
                    out[sid] = {"status": st, "body": sub.get("body")}
            for sid, orig in req_by_id.items():
                if sid in seen_sub:
                    continue
                if str(orig.get("method", "GET")).upper() != "GET":
                    method = str(orig.get("method", "GET")).upper()
                    out[sid] = {"status": 0, "body": f"Missing batch sub-response; unsafe to retry {method}"}
                elif attempt < retries - 1:
                    retry_items.append(orig)
                else:
                    out[sid] = {"status": 0, "body": "Missing batch sub-response"}
            if retry_items:
                time.sleep(max_wait or min(2 ** attempt, 8))
            pending = retry_items
        return out

    results: dict[str, dict] = {}
    done_reqs = 0
    total_reqs = len(requests_list)
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futs = [pool.submit(_run_chunk, ch) for ch in chunks]
        for fut in as_completed(futs):
            part = fut.result()
            results.update(part)
            done_reqs += len(part)
            if progress_cb:
                progress_cb(done_reqs, total_reqs)
    return results
