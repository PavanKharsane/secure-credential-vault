import secrets
from pathlib import Path

from fastapi import Header, HTTPException

from app.audit_logger import log_credential_access
from app.key_protection import protect_key, unprotect_key

BASE_DIR = Path(__file__).resolve().parent.parent
AUTH_FILE = BASE_DIR / "storage" / "auth_token.dpapi"


def bootstrap_token() -> str:
    if AUTH_FILE.exists():
        raise HTTPException(status_code=409, detail="Local demo authentication is already initialized.")

    token_bytes = secrets.token_bytes(32)
    protected = protect_key(token_bytes)
    AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    AUTH_FILE.write_text(protected, encoding="utf-8")
    token = token_bytes.hex()
    return token


def ensure_token_exists() -> bool:
    return AUTH_FILE.exists()


def require_local_admin(authorization: str | None = Header(default=None)) -> str:
    if not AUTH_FILE.exists():
        log_credential_access("*", "failure", requester="api",
                              operation="authorization", failure_category="unauthorized")
        raise HTTPException(status_code=503, detail="Local demo authentication is not initialized.")

    if not authorization or not authorization.startswith("Bearer "):
        log_credential_access("*", "failure", requester="api",
                              operation="authorization", failure_category="unauthorized")
        raise HTTPException(status_code=401, detail="Authentication required.")

    supplied = authorization.removeprefix("Bearer ").strip()
    try:
        stored_bytes = unprotect_key(AUTH_FILE.read_text(encoding="utf-8").strip())
    except Exception:
        log_credential_access("*", "failure", requester="api",
                              operation="authorization", failure_category="key_protection_failure")
        raise HTTPException(status_code=503, detail="Authentication token is unavailable.")

    stored = stored_bytes.hex()
    if len(supplied) != len(stored):
        authorized = False
    else:
        authorized = secrets.compare_digest(supplied, stored)

    if not authorized:
        log_credential_access("*", "failure", requester="api",
                              operation="authorization", failure_category="unauthorized")
        raise HTTPException(status_code=401, detail="Invalid authentication token.")

    return "local-admin"
