import os
import secrets
import threading
from pathlib import Path

from fastapi import Header, HTTPException

from app.audit_logger import log_credential_access
from app.application_access import authenticate_application
from app.credential_store import initialize_storage
from app.key_protection import protect_key, unprotect_key

BASE_DIR = Path(__file__).resolve().parent.parent
AUTH_FILE = BASE_DIR / "storage" / "auth_token.dpapi"
BOOTSTRAP_LOCK = threading.Lock()


def bootstrap_token() -> str:
    initialize_storage()

    with BOOTSTRAP_LOCK:
        if AUTH_FILE.exists():
            raise HTTPException(status_code=409, detail="Local demo authentication is already initialized.")

        token_bytes = secrets.token_bytes(32)
        protected = protect_key(token_bytes)
        AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
        try:
            descriptor = os.open(
                AUTH_FILE,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
        except FileExistsError as exc:
            raise HTTPException(
                status_code=409,
                detail="Local demo authentication is already initialized.",
            ) from exc

        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(protected)
            file.flush()
            os.fsync(file.fileno())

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


def require_application_access(authorization: str | None = Header(default=None)) -> dict:
    scheme, separator, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not separator or not token.strip():
        log_credential_access(
            "*",
            "failure",
            requester="application",
            operation="application_authorization",
            failure_category="unauthorized",
        )
        raise HTTPException(status_code=401, detail="Application token required.")

    try:
        application = authenticate_application(token.strip())
    except (OSError, TypeError, ValueError):
        log_credential_access(
            "*",
            "failure",
            requester="application",
            operation="application_authorization",
            failure_category="registry_unavailable",
        )
        raise HTTPException(status_code=503, detail="Application access registry is unavailable.")

    if application is None:
        log_credential_access(
            "*",
            "failure",
            requester="application",
            operation="application_authorization",
            failure_category="unauthorized",
        )
        raise HTTPException(status_code=401, detail="Invalid application token.")

    return application
