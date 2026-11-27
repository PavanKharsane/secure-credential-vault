import hashlib
import json
import os
import secrets
import tempfile
from pathlib import Path

from app.credential_store import STORAGE_DIR, WRITE_LOCK, initialize_storage, validate_name


APPLICATION_FILE = STORAGE_DIR / "applications.json"
MAX_READ_SCOPES = 100


def _normalize_scopes(read_secrets: list[str]) -> list[str]:
    if not isinstance(read_secrets, list) or len(read_secrets) > MAX_READ_SCOPES:
        raise ValueError("read_secrets must contain at most 100 secret names.")
    normalized = [validate_name(name) for name in read_secrets]
    if len(set(normalized)) != len(normalized):
        raise ValueError("read_secrets cannot contain duplicate names.")
    return sorted(normalized)


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_applications() -> dict:
    initialize_storage()
    if not APPLICATION_FILE.exists():
        return {}
    try:
        with APPLICATION_FILE.open("r", encoding="utf-8") as file:
            applications = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError("Application registry contains invalid JSON.") from exc
    if not isinstance(applications, dict):
        raise ValueError("Application registry must contain a JSON object.")
    return applications


def _save_applications(applications: dict) -> None:
    initialize_storage()
    temp_file = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=STORAGE_DIR,
            delete=False,
            suffix=".tmp",
        ) as file:
            temp_file = Path(file.name)
            json.dump(applications, file, indent=2, allow_nan=False)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temp_file, APPLICATION_FILE)
        temp_file = None
    finally:
        if temp_file and temp_file.exists():
            temp_file.unlink()


def _public_application(name: str, record: dict) -> dict:
    if not isinstance(record, dict) or not isinstance(record.get("token_hash"), str):
        raise ValueError("Application record is invalid.")
    return {
        "name": validate_name(name),
        "read_secrets": _normalize_scopes(record.get("read_secrets")),
    }


def create_application(name: str, read_secrets: list[str]) -> tuple[str, dict]:
    name = validate_name(name)
    scopes = _normalize_scopes(read_secrets)
    token = secrets.token_urlsafe(32)
    with WRITE_LOCK:
        applications = load_applications()
        if name in applications:
            raise FileExistsError("Application already exists.")
        applications[name] = {
            "token_hash": _token_digest(token),
            "read_secrets": scopes,
        }
        _save_applications(applications)
    return token, {"name": name, "read_secrets": scopes}


def list_applications() -> list[dict]:
    applications = load_applications()
    return [
        _public_application(name, applications[name])
        for name in sorted(applications)
    ]


def update_application_scopes(name: str, read_secrets: list[str]) -> dict:
    name = validate_name(name)
    scopes = _normalize_scopes(read_secrets)
    with WRITE_LOCK:
        applications = load_applications()
        if name not in applications:
            raise KeyError("Application not found.")
        _public_application(name, applications[name])
        applications[name]["read_secrets"] = scopes
        _save_applications(applications)
    return {"name": name, "read_secrets": scopes}


def rotate_application_token(name: str) -> str:
    name = validate_name(name)
    token = secrets.token_urlsafe(32)
    with WRITE_LOCK:
        applications = load_applications()
        if name not in applications:
            raise KeyError("Application not found.")
        _public_application(name, applications[name])
        applications[name]["token_hash"] = _token_digest(token)
        _save_applications(applications)
    return token


def delete_application(name: str) -> None:
    name = validate_name(name)
    with WRITE_LOCK:
        applications = load_applications()
        if name not in applications:
            raise KeyError("Application not found.")
        del applications[name]
        _save_applications(applications)


def authenticate_application(token: str | None) -> dict | None:
    if not isinstance(token, str) or not token or len(token) > 128:
        return None

    supplied_hash = _token_digest(token)
    matched_application = None
    for name, record in load_applications().items():
        public_record = _public_application(name, record)
        if secrets.compare_digest(supplied_hash, record["token_hash"]):
            matched_application = public_record
    return matched_application
