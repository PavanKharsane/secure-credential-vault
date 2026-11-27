
import os
import tempfile
import json
import re
import subprocess
import threading
from pathlib import Path

from app.encryption import generate_encryption_key, encrypt_data, decrypt_data
from app.key_protection import protect_key, unprotect_key
from app.audit_logger import log_credential_access
from app.password_generator import generate_password


BASE_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = BASE_DIR / "storage"

CREDENTIAL_FILE = STORAGE_DIR / "credentials.json"
KEY_FILE = STORAGE_DIR / "encryption_key.dpapi"
WRITE_LOCK = threading.RLock()
_STORAGE_ACL_LOCK = threading.Lock()
_SECURED_STORAGE_PATHS: set[str] = set()
NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def initialize_storage():
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        return

    storage_path = str(STORAGE_DIR.resolve())
    with _STORAGE_ACL_LOCK:
        if storage_path in _SECURED_STORAGE_PATHS:
            return

        username = os.environ.get("USERNAME")
        if not username:
            raise RuntimeError("Windows account could not be identified for storage permissions.")
        domain = os.environ.get("USERDOMAIN")
        principal = f"{domain}\\{username}" if domain else username

        commands = [
            ["icacls", str(STORAGE_DIR), "/reset", "/T", "/C"],
            [
                "icacls",
                str(STORAGE_DIR),
                "/inheritance:r",
                "/grant:r",
                f"{principal}:(OI)(CI)F",
                "/T",
                "/C",
            ],
            ["icacls", str(STORAGE_DIR), "/grant", f"{principal}:F", "/T", "/C"],
        ]
        try:
            for command in commands:
                result = subprocess.run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if result.returncode != 0:
                    raise RuntimeError("Vault storage permissions could not be restricted.")
        except OSError as exc:
            raise RuntimeError("Vault storage permissions could not be restricted.") from exc

        _SECURED_STORAGE_PATHS.add(storage_path)


def validate_name(name: str) -> str:
    if not isinstance(name, str):
        raise ValueError("Credential name must be a string.")
    name = name.strip()
    if not NAME_PATTERN.fullmatch(name):
        raise ValueError(
            "Credential name must be 1-128 characters and contain only letters, "
            "numbers, dots, underscores, or hyphens."
        )
    return name


def load_encryption_key() -> bytes:
    initialize_storage()

    if KEY_FILE.exists():
        try:
            protected_key = KEY_FILE.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ValueError("Encryption key could not be read.") from exc

        if not protected_key:
            raise ValueError("Protected encryption key file is empty.")

        try:
            key = unprotect_key(protected_key)
        except Exception as exc:
            raise ValueError("Encryption key could not be protected or recovered.") from exc

        if len(key) != 32:
            raise ValueError("Invalid AES-256 encryption key.")

        return key

    key = generate_encryption_key()
    try:
        protected_key = protect_key(key)
        temp_file = KEY_FILE.with_suffix(".tmp")
        temp_file.write_text(protected_key, encoding="utf-8")
        os.replace(temp_file, KEY_FILE)
    except Exception as exc:
        raise ValueError("Encryption key could not be created or protected.") from exc

    return key


def load_credentials() -> dict:
    initialize_storage()

    if not CREDENTIAL_FILE.exists():
        return {}

    try:
        with CREDENTIAL_FILE.open("r", encoding="utf-8") as file:
            credentials = json.load(file)

    except json.JSONDecodeError as exc:
        raise ValueError("Credential storage contains invalid JSON.") from exc

    if not isinstance(credentials, dict):
        raise ValueError("Credential storage must contain a JSON object.")

    return credentials


def save_credentials(credentials: dict):
    initialize_storage()

    if not isinstance(credentials, dict):
        raise TypeError("Credentials must be a dictionary.")

    with WRITE_LOCK:
        temp_file = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=STORAGE_DIR,
                delete=False,
                suffix=".tmp"
            ) as file:

                temp_file = Path(file.name)
                json.dump(credentials, file, indent=4)
                file.flush()
                os.fsync(file.fileno())

            os.replace(temp_file, CREDENTIAL_FILE)
            temp_file = None

        finally:
            if temp_file and temp_file.exists():
                temp_file.unlink()


def store_credential(name: str, username: str, password: str):
    name = validate_name(name)

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Username must not be empty.")

    if not isinstance(password, str) or not password:
        raise ValueError("Password must not be empty.")

    username = username.strip()
    if len(password) > 4096:
        raise ValueError("Password is too long.")

    try:
        key = load_encryption_key()
        encrypted_password = encrypt_data(key, password)
        with WRITE_LOCK:
            credentials = load_credentials()
            is_update = name in credentials
            credentials[name] = {
                "username": username,
                "encrypted_password": encrypted_password
            }
            save_credentials(credentials)
        log_credential_access(
            name,
            "success",
            operation="credential_update" if is_update else "credential_create",
        )
    except Exception as exc:
        category = "key_protection_failure" if "key" in str(exc).lower() else "storage_write_failure"
        log_credential_access(
            name,
            "failure",
            operation="credential_update",
            failure_category=category,
        )
        raise


def retrieve_credential(name: str) -> dict:
    name = validate_name(name)

    try:
        credentials = load_credentials()
    except Exception as exc:
        log_credential_access(name, "failure", operation="credential_retrieve",
                              failure_category="invalid_credential_data")
        raise ValueError("Credential storage could not be read.") from exc

    if name not in credentials:
        log_credential_access(name, "failure", operation="credential_retrieve",
                              failure_category="credential_not_found")
        raise KeyError("Credential not found.")

    record = credentials[name]
    if not isinstance(record, dict):
        log_credential_access(name, "failure", operation="credential_retrieve",
                              failure_category="invalid_credential_data")
        raise ValueError("Invalid credential record.")
    username = record.get("username")
    encrypted_password = record.get("encrypted_password")
    if not isinstance(username, str) or not username:
        log_credential_access(name, "failure", operation="credential_retrieve",
                              failure_category="invalid_credential_data")
        raise ValueError("Invalid credential username.")
    if not isinstance(encrypted_password, str) or not encrypted_password:
        log_credential_access(name, "failure", operation="credential_retrieve",
                              failure_category="invalid_credential_data")
        raise ValueError("Invalid encrypted password data.")

    try:
        key = load_encryption_key()
    except Exception as exc:
        log_credential_access(name, "failure", operation="credential_retrieve",
                              failure_category="key_protection_failure")
        raise ValueError("Credential encryption key is unavailable.") from exc

    try:
        decrypted_password = decrypt_data(key, encrypted_password)
    except Exception as exc:
        log_credential_access(name, "failure", operation="credential_retrieve",
                              failure_category="decryption_failure")
        raise ValueError("Credential could not be decrypted.") from exc

    log_credential_access(name, "success", operation="credential_retrieve")
    return {"username": username, "password": decrypted_password}


def list_credentials() -> list[dict]:
    credentials = load_credentials()
    result = []
    for name in sorted(credentials):
        record = credentials[name]
        if not isinstance(record, dict):
            continue
        username = record.get("username")
        if isinstance(username, str):
            result.append({"name": name, "username": username})
    log_credential_access("*", "success", operation="credential_list")
    return result


def delete_credential(name: str):
    name = validate_name(name)
    with WRITE_LOCK:
        credentials = load_credentials()
        if name not in credentials:
            log_credential_access(name, "failure", operation="credential_delete",
                                  failure_category="credential_not_found")
            raise KeyError("Credential not found.")
        del credentials[name]
        save_credentials(credentials)
    log_credential_access(name, "success", operation="credential_delete")


def rotate_credential(name: str, requester: str = "unknown"):
    name = validate_name(name)
    try:
        old = retrieve_credential(name)
    except Exception as exc:
        log_credential_access(name, "failure", requester=requester,
                              operation="credential_rotate",
                              failure_category="credential_not_found"
                              if isinstance(exc, KeyError) else "credential_validation_failure")
        raise

    new_password = generate_password()
    store_credential(name, old["username"], new_password)
    log_credential_access(name, "success", requester=requester,
                          operation="credential_rotate")
    return {"name": name, "username": old["username"]}
