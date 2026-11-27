import json
import os
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag

from app.credential_store import (
    STORAGE_DIR,
    WRITE_LOCK,
    initialize_storage,
    load_encryption_key,
    validate_name,
)
from app.encryption import decrypt_data, encrypt_data


SECRET_FILE = STORAGE_DIR / "secrets.json"
SECRET_TYPES = frozenset({"database", "api_key", "service", "certificate"})
MAX_SECRET_BYTES = 1024 * 1024
MAX_SECRET_FIELDS = 64


def _validate_secret_type(secret_type: str) -> str:
    if not isinstance(secret_type, str) or secret_type not in SECRET_TYPES:
        raise ValueError("Unsupported secret type.")
    return secret_type


def _associated_data(name: str, secret_type: str) -> bytes:
    return f"vault-secret:{name}:{secret_type}".encode("utf-8")


def _validate_values(values: dict[str, str]) -> dict[str, str]:
    if not isinstance(values, dict) or not values or len(values) > MAX_SECRET_FIELDS:
        raise ValueError("Secret values must be a non-empty object with at most 64 fields.")

    for key, value in values.items():
        if (
            not isinstance(key, str)
            or not key.strip()
            or len(key) > 128
            or any(ord(character) < 32 for character in key)
        ):
            raise ValueError("Secret field names must be printable strings of at most 128 characters.")
        if not isinstance(value, str) or not value:
            raise ValueError("Secret field values must be non-empty strings.")

    encoded = json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_SECRET_BYTES:
        raise ValueError("Secret values exceed the 1 MiB size limit.")
    return values


def load_secrets() -> dict:
    initialize_storage()
    if not SECRET_FILE.exists():
        return {}

    try:
        with SECRET_FILE.open("r", encoding="utf-8") as file:
            secrets_data = json.load(file)
    except json.JSONDecodeError as exc:
        raise ValueError("Secret storage contains invalid JSON.") from exc

    if not isinstance(secrets_data, dict):
        raise ValueError("Secret storage must contain a JSON object.")
    return secrets_data


def _save_secrets(secrets_data: dict) -> None:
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
            json.dump(secrets_data, file, indent=2, allow_nan=False)
            file.flush()
            os.fsync(file.fileno())

        os.replace(temp_file, SECRET_FILE)
        temp_file = None
    finally:
        if temp_file and temp_file.exists():
            temp_file.unlink()


def _store_secret(
    name: str,
    secret_type: str,
    values: dict[str, str],
    *,
    create_only: bool = False,
    require_existing: bool = False,
) -> None:
    name = validate_name(name)
    secret_type = _validate_secret_type(secret_type)
    values = _validate_values(values)
    plaintext = json.dumps(values, ensure_ascii=False, separators=(",", ":"))
    encrypted_values = encrypt_data(
        load_encryption_key(),
        plaintext,
        associated_data=_associated_data(name, secret_type),
    )

    with WRITE_LOCK:
        secrets_data = load_secrets()
        if create_only and name in secrets_data:
            raise FileExistsError("Secret already exists.")
        if require_existing and name not in secrets_data:
            raise KeyError("Secret not found.")
        secrets_data[name] = {
            "secret_type": secret_type,
            "encrypted_values": encrypted_values,
        }
        _save_secrets(secrets_data)


def create_secret(name: str, secret_type: str, values: dict[str, str]) -> None:
    _store_secret(name, secret_type, values, create_only=True)


def update_secret(name: str, secret_type: str, values: dict[str, str]) -> None:
    _store_secret(name, secret_type, values, require_existing=True)


def retrieve_secret(name: str) -> dict:
    name = validate_name(name)
    secrets_data = load_secrets()
    record = secrets_data.get(name)
    if record is None:
        raise KeyError("Secret not found.")
    if not isinstance(record, dict):
        raise ValueError("Secret record is invalid.")

    secret_type = _validate_secret_type(record.get("secret_type"))
    encrypted_values = record.get("encrypted_values")
    if not isinstance(encrypted_values, str) or not encrypted_values:
        raise ValueError("Encrypted secret values are invalid.")

    try:
        plaintext = decrypt_data(
            load_encryption_key(),
            encrypted_values,
            associated_data=_associated_data(name, secret_type),
        )
        values = json.loads(plaintext)
    except (InvalidTag, ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError("Secret could not be decrypted or parsed.") from exc

    return {
        "name": name,
        "secret_type": secret_type,
        "values": _validate_values(values),
    }


def list_secrets() -> list[dict]:
    secrets_data = load_secrets()
    result = []
    for name in sorted(secrets_data):
        record = secrets_data[name]
        if not isinstance(record, dict):
            raise ValueError("Secret record is invalid.")
        result.append({
            "name": validate_name(name),
            "secret_type": _validate_secret_type(record.get("secret_type")),
        })
    return result


def delete_secret(name: str) -> None:
    name = validate_name(name)
    with WRITE_LOCK:
        secrets_data = load_secrets()
        if name not in secrets_data:
            raise KeyError("Secret not found.")
        del secrets_data[name]
        _save_secrets(secrets_data)
