import os
import base64
import binascii
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_encryption_key() -> bytes:
    """Generate a secure 256-bit AES encryption key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_data(
    key: bytes,
    plaintext: str,
    associated_data: bytes | None = None,
) -> str:
    """Encrypt plaintext using AES-256-GCM."""

    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")

    nonce = os.urandom(12)

    aesgcm = AESGCM(key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        associated_data,
    )

    encrypted_data = nonce + ciphertext

    return base64.b64encode(encrypted_data).decode("utf-8")


def decrypt_data(
    key: bytes,
    encrypted_data: str,
    associated_data: bytes | None = None,
) -> str:
    """Decrypt AES-256-GCM encrypted data."""

    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")

    if not isinstance(encrypted_data, str) or not encrypted_data:
        raise ValueError("Encrypted data must be non-empty.")

    try:
        decoded_data = base64.b64decode(encrypted_data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Encrypted data is not valid Base64.") from exc

    if len(decoded_data) < 28:
        raise ValueError("Encrypted data is truncated.")

    nonce = decoded_data[:12]
    ciphertext = decoded_data[12:]

    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        associated_data,
    )

    return plaintext.decode("utf-8")