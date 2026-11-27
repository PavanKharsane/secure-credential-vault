import base64
import win32crypt


def protect_key(key: bytes) -> str:
    """
    Protect an AES key using Windows DPAPI.
    Protection is bound to the current Windows user.
    """

    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes.")

    protected_key = win32crypt.CryptProtectData(
        key,
        "SecureCredentialVault AES Key",
        None,
        None,
        None,
        0
    )

    return base64.b64encode(protected_key).decode("utf-8")


def unprotect_key(protected_key: str) -> bytes:
    """
    Recover the AES key using the current Windows user context.
    """

    encrypted_bytes = base64.b64decode(protected_key)

    _, decrypted_key = win32crypt.CryptUnprotectData(
        encrypted_bytes,
        None,
        None,
        None,
        0
    )

    if len(decrypted_key) != 32:
        raise ValueError("Recovered key is not a valid AES-256 key.")

    return decrypted_key