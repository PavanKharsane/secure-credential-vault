# Security

## Threat model

Assets protected:

- Database passwords
- AES-256 encryption key
- Local administrative API token
- Audit trace integrity and secrecy of credential metadata

In scope:

- Local accidental disclosure
- Credential JSON tampering
- Unauthorized localhost API requests
- Password and token leakage through logs or responses
- Local PostgreSQL least-privilege access

Out of scope or explicitly not protected:

- A malicious Windows account or administrator
- Malware running as the same Windows user
- A compromised host
- Memory scraping
- Physical access
- External network exposure

## Controls

- AES-256-GCM with a cryptographically random 12-byte nonce
- 32-byte AES key protected by Windows DPAPI
- Atomic credential/key file replacement
- Thread lock around credential updates
- Credential-name allowlist validation
- Password generation using `secrets`
- Constant-time API token comparison
- Local loopback binding
- Bearer authentication for administrative endpoints
- Retrieved passwords are removed from the web output after 30 seconds, with a manual clear control
- Rotating audit file with 5 MB files and 5 backups
- Parameterized database reads and safely quoted DDL identifiers/literals
- Least-privileged application database account

## Encryption design

Encrypted password values consist of a random 12-byte nonce and GCM ciphertext/tag encoded with Base64. Any ciphertext, nonce, or key substitution should cause authentication/decryption failure. Authentication is not a substitute for a user or host trust boundary.

## Key protection

DPAPI protects the key in the current Windows user's context. It does not protect secrets from malware or an administrator running as that user. Replacing the DPAPI key file or moving it to another Windows account can make existing credentials unrecoverable.

## Audit logging

Audit events contain timestamps, credential identifiers, requester labels, operations, status, and sanitized failure categories. Passwords, encryption keys, and database connection strings are not written. Logging failures are not allowed to reveal exceptions or secret values.

## Rotation limitations

The database rotation endpoint updates PostgreSQL only for `postgres_finops_app`. It attempts to restore the previous database password and credential if storage or verification fails. Recovery failures are logged; they require manual operator intervention. Automatic database password rotation is not run by setup or startup code.

## Residual risks

- Localhost is not a strong network trust boundary.
- Local API token handling depends on DPAPI and the Windows user context.
- Clearing a secret from the web page does not guarantee erasure from browser or process memory.
- Concurrent external file modification is not a cryptographic ownership mechanism.
- Audit log files inherit process/ACL behavior and should be reviewed on shared hosts.
- PostgreSQL password rotation requires adequate account privileges and may require a role-specific implementation.
