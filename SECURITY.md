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
- Other local Windows users who can reach the loopback interface

## Controls

- AES-256-GCM with a cryptographically random 12-byte nonce
- 32-byte AES key protected by Windows DPAPI
- Windows storage ACLs reset to the current account and applied recursively; storage initialization fails if ACL changes fail
- Atomic credential/key file replacement
- Thread lock around credential updates
- Credential-name allowlist validation
- Password generation using `secrets`
- Constant-time API token comparison
- One independent, high-entropy token per consuming application; only a SHA-256 token hash is stored
- Exact per-application, read-only secret-name scopes with token rotation and revocation
- Local loopback binding
- Generic secret values encrypted with AES-256-GCM and authenticated secret name/type metadata
- Request validation errors return generic messages rather than echoing submitted secret values
- Bearer authentication for administrative endpoints
- Retrieved passwords are removed from the web output after 30 seconds, with a manual clear control
- Rotating audit file with 5 MB files and 5 backups
- Parameterized database reads and safely quoted DDL identifiers/literals
- Least-privileged application database account

## Encryption design

Encrypted password values consist of a random 12-byte nonce and GCM ciphertext/tag encoded with Base64. Any ciphertext, nonce, or key substitution should cause authentication/decryption failure. Authentication is not a substitute for a user or host trust boundary.

Generic vault values are serialized as UTF-8 JSON and encrypted as one AES-GCM payload. The secret name and type are included as associated authenticated data, so editing either metadata field makes decryption fail. Secret names and types remain visible to the local Windows account; values and certificate/private-key text do not.

## Key protection

DPAPI protects the key in the current Windows user's context. It does not protect secrets from malware or an administrator running as that user. Replacing the DPAPI key file or moving it to another Windows account can make existing credentials unrecoverable.

## Audit logging

Audit events contain timestamps, credential identifiers, requester labels, operations, status, and sanitized failure categories. Passwords, encryption keys, and database connection strings are not written. Logging failures are not allowed to reveal exceptions or secret values.

## Rotation limitations

The database rotation endpoint updates PostgreSQL only for `postgres_finops_app`. It attempts to restore the previous database password and credential if storage or verification fails. Recovery failures are logged; they require manual operator intervention. Automatic database password rotation is not run by setup or startup code.

## Residual risks

- Localhost is not a strong network trust boundary.
- Local API token handling depends on DPAPI and the Windows user context.
- Application tokens are bearer credentials. Any process that obtains a token can read every secret granted to that application until the token is rotated or revoked.
- All consuming applications run inside the same Windows-user trust boundary; per-app scopes do not isolate malware or processes running as that user.
- The service has no TLS, remote identity provider, multi-user isolation, or production hosting controls. It must remain bound to loopback.
- The first local caller can initialize `/auth/bootstrap`; this prototype must not run on a shared Windows host.
- Clearing a secret from the web page does not guarantee erasure from browser or process memory.
- Concurrent external file modification is not a cryptographic ownership mechanism.
- Audit log files inherit process/ACL behavior and should be reviewed on shared hosts.
- PostgreSQL password rotation requires adequate account privileges and may require a role-specific implementation.
