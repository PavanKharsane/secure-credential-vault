# Secure Credential Vault

A local Windows credential-management prototype for securely generating, encrypting, storing, retrieving, auditing, and rotating database credentials without an external secret manager.

## Security status

This is an initial demonstration, not a production-certified secrets system. It is localhost-only, uses Windows DPAPI for the AES key and local API token, and provides no protection against a compromised Windows account or host.

## Architecture

- FastAPI provides the localhost web/API interface.
- `secrets` generates passwords and the local API token.
- AES-256-GCM encrypts stored passwords.
- Windows DPAPI protects the 32-byte AES key and authentication token.
- Credentials are stored in `storage/credentials.json`.
- Rotating audit JSON lines are written to `logs/credential_audit.log`.
- PostgreSQL uses the existing `finops_app` account for application connections.

## Prerequisites

- Windows 10/11
- Python 3.11 or 3.12
- PostgreSQL with the existing `finops_demo` database
- Existing `finops_app` account and `public.credential_access_demo` table

## Installation

```powershell
cd C:\path\to\secure-credential-vault
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## PostgreSQL setup

Existing database objects are preserved. The demo uses the least-privileged `finops_app` account and does not use PostgreSQL superuser credentials for normal connections.

To store the existing database credential, provide it interactively:

```powershell
.\venv\Scripts\python.exe setup_db_credential.py
```

Do not pass the password on the command line or commit it to source control.

## Start the demo

```powershell
cd C:\path\to\secure-credential-vault
.\venv\Scripts\Activate.ps1
python main.py
```

Open `http://127.0.0.1:8000`. The API is bound to the loopback interface only.

## Local authentication

On first use, select **Initialize demo authentication** in the web interface. The API creates a 256-bit random token, DPAPI-protects it, and returns it once. The web page holds it in JavaScript memory only; it is not written to browser storage. On later starts, paste the token retained in a secure local password manager. Never log or commit the token.

Use **Forget token** to clear the token from the page. Retrieved passwords are cleared from the output view after 30 seconds; **Clear output and password field** clears them sooner. These controls clear the visible page values only and do not guarantee erasure from browser or process memory.

API calls use:

```text
Authorization: Bearer <token>
```

## API

- `GET /health` — public health status
- `POST /auth/bootstrap` — initialize local authentication once
- `GET /credentials` — credential names and usernames only
- `POST /credentials` — create; omit `password` to generate one
- `POST /credentials/{name}/retrieve` — explicitly retrieve a password
- `PUT /credentials/{name}` — update username and/or password
- `DELETE /credentials/{name}` — remove an encrypted credential
- `POST /credentials/{name}/rotate` — generate and apply a new password
- `GET /audit?limit=200` — sanitized audit events

Interactive API docs are available at `http://127.0.0.1:8000/docs`.

## Tests

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests mock DPAPI and database operations where appropriate. They do not modify the real PostgreSQL password or delete real credentials.

## Demo walkthrough

1. Start the application and open the interface.
2. Initialize local authentication.
3. Create `database` with username `finops_app`; do not supply a password.
4. Inspect `storage\credentials.json` and confirm no plaintext password appears.
5. Use explicit retrieve to demonstrate decryption.
6. List credentials and confirm that passwords are absent.
7. Perform unauthorized request with no or invalid authorization and inspect the audit view.
8. On a test credential only, use rotate to demonstrate local rotation.
9. For the existing `postgres_finops_app` credential, rotate only with explicit authorization and only when a rollback-capable PostgreSQL account setup is available.
10. Review audit events and confirm the log has no plaintext passwords or keys.

For database tests, run:

```powershell
.\venv\Scripts\python.exe test_database.py
```

This uses the stored credential and existing least-privilege account.

## Troubleshooting

- **Authentication unavailable:** delete only test `storage\auth_token.dpapi` and re-bootstrap. Never delete the encryption key unless all existing credentials are recoverable.
- **Credential could not be decrypted:** verify the AES key file belongs to the current Windows user and has not been replaced.
- **Database connection failed:** verify PostgreSQL is running and `postgres_finops_app` is the expected `finops_app` credential.
- **Port in use:** stop another process using port 8000 or change the local port deliberately.

## Git hygiene

The `.gitignore` excludes virtual environments, caches, credential and key files, auth token files, logs, environment files, and SQL dumps. Review with `git status` before committing.
