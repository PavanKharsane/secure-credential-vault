# Secure Credential Vault Demo Guide

## Before presenting

1. Open PowerShell.
2. Activate the environment:

```powershell
cd C:\path\to\secure-credential-vault
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

3. Do not start PostgreSQL rotation until the existing demo credential and account have been verified.

## Start

```powershell
python main.py
```

Open `http://127.0.0.1:8000`.

## Scenario 1: Generate and store

1. Select **Initialize demo authentication**.
2. Enter `demo_database` and `demo_user`.
3. Leave password blank and select **Create / generate**.
4. Open `storage\credentials.json` in a text editor.
5. Confirm the username and encrypted field are visible, but the plaintext password is not.

## Scenario 2: List and retrieve

1. Select **List credentials**.
2. Confirm only names and usernames are shown.
3. Enter `demo_database`.
4. Select **Retrieve explicitly**.
5. Explain that plaintext appears only after an authorized, explicit action.

## Scenario 3: Database connection

With an existing database setup:

```powershell
.\venv\Scripts\python.exe test_database.py
```

The application retrieves `postgres_finops_app` and connects with `finops_app`.

## Scenario 4: Unauthorized access

1. Clear or change the token field.
2. Select **List credentials** or **Retrieve explicitly**.
3. Confirm HTTP 401/503 behavior.
4. Select **Audit history** with the valid token and show the unauthorized event.

## Scenario 5: Tampering

1. Run tests only:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_encryption -v
```

Explain that a tampered GCM ciphertext fails authentication. Do not modify the real credential file during a presentation.

## Scenario 6: Audit

1. Select **Audit history** with valid authorization.
2. Show successful and failed events.
3. Point out that no password or key is in the event JSON.

## Scenario 7: Rotation

For a non-database test credential:

1. Enter `demo_database`.
2. Select **Rotate**.
3. Confirm no plaintext password is returned.

For `postgres_finops_app`, use rotation only after confirming the role permissions and recovery procedure. The endpoint does not run automatically during startup or setup.

## Scenario 8: Share a generic secret with one local application

Use the local administrator bearer token from the demo UI with an HTTP client:

1. `POST /vault/secrets` with `{"name":"payments-api","secret_type":"api_key","values":{"api_key":"<API_KEY>"}}`.
2. `POST /vault/apps` with `{"name":"billing-service","read_secrets":["payments-api"]}`.
3. Capture the returned application token once and place it in that application's operating-system-protected secret store. Do not copy it into source code, logs, or this guide.
4. From the local application, call `GET /v1/secrets/payments-api` with `Authorization: Bearer <APPLICATION_TOKEN>`.
5. Confirm `GET /v1/secrets` returns only the names/types in that application's scope and a request for an ungranted name returns HTTP 403.
6. Rotate the token with `POST /vault/apps/billing-service/rotate-token`, then confirm the old token no longer works.

Only a local administrator can create/update/delete secrets or change application scopes. Application tokens are read-only and the service rejects non-loopback clients. This workflow is for a trusted, single-user Windows machine—not a shared host.
