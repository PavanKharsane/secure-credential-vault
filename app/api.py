import ipaddress
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from app.audit_logger import log_credential_access, read_audit_events
from app.application_access import (
    create_application,
    delete_application,
    list_applications,
    rotate_application_token,
    update_application_scopes,
)
from app.auth import bootstrap_token, require_application_access, require_local_admin
from app.credential_store import (
    delete_credential,
    initialize_storage,
    list_credentials,
    retrieve_credential,
    store_credential,
)
from app.database import update_database_password, verify_database_connection
from app.password_generator import generate_password
from app.secret_store import (
    create_secret,
    delete_secret,
    list_secrets,
    retrieve_secret,
    update_secret,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_storage()
    yield


app = FastAPI(
    title="Secure Credential Vault",
    docs_url="/docs",
    redoc_url=None,
    lifespan=lifespan,
)

_rate_state: dict[str, deque] = defaultdict(deque)


@app.exception_handler(RequestValidationError)
async def sanitized_validation_error(request: Request, _: RequestValidationError):
    log_credential_access(
        "*",
        "failure",
        requester="api",
        operation="request_validation",
        failure_category="invalid_request",
    )
    return JSONResponse(
        status_code=422,
        content={"detail": "Request validation failed."},
    )


@app.middleware("http")
async def local_access_controls(request: Request, call_next):
    client = request.client
    try:
        is_local = client is not None and ipaddress.ip_address(client.host).is_loopback
    except ValueError:
        is_local = client is not None and client.host.lower() == "localhost"
    if not is_local:
        return JSONResponse(status_code=403, content={"detail": "Local access only."})

    path = request.url.path
    is_write = request.method in {"POST", "PUT", "DELETE"}
    if is_write and (
        path == "/auth/bootstrap"
        or path.startswith("/credentials")
        or path.startswith("/vault/")
    ):
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        window = _rate_state[client]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= 20:
            log_credential_access("*", "failure", requester=client.host,
                                  operation="rate_limit", failure_category="rate_limited")
            return JSONResponse(status_code=429, content={"detail": "Too many requests."})
        window.append(now)
    return await call_next(request)


class CredentialCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=1, max_length=256)
    password: Optional[str] = Field(default=None, min_length=1, max_length=4096)


class CredentialUpdate(BaseModel):
    username: Optional[str] = Field(default=None, min_length=1, max_length=256)
    password: Optional[str] = Field(default=None, min_length=1, max_length=4096)


class SecretCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    secret_type: Literal["database", "api_key", "service", "certificate"]
    values: dict[str, str] = Field(min_length=1)


class SecretUpdate(BaseModel):
    secret_type: Literal["database", "api_key", "service", "certificate"]
    values: dict[str, str] = Field(min_length=1)


class ApplicationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    read_secrets: list[str] = Field(default_factory=list, max_length=100)


class ApplicationScopes(BaseModel):
    read_secrets: list[str] = Field(max_length=100)


def _validate_secret_scopes(read_secrets: list[str]) -> None:
    known_secrets = {secret["name"] for secret in list_secrets()}
    if not set(read_secrets).issubset(known_secrets):
        raise ValueError("Every read scope must reference an existing secret.")


def _audit_failure(name: str, requester: str, operation: str, category: str) -> None:
    log_credential_access(
        name,
        "failure",
        requester=requester,
        operation=operation,
        failure_category=category,
    )


@app.get("/health")
def health():
    return {"status": "ok", "database_required": False}


@app.post("/vault/secrets")
def create_vault_secret(
    payload: SecretCreate,
    _: str = Depends(require_local_admin),
):
    try:
        create_secret(payload.name, payload.secret_type, payload.values)
    except FileExistsError as exc:
        _audit_failure(payload.name, "local-admin", "vault_secret_store", "secret_already_exists")
        raise HTTPException(status_code=409, detail="Secret already exists.") from exc
    except (TypeError, ValueError) as exc:
        _audit_failure(payload.name, "local-admin", "vault_secret_store", "invalid_secret_data")
        raise HTTPException(status_code=400, detail="Secret data is invalid.") from exc
    except Exception as exc:
        _audit_failure(payload.name, "local-admin", "vault_secret_store", "storage_failure")
        raise HTTPException(status_code=500, detail="Secret could not be stored.") from exc
    log_credential_access(
        payload.name,
        "success",
        requester="local-admin",
        operation="vault_secret_store",
    )
    return {"name": payload.name.strip(), "secret_type": payload.secret_type, "status": "stored"}


@app.get("/vault/secrets")
def vault_secrets(_: str = Depends(require_local_admin)):
    try:
        return {"secrets": list_secrets()}
    except Exception as exc:
        _audit_failure("*", "local-admin", "vault_secret_list", "storage_failure")
        raise HTTPException(status_code=500, detail="Secret metadata could not be loaded.") from exc


@app.get("/vault/secrets/{name}")
def vault_secret(name: str, _: str = Depends(require_local_admin)):
    try:
        secret = retrieve_secret(name)
    except KeyError as exc:
        _audit_failure(name, "local-admin", "vault_secret_retrieve", "secret_not_found")
        raise HTTPException(status_code=404, detail="Secret not found.") from exc
    except ValueError as exc:
        _audit_failure(name, "local-admin", "vault_secret_retrieve", "invalid_secret_data")
        raise HTTPException(status_code=422, detail="Secret could not be validated or decrypted.") from exc
    except Exception as exc:
        _audit_failure(name, "local-admin", "vault_secret_retrieve", "storage_failure")
        raise HTTPException(status_code=500, detail="Secret retrieval failed.") from exc
    log_credential_access(
        name,
        "success",
        requester="local-admin",
        operation="vault_secret_retrieve",
    )
    return secret


@app.put("/vault/secrets/{name}")
def update_vault_secret(
    name: str,
    payload: SecretUpdate,
    _: str = Depends(require_local_admin),
):
    try:
        update_secret(name, payload.secret_type, payload.values)
    except KeyError as exc:
        _audit_failure(name, "local-admin", "vault_secret_update", "secret_not_found")
        raise HTTPException(status_code=404, detail="Secret not found.") from exc
    except (TypeError, ValueError) as exc:
        _audit_failure(name, "local-admin", "vault_secret_update", "invalid_secret_data")
        raise HTTPException(status_code=400, detail="Secret data is invalid.") from exc
    except Exception as exc:
        _audit_failure(name, "local-admin", "vault_secret_update", "storage_failure")
        raise HTTPException(status_code=500, detail="Secret could not be stored.") from exc
    log_credential_access(
        name,
        "success",
        requester="local-admin",
        operation="vault_secret_update",
    )
    return {"name": name, "secret_type": payload.secret_type, "status": "updated"}


@app.delete("/vault/secrets/{name}")
def remove_vault_secret(name: str, _: str = Depends(require_local_admin)):
    try:
        delete_secret(name)
    except KeyError as exc:
        _audit_failure(name, "local-admin", "vault_secret_delete", "secret_not_found")
        raise HTTPException(status_code=404, detail="Secret not found.") from exc
    except ValueError as exc:
        _audit_failure(name, "local-admin", "vault_secret_delete", "invalid_secret_name")
        raise HTTPException(status_code=400, detail="Secret name is invalid.") from exc
    except Exception as exc:
        _audit_failure(name, "local-admin", "vault_secret_delete", "storage_failure")
        raise HTTPException(status_code=500, detail="Secret could not be deleted.") from exc
    log_credential_access(
        name,
        "success",
        requester="local-admin",
        operation="vault_secret_delete",
    )
    return {"name": name, "status": "deleted"}


@app.post("/vault/apps")
def create_vault_application(
    payload: ApplicationCreate,
    _: str = Depends(require_local_admin),
):
    try:
        _validate_secret_scopes(payload.read_secrets)
        token, application = create_application(payload.name, payload.read_secrets)
    except FileExistsError as exc:
        _audit_failure(payload.name, "local-admin", "application_create", "application_already_exists")
        raise HTTPException(status_code=409, detail="Application already exists.") from exc
    except (TypeError, ValueError) as exc:
        _audit_failure(payload.name, "local-admin", "application_create", "invalid_application_data")
        raise HTTPException(status_code=400, detail="Application data or secret scopes are invalid.") from exc
    except Exception as exc:
        _audit_failure(payload.name, "local-admin", "application_create", "registry_failure")
        raise HTTPException(status_code=500, detail="Application could not be created.") from exc
    log_credential_access(
        payload.name,
        "success",
        requester="local-admin",
        operation="application_create",
    )
    return {
        **application,
        "token": token,
        "warning": "This token is shown once. Store it securely and never commit it.",
    }


@app.get("/vault/apps")
def vault_applications(_: str = Depends(require_local_admin)):
    try:
        return {"applications": list_applications()}
    except Exception as exc:
        _audit_failure("*", "local-admin", "application_list", "registry_failure")
        raise HTTPException(status_code=500, detail="Application metadata could not be loaded.") from exc


@app.put("/vault/apps/{name}")
def update_vault_application(
    name: str,
    payload: ApplicationScopes,
    _: str = Depends(require_local_admin),
):
    try:
        _validate_secret_scopes(payload.read_secrets)
        application = update_application_scopes(name, payload.read_secrets)
    except KeyError as exc:
        _audit_failure(name, "local-admin", "application_scopes_update", "application_not_found")
        raise HTTPException(status_code=404, detail="Application not found.") from exc
    except (TypeError, ValueError) as exc:
        _audit_failure(name, "local-admin", "application_scopes_update", "invalid_application_scopes")
        raise HTTPException(status_code=400, detail="Application scopes are invalid.") from exc
    except Exception as exc:
        _audit_failure(name, "local-admin", "application_scopes_update", "registry_failure")
        raise HTTPException(status_code=500, detail="Application scopes could not be updated.") from exc
    log_credential_access(
        name,
        "success",
        requester="local-admin",
        operation="application_scopes_update",
    )
    return application


@app.post("/vault/apps/{name}/rotate-token")
def rotate_vault_application_token(name: str, _: str = Depends(require_local_admin)):
    try:
        token = rotate_application_token(name)
    except KeyError as exc:
        _audit_failure(name, "local-admin", "application_token_rotate", "application_not_found")
        raise HTTPException(status_code=404, detail="Application not found.") from exc
    except Exception as exc:
        _audit_failure(name, "local-admin", "application_token_rotate", "registry_failure")
        raise HTTPException(status_code=500, detail="Application token could not be rotated.") from exc
    log_credential_access(
        name,
        "success",
        requester="local-admin",
        operation="application_token_rotate",
    )
    return {"name": name, "token": token, "warning": "This token is shown once. Store it securely."}


@app.delete("/vault/apps/{name}")
def revoke_vault_application(name: str, _: str = Depends(require_local_admin)):
    try:
        delete_application(name)
    except KeyError as exc:
        _audit_failure(name, "local-admin", "application_revoke", "application_not_found")
        raise HTTPException(status_code=404, detail="Application not found.") from exc
    except Exception as exc:
        _audit_failure(name, "local-admin", "application_revoke", "registry_failure")
        raise HTTPException(status_code=500, detail="Application access could not be revoked.") from exc
    log_credential_access(
        name,
        "success",
        requester="local-admin",
        operation="application_revoke",
    )
    return {"name": name, "status": "revoked"}


@app.get("/v1/secrets")
def application_secrets(application: dict = Depends(require_application_access)):
    try:
        allowed = set(application["read_secrets"])
        secrets_for_app = [
            secret for secret in list_secrets() if secret["name"] in allowed
        ]
    except Exception as exc:
        _audit_failure(
            "*",
            application["name"],
            "application_secret_list",
            "storage_failure",
        )
        raise HTTPException(status_code=500, detail="Application secret metadata could not be loaded.") from exc
    log_credential_access(
        "*",
        "success",
        requester=application["name"],
        operation="application_secret_list",
    )
    return {"secrets": secrets_for_app}


@app.get("/v1/secrets/{name}")
def application_secret(name: str, application: dict = Depends(require_application_access)):
    if name not in application["read_secrets"]:
        log_credential_access(
            name,
            "failure",
            requester=application["name"],
            operation="application_secret_read",
            failure_category="scope_denied",
        )
        raise HTTPException(status_code=403, detail="Application is not authorized for this secret.")

    try:
        secret = retrieve_secret(name)
    except KeyError as exc:
        _audit_failure(
            name,
            application["name"],
            "application_secret_read",
            "secret_not_found",
        )
        raise HTTPException(status_code=404, detail="Secret not found.") from exc
    except ValueError as exc:
        _audit_failure(
            name,
            application["name"],
            "application_secret_read",
            "invalid_secret_data",
        )
        raise HTTPException(status_code=422, detail="Secret could not be validated or decrypted.") from exc
    except Exception as exc:
        _audit_failure(
            name,
            application["name"],
            "application_secret_read",
            "storage_failure",
        )
        raise HTTPException(status_code=500, detail="Secret retrieval failed.") from exc
    log_credential_access(
        name,
        "success",
        requester=application["name"],
        operation="application_secret_read",
    )
    return secret


@app.post("/auth/bootstrap")
def auth_bootstrap(request: Request):
    if request.client and request.client.host not in {"127.0.0.1", "localhost", "::1"}:
        log_credential_access("*", "failure", requester="api",
                              operation="authorization", failure_category="unauthorized")
        raise HTTPException(status_code=403, detail="Local access only.")
    try:
        token = bootstrap_token()
    except HTTPException:
        raise
    except Exception:
        log_credential_access("*", "failure", requester="api",
                              operation="authorization", failure_category="key_protection_failure")
        raise HTTPException(status_code=500, detail="Authentication could not be initialized.")
    return {"token": token, "warning": "This token is shown once. Keep it out of logs and browser storage."}


@app.get("/credentials", dependencies=[Depends(require_local_admin)])
def credentials():
    try:
        return {"credentials": list_credentials()}
    except Exception:
        raise HTTPException(status_code=500, detail="Credential metadata could not be loaded.")


@app.post("/credentials", dependencies=[Depends(require_local_admin)])
def create_credential(payload: CredentialCreate):
    try:
        password = payload.password or generate_password()
        store_credential(payload.name, payload.username, password)
        return {"name": payload.name.strip(), "username": payload.username.strip(),
                "status": "stored", "plaintext_password_returned": False}
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Credential data is invalid.")
    except Exception:
        raise HTTPException(status_code=500, detail="Credential could not be stored.")


@app.post("/credentials/{name}/retrieve", dependencies=[Depends(require_local_admin)])
def retrieve(name: str):
    try:
        return retrieve_credential(name)
    except KeyError:
        raise HTTPException(status_code=404, detail="Credential not found.")
    except ValueError:
        raise HTTPException(status_code=422, detail="Credential could not be validated or decrypted.")
    except Exception:
        raise HTTPException(status_code=500, detail="Credential retrieval failed.")


@app.put("/credentials/{name}", dependencies=[Depends(require_local_admin)])
def update_credential(name: str, payload: CredentialUpdate):
    if payload.username is None and payload.password is None:
        raise HTTPException(status_code=400, detail="Provide a username or password.")
    try:
        current = retrieve_credential(name)
        username = payload.username if payload.username is not None else current["username"]
        password = payload.password if payload.password is not None else current["password"]
        store_credential(name, username, password)
        return {"name": name, "username": username, "status": "updated"}
    except KeyError:
        raise HTTPException(status_code=404, detail="Credential not found.")
    except ValueError:
        raise HTTPException(status_code=422, detail="Credential data is invalid.")
    except Exception:
        raise HTTPException(status_code=500, detail="Credential could not be updated.")


@app.delete("/credentials/{name}", dependencies=[Depends(require_local_admin)])
def delete(name: str):
    try:
        delete_credential(name)
        return {"name": name, "status": "deleted"}
    except KeyError:
        raise HTTPException(status_code=404, detail="Credential not found.")
    except ValueError:
        raise HTTPException(status_code=400, detail="Credential name is invalid.")
    except Exception:
        raise HTTPException(status_code=500, detail="Credential could not be deleted.")


@app.post("/credentials/{name}/rotate", dependencies=[Depends(require_local_admin)])
def rotate(name: str):
    try:
        old = retrieve_credential(name)
    except KeyError:
        raise HTTPException(status_code=404, detail="Credential not found.")
    except Exception:
        raise HTTPException(status_code=422, detail="Credential could not be validated.")

    new_password = generate_password()
    database_rotation = name == "postgres_finops_app"

    if database_rotation:
        try:
            update_database_password(old["username"], new_password)
        except Exception:
            log_credential_access(name, "failure", requester="local-admin",
                                  operation="credential_rotate", failure_category="database_update_failure")
            raise HTTPException(status_code=502, detail="Database password update failed.")

    try:
        store_credential(name, old["username"], new_password)
    except Exception:
        if database_rotation:
            try:
                update_database_password(old["username"], old["password"])
            except Exception:
                log_credential_access(name, "failure", requester="local-admin",
                                      operation="credential_rotate",
                                      failure_category="recovery_failure")
                raise HTTPException(status_code=500, detail="Credential rotation failed and database recovery may be needed.")
        log_credential_access(name, "failure", requester="local-admin",
                              operation="credential_rotate", failure_category="storage_write_failure")
        raise HTTPException(status_code=500, detail="Credential storage update failed.")

    if database_rotation and not verify_database_connection(old["username"], new_password):
        try:
            update_database_password(old["username"], old["password"])
            store_credential(name, old["username"], old["password"])
        except Exception:
            log_credential_access(name, "failure", requester="local-admin",
                                  operation="credential_rotate", failure_category="recovery_failure")
            raise HTTPException(status_code=500, detail="Rotation verification failed and recovery may be needed.")
        log_credential_access(name, "failure", requester="local-admin",
                              operation="credential_rotate", failure_category="database_verification_failure")
        raise HTTPException(status_code=502, detail="Database verification failed.")

    log_credential_access(name, "success", requester="local-admin",
                          operation="credential_rotate")
    return {"name": name, "username": old["username"], "status": "rotated",
            "plaintext_password_returned": False}


@app.get("/audit", dependencies=[Depends(require_local_admin)])
def audit(limit: int = 200):
    if limit < 1 or limit > 1000:
        raise HTTPException(status_code=400, detail="Limit must be between 1 and 1000.")
    return {"events": read_audit_events(limit)}


@app.get("/", response_class=HTMLResponse)
def interface():
    return HTMLResponse("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport"
content="width=device-width,initial-scale=1"><title>Secure Credential Vault</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f7fb;color:#182230}
header{background:#123b6d;color:white;padding:18px 24px}main{max-width:1100px;margin:24px auto;padding:0 16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px}
.card{background:white;border:1px solid #dbe3ec;border-radius:8px;padding:16px}
input,button{width:100%;box-sizing:border-box;padding:9px;margin:6px 0}button{cursor:pointer}
button.primary{background:#1769aa;color:white;border:0;border-radius:4px}
pre{max-height:300px;overflow:auto;background:#101828;color:#d7e3f4;padding:12px}
.status{color:#1769aa;font-weight:600}</style></head><body>
<header><h1>Secure Credential Vault</h1></header><main>
<div class="grid"><section class="card"><h2>Local authorization</h2>
<button class="primary" id="bootstrap">Initialize demo authentication</button>
<input id="token" type="password" placeholder="Paste one-time local token" autocomplete="off">
<button id="forget-token">Forget token</button>
</section><section class="card"><h2>Credential action</h2>
<input id="name" placeholder="Credential name"><input id="username" placeholder="Username">
<input id="password" type="password" placeholder="Optional password" autocomplete="off">
<button id="create">Create / generate</button><button id="retrieve">Retrieve explicitly</button>
<button id="rotate">Rotate</button><button id="delete">Delete</button>
</section><section class="card"><h2>System</h2><button id="health">Health</button>
<button id="list">List credentials</button><button id="audit">Audit history</button>
</section></div><section class="card"><h2>Output</h2>
<p>Retrieved passwords clear from this view after 30 seconds. This does not erase browser or process memory.</p>
<button id="clear-output">Clear output and password field</button>
<p id="status" class="status"></p><pre id="output"></pre>
</section></main><script>
const out=document.querySelector('#output'),statusEl=document.querySelector('#status');
let secretClearTimer;
let outputRevision=0;
function clearOutput(){window.clearTimeout(secretClearTimer);secretClearTimer=undefined;out.textContent='';outputRevision+=1;return outputRevision}
function authHeaders(headers={}){const token=document.querySelector('#token').value.trim();if(token)headers.Authorization='Bearer '+token;return headers}
async function call(path,options={}){
  const revision=clearOutput();
  statusEl.textContent='Working...';
  try{
    options.headers=authHeaders(options.headers||{});
    const response=await fetch(path,options);
    const data=await response.json();
    if(revision!==outputRevision)return;
    out.textContent=JSON.stringify(data,null,2);
    statusEl.textContent=response.status+' '+(response.ok?'Success':'Failed');
    if(response.ok&&path.endsWith('/retrieve')&&typeof data.password==='string'){
      secretClearTimer=window.setTimeout(()=>{
        clearOutput();
        statusEl.textContent='Retrieved output cleared';
      },30000);
    }
  }catch(error){
    if(revision!==outputRevision)return;
    out.textContent=error.message;
    statusEl.textContent='Request failed';
  }
}
document.querySelector('#bootstrap').onclick=async()=>{
  const revision=clearOutput();
  statusEl.textContent='Initializing...';
  try{
    const response=await fetch('/auth/bootstrap',{method:'POST'});
    const data=await response.json();
    if(revision!==outputRevision)return;
    if(response.ok&&data.token){
      document.querySelector('#token').value=data.token;
      out.textContent='Authentication initialized. Token loaded into this page only; it is not stored in browser storage.';
    }else{
      out.textContent=JSON.stringify(data,null,2);
    }
    statusEl.textContent=response.status+' '+(response.ok?'Success':'Failed');
  }catch(error){
    if(revision!==outputRevision)return;
    out.textContent=error.message;
    statusEl.textContent='Request failed';
  }
};
document.querySelector('#forget-token').onclick=()=>{
  document.querySelector('#token').value='';
  clearOutput();
  statusEl.textContent='Token and output cleared';
};
document.querySelector('#clear-output').onclick=()=>{
  clearOutput();
  document.querySelector('#password').value='';
  statusEl.textContent='Output and password field cleared';
};
document.querySelector('#health').onclick=()=>call('/health');
document.querySelector('#list').onclick=()=>call('/credentials');
document.querySelector('#audit').onclick=()=>call('/audit');
document.querySelector('#create').onclick=()=>{
  const passwordField=document.querySelector('#password');
  const payload={name:document.querySelector('#name').value,username:document.querySelector('#username').value};
  if(passwordField.value)payload.password=passwordField.value;
  const request=call('/credentials',{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify(payload)
  });
  passwordField.value='';
  return request;
};
document.querySelector('#retrieve').onclick=()=>call('/credentials/'+encodeURIComponent(document.querySelector('#name').value)+'/retrieve',{method:'POST'});
document.querySelector('#rotate').onclick=()=>call('/credentials/'+encodeURIComponent(document.querySelector('#name').value)+'/rotate',{method:'POST'});
document.querySelector('#delete').onclick=()=>call('/credentials/'+encodeURIComponent(document.querySelector('#name').value),{method:'DELETE'});
</script></body></html>""")
