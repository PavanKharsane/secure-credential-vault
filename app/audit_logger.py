import json
import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"
AUDIT_LOG_FILE = LOG_DIR / "credential_audit.log"

LOG_DIR.mkdir(parents=True, exist_ok=True)

logger = logging.getLogger("credential_audit")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    handler = RotatingFileHandler(
        AUDIT_LOG_FILE,
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8"
    )

    formatter = logging.Formatter("%(message)s")

    handler.setFormatter(formatter)
    logger.addHandler(handler)


def log_credential_access(
    credential_name: str,
    status: str,
    requester: str = "unknown",
    operation: str = "credential_access",
    failure_category: Optional[str] = None,
):
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(credential_name)[:128])
    safe_requester = re.sub(r"[^A-Za-z0-9_.@ -]", "_", str(requester)[:128])
    event = {
        "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "credential": safe_name,
        "requester": safe_requester,
        "operation": str(operation)[:64],
        "status": "success" if status == "success" else "failure",
        "failure_category": failure_category,
    }
    logger.info(json.dumps(event, separators=(",", ":")))


def read_audit_events(limit: int = 200) -> list[dict]:
    if not AUDIT_LOG_FILE.exists():
        return []

    events = []
    with AUDIT_LOG_FILE.open("r", encoding="utf-8", errors="replace") as audit_file:
        lines = audit_file.readlines()

    for line in reversed(lines[-max(1, min(limit, 1000)):]):
        try:
            event = json.loads(line)
            if isinstance(event, dict):
                events.append(event)
        except json.JSONDecodeError:
            continue
    return events