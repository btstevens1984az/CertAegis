"""Background renewal scheduler with ARI windows and expiry policy."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

from certaegis.db import audit, connect, utcnow
from certaegis.inventory import list_certificates, renew_certificate

_stop = threading.Event()
_thread: threading.Thread | None = None


def due_for_renewal(cert: dict) -> bool:
    if not cert.get("auto_renew"):
        return False
    if cert.get("status") == "revoked":
        return False
    days = cert.get("days_left")
    if days is None:
        return False
    if days <= 30:
        return True
    ari_start = cert.get("ari_start")
    if ari_start:
        try:
            start = datetime.fromisoformat(ari_start.replace("Z", "+00:00"))
            if start.tzinfo is None:
                start = start.replace(tzinfo=timezone.utc)
            return datetime.now(timezone.utc) >= start
        except ValueError:
            return False
    return False


def run_cycle(actor: str = "scheduler") -> dict:
    renewed = []
    skipped = 0
    errors = []
    for cert in list_certificates():
        if not due_for_renewal(cert):
            skipped += 1
            continue
        try:
            renew_certificate(int(cert["id"]), actor)
            renewed.append(cert["common_name"])
        except Exception as exc:
            errors.append({"cn": cert["common_name"], "error": str(exc)})
            with connect() as conn:
                conn.execute(
                    "INSERT INTO jobs(certificate_id, kind, status, detail, started_at, finished_at, actor) VALUES(?,?,?,?,?,?,?)",
                    (cert["id"], "renew", "failed", str(exc), utcnow(), utcnow(), actor),
                )
    audit(actor, "scheduler.cycle", "renewals", f"renewed={len(renewed)} skipped={skipped} errors={len(errors)}")
    return {"renewed": renewed, "skipped": skipped, "errors": errors}


def _loop(interval: int) -> None:
    while not _stop.wait(interval):
        try:
            run_cycle()
        except Exception:
            pass


def start_scheduler(interval: int = 300) -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, args=(interval,), daemon=True, name="certaegis-scheduler")
    _thread.start()


def stop_scheduler() -> None:
    _stop.set()
