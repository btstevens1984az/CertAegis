"""Certificate inventory, issuance, renewal, deployment, and TLS discovery."""

from __future__ import annotations

import json
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from certaegis.connectors.registry import get_connector
from certaegis.crypto import (
    ari_window,
    cert_summary,
    decrypt_secret,
    encrypt_secret,
    issue_lab_certificate,
    load_cert,
)
from certaegis.db import audit, connect, row_to_dict, utcnow


def _days_left(not_after: str | None) -> int | None:
    if not not_after:
        return None
    try:
        dt = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
    except ValueError:
        return None


def status_for(days_left: int | None, current: str = "active") -> str:
    if current == "revoked":
        return "revoked"
    if days_left is None:
        return current
    if days_left < 0:
        return "expired"
    if days_left <= 7:
        return "critical"
    if days_left <= 30:
        return "expiring"
    return "active"


def list_certificates(team: str | None = None, q: str | None = None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM certificates"
    params: list[Any] = []
    clauses = []
    if team:
        clauses.append("team = ?")
        params.append(team)
    if q:
        clauses.append("(common_name LIKE ? OR issuer LIKE ? OR sans LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like, like])
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY days_left ASC, common_name ASC"
    with connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    items = []
    for row in rows:
        item = row_to_dict(row)
        if not item:
            continue
        item.pop("key_pem_enc", None)
        item["days_left"] = _days_left(item.get("not_after"))
        item["status"] = status_for(item["days_left"], item.get("status") or "active")
        items.append(item)
    return items


def get_certificate(cert_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM certificates WHERE id = ?", (cert_id,)).fetchone()
    item = row_to_dict(row)
    if item:
        item.pop("key_pem_enc", None)
        item["days_left"] = _days_left(item.get("not_after"))
        item["status"] = status_for(item["days_left"], item.get("status") or "active")
    return item


def _insert_issued(issued: dict[str, Any], meta: dict[str, Any], actor: str) -> dict[str, Any]:
    summary = issued["summary"]
    now = utcnow()
    ari = ari_window(
        datetime.fromisoformat(summary["not_before"]),
        datetime.fromisoformat(summary["not_after"]),
    )
    with connect() as conn:
        cur = conn.execute(
            """INSERT INTO certificates(
                common_name, sans, issuer, serial, fingerprint, not_before, not_after, days_left,
                key_algorithm, status, source, team, environment, owner, auto_renew, ari_start, ari_end,
                last_renewed_at, cert_pem, chain_pem, key_pem_enc, notes, created_at, updated_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                summary["subject_cn"],
                json.dumps(summary["sans"]),
                summary["issuer_cn"],
                summary["serial"],
                summary["fingerprint"],
                summary["not_before"],
                summary["not_after"],
                summary["days_left"],
                summary["key_algorithm"],
                status_for(summary["days_left"]),
                meta.get("source") or "lab",
                meta.get("team") or "Platform",
                meta.get("environment") or "production",
                meta.get("owner") or actor,
                1 if meta.get("auto_renew", True) else 0,
                ari["suggested_start"],
                ari["suggested_end"],
                now,
                issued["certificate_pem"],
                issued["chain_pem"],
                encrypt_secret(issued["private_key_pem"]),
                meta.get("notes"),
                now,
                now,
            ),
        )
        cert_id = cur.lastrowid
    audit(actor, "cert.issue", summary["subject_cn"], f"id={cert_id}")
    return get_certificate(int(cert_id))  # type: ignore[arg-type]


def issue_certificate(payload: dict[str, Any], actor: str) -> dict[str, Any]:
    cn = (payload.get("common_name") or "").strip()
    if not cn:
        raise ValueError("common_name is required")
    sans = payload.get("sans") or [cn]
    if isinstance(sans, str):
        sans = [s.strip() for s in sans.split(",") if s.strip()]
    days = int(payload.get("days") or 90)
    algorithm = payload.get("algorithm") or "ecdsa-p256"
    issued = issue_lab_certificate(cn, sans, days=days, algorithm=algorithm)
    return _insert_issued(issued, payload, actor)


def renew_certificate(cert_id: int, actor: str) -> dict[str, Any]:
    with connect() as conn:
        row = conn.execute("SELECT * FROM certificates WHERE id = ?", (cert_id,)).fetchone()
    current = row_to_dict(row)
    if not current:
        raise KeyError("certificate not found")
    sans = current.get("sans") or [current["common_name"]]
    issued = issue_lab_certificate(current["common_name"], sans, days=90, algorithm="ecdsa-p256")
    summary = issued["summary"]
    ari = ari_window(
        datetime.fromisoformat(summary["not_before"]),
        datetime.fromisoformat(summary["not_after"]),
    )
    now = utcnow()
    with connect() as conn:
        conn.execute(
            """UPDATE certificates SET issuer=?, serial=?, fingerprint=?, not_before=?, not_after=?, days_left=?,
               key_algorithm=?, status=?, ari_start=?, ari_end=?, last_renewed_at=?, cert_pem=?, chain_pem=?,
               key_pem_enc=?, updated_at=? WHERE id=?""",
            (
                summary["issuer_cn"],
                summary["serial"],
                summary["fingerprint"],
                summary["not_before"],
                summary["not_after"],
                summary["days_left"],
                summary["key_algorithm"],
                "active",
                ari["suggested_start"],
                ari["suggested_end"],
                now,
                issued["certificate_pem"],
                issued["chain_pem"],
                encrypt_secret(issued["private_key_pem"]),
                now,
                cert_id,
            ),
        )
        conn.execute(
            "INSERT INTO jobs(certificate_id, kind, status, detail, started_at, finished_at, actor) VALUES(?,?,?,?,?,?,?)",
            (cert_id, "renew", "success", f"Renewed {current['common_name']}", now, now, actor),
        )
    audit(actor, "cert.renew", current["common_name"], f"id={cert_id}")
    deploy_certificate(cert_id, actor)
    return get_certificate(cert_id)  # type: ignore[return-value]


def deploy_certificate(cert_id: int, actor: str) -> list[dict[str, Any]]:
    with connect() as conn:
        cert_row = conn.execute("SELECT * FROM certificates WHERE id = ?", (cert_id,)).fetchone()
        targets = conn.execute("SELECT * FROM targets WHERE certificate_id = ?", (cert_id,)).fetchall()
    cert = row_to_dict(cert_row)
    if not cert:
        raise KeyError("certificate not found")
    key_pem = decrypt_secret(cert.get("key_pem_enc") or "")
    results = []
    for trow in targets:
        target = row_to_dict(trow) or {}
        connector = get_connector(target["connector"])
        cfg = target.get("config_json") or {}
        if isinstance(cfg, str):
            cfg = json.loads(cfg)
        result = connector.deploy(cert["cert_pem"], key_pem, cert.get("chain_pem") or "", cfg)
        status = "success" if result.ok else "failed"
        with connect() as conn:
            conn.execute(
                "UPDATE targets SET last_deploy_at=?, last_deploy_status=? WHERE id=?",
                (utcnow(), status, target["id"]),
            )
            conn.execute(
                "INSERT INTO jobs(certificate_id, kind, status, detail, started_at, finished_at, actor) VALUES(?,?,?,?,?,?,?)",
                (cert_id, "deploy", status, f"{target['name']}: {result.message}", utcnow(), utcnow(), actor),
            )
        results.append({"target": target["name"], "ok": result.ok, "message": result.message})
    audit(actor, "cert.deploy", cert["common_name"], f"targets={len(results)}")
    return results


def add_target(payload: dict[str, Any], actor: str) -> dict[str, Any]:
    with connect() as conn:
        cur = conn.execute(
            """INSERT INTO targets(certificate_id, name, connector, hostname, config_json, team, created_at)
               VALUES(?,?,?,?,?,?,?)""",
            (
                payload.get("certificate_id"),
                payload.get("name") or payload.get("connector"),
                payload.get("connector") or "filesystem",
                payload.get("hostname"),
                json.dumps(payload.get("config") or {}),
                payload.get("team"),
                utcnow(),
            ),
        )
        tid = cur.lastrowid
        row = conn.execute("SELECT * FROM targets WHERE id = ?", (tid,)).fetchone()
    audit(actor, "target.create", payload.get("name"), payload.get("connector"))
    return row_to_dict(row)  # type: ignore[return-value]


def list_targets() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM targets ORDER BY id DESC").fetchall()
    return [row_to_dict(r) for r in rows if r]


def scan_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
    from cryptography import x509

    cert = x509.load_der_x509_certificate(der)
    summary = cert_summary(cert)
    record = {
        "host": host,
        "port": port,
        "common_name": summary["subject_cn"],
        "issuer": summary["issuer_cn"],
        "not_after": summary["not_after"],
        "days_left": summary["days_left"],
        "fingerprint": summary["fingerprint"],
        "sans": summary["sans"],
        "key_algorithm": summary["key_algorithm"],
    }
    with connect() as conn:
        conn.execute(
            """INSERT INTO discoveries(host, port, common_name, issuer, not_after, days_left, fingerprint, scanned_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (
                host,
                port,
                record["common_name"],
                record["issuer"],
                record["not_after"],
                record["days_left"],
                record["fingerprint"],
                utcnow(),
            ),
        )
    return record


def dashboard_stats() -> dict[str, Any]:
    certs = list_certificates()
    total = len(certs)
    expiring = sum(1 for c in certs if (c.get("days_left") or 999) <= 30)
    critical = sum(1 for c in certs if (c.get("days_left") or 999) <= 7)
    expired = sum(1 for c in certs if (c.get("days_left") or 0) < 0)
    auto = sum(1 for c in certs if c.get("auto_renew"))
    with connect() as conn:
        jobs = conn.execute("SELECT status, COUNT(*) AS n FROM jobs GROUP BY status").fetchall()
        targets = conn.execute("SELECT COUNT(*) AS n FROM targets").fetchone()["n"]
        discoveries = conn.execute("SELECT COUNT(*) AS n FROM discoveries").fetchone()["n"]
        pending = conn.execute("SELECT COUNT(*) AS n FROM approvals WHERE status='pending'").fetchone()["n"]
    job_map = {r["status"]: r["n"] for r in jobs}
    return {
        "total": total,
        "expiring_30d": expiring,
        "critical_7d": critical,
        "expired": expired,
        "auto_renew": auto,
        "targets": targets,
        "discoveries": discoveries,
        "pending_approvals": pending,
        "jobs_success": job_map.get("success", 0),
        "jobs_failed": job_map.get("failed", 0),
        "healthy": max(0, total - expiring - expired),
    }


def seed_demo_inventory(actor: str = "system") -> None:
    existing = list_certificates()
    if existing:
        return
    samples = [
        {"common_name": "portal.corp.example", "sans": ["portal.corp.example", "www.corp.example"], "team": "Web", "environment": "production", "days": 18, "notes": "Public customer portal"},
        {"common_name": "vpn.corp.example", "sans": ["vpn.corp.example"], "team": "Network", "environment": "production", "days": 9, "notes": "Remote access VPN"},
        {"common_name": "f5-edge.corp.example", "sans": ["f5-edge.corp.example", "api.corp.example"], "team": "Network", "environment": "production", "days": 42, "notes": "F5 BIG-IP edge VIP"},
        {"common_name": "entra-app.corp.example", "sans": ["entra-app.corp.example"], "team": "Identity", "environment": "production", "days": 75, "notes": "Entra application certificate credential"},
        {"common_name": "k8s.corp.example", "sans": ["k8s.corp.example", "*.apps.corp.example"], "team": "Platform", "environment": "production", "days": 55, "notes": "Ingress wildcard"},
        {"common_name": "mail.corp.example", "sans": ["mail.corp.example", "autodiscover.corp.example"], "team": "Messaging", "environment": "production", "days": 6, "notes": "Exchange HTTPS"},
        {"common_name": "ldap.corp.example", "sans": ["ldap.corp.example"], "team": "Identity", "environment": "production", "days": 120, "notes": "LDAPS domain controllers"},
        {"common_name": "lab.certaegis.local", "sans": ["lab.certaegis.local"], "team": "Platform", "environment": "lab", "days": 90, "notes": "Evaluation certificate"},
    ]
    connector_cycle = ["nginx", "network", "f5", "entra", "kubernetes", "iis", "windows_store", "filesystem"]
    for idx, sample in enumerate(samples):
        cert = issue_certificate(sample, actor)
        add_target(
            {
                "certificate_id": cert["id"],
                "name": f"{sample['common_name']} / {connector_cycle[idx]}",
                "connector": connector_cycle[idx],
                "hostname": sample["common_name"],
                "team": sample["team"],
                "config": {"name": sample["common_name"], "path": None},
            },
            actor,
        )
