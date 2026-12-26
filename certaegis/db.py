"""SQLite persistence for inventory, jobs, RBAC, audit, and settings."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from certaegis.config import DB_PATH, ensure_data_dirs

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT,
    password_hash TEXT,
    source TEXT NOT NULL DEFAULT 'local',
    roles TEXT NOT NULL DEFAULT '["viewer"]',
    teams TEXT NOT NULL DEFAULT '[]',
    ad_groups TEXT NOT NULL DEFAULT '[]',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS teams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT,
    ad_group TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    common_name TEXT NOT NULL,
    sans TEXT NOT NULL DEFAULT '[]',
    issuer TEXT,
    serial TEXT,
    fingerprint TEXT UNIQUE,
    not_before TEXT,
    not_after TEXT,
    days_left INTEGER,
    key_algorithm TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    source TEXT NOT NULL DEFAULT 'lab',
    team TEXT,
    environment TEXT DEFAULT 'production',
    owner TEXT,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    ari_start TEXT,
    ari_end TEXT,
    last_renewed_at TEXT,
    next_check_at TEXT,
    cert_pem TEXT,
    chain_pem TEXT,
    key_pem_enc TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id INTEGER,
    name TEXT NOT NULL,
    connector TEXT NOT NULL,
    hostname TEXT,
    config_json TEXT NOT NULL DEFAULT '{}',
    last_deploy_at TEXT,
    last_deploy_status TEXT,
    team TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(certificate_id) REFERENCES certificates(id)
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id INTEGER,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT,
    started_at TEXT,
    finished_at TEXT,
    actor TEXT,
    FOREIGN KEY(certificate_id) REFERENCES certificates(id)
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id INTEGER,
    action TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT,
    reason TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT,
    action TEXT NOT NULL,
    resource TEXT,
    detail TEXT,
    ip TEXT
);

CREATE TABLE IF NOT EXISTS discoveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    common_name TEXT,
    issuer TEXT,
    not_after TEXT,
    days_left INTEGER,
    fingerprint TEXT,
    scanned_at TEXT NOT NULL
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    ensure_data_dirs()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    for key in ("sans", "roles", "teams", "ad_groups", "config_json"):
        if key in data and isinstance(data[key], str):
            try:
                data[key] = json.loads(data[key])
            except json.JSONDecodeError:
                pass
    return data


def get_setting(key: str, default: str | None = None) -> str | None:
    with connect() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def audit(actor: str | None, action: str, resource: str | None = None, detail: str | None = None, ip: str | None = None) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO audit(at, actor, action, resource, detail, ip) VALUES(?,?,?,?,?,?)",
            (utcnow(), actor, action, resource, detail, ip),
        )
