"""Executive and operational certificate reports."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from typing import Any

from certaegis.db import connect, row_to_dict, utcnow
from certaegis.inventory import dashboard_stats, list_certificates


def expiry_buckets(certs: list[dict[str, Any]] | None = None) -> dict[str, int]:
    certs = certs if certs is not None else list_certificates()
    buckets = {"expired": 0, "0-7": 0, "8-30": 0, "31-60": 0, "61-90": 0, "90+": 0}
    for c in certs:
        d = c.get("days_left")
        if d is None:
            continue
        if d < 0:
            buckets["expired"] += 1
        elif d <= 7:
            buckets["0-7"] += 1
        elif d <= 30:
            buckets["8-30"] += 1
        elif d <= 60:
            buckets["31-60"] += 1
        elif d <= 90:
            buckets["61-90"] += 1
        else:
            buckets["90+"] += 1
    return buckets


def team_breakdown() -> list[dict[str, Any]]:
    certs = list_certificates()
    teams: dict[str, dict[str, int]] = {}
    for c in certs:
        team = c.get("team") or "Unassigned"
        bucket = teams.setdefault(team, {"total": 0, "expiring": 0, "critical": 0})
        bucket["total"] += 1
        days = c.get("days_left") or 999
        if days <= 30:
            bucket["expiring"] += 1
        if days <= 7:
            bucket["critical"] += 1
    return [{"team": k, **v} for k, v in sorted(teams.items())]


def algorithm_breakdown() -> dict[str, int]:
    return dict(Counter((c.get("key_algorithm") or "unknown") for c in list_certificates()))


def executive_report() -> dict[str, Any]:
    certs = list_certificates()
    with connect() as conn:
        jobs = [row_to_dict(r) for r in conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 50").fetchall()]
        audit_rows = [row_to_dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 50").fetchall()]
    return {
        "generated_at": utcnow(),
        "stats": dashboard_stats(),
        "expiry_buckets": expiry_buckets(certs),
        "teams": team_breakdown(),
        "algorithms": algorithm_breakdown(),
        "at_risk": [c for c in certs if (c.get("days_left") or 999) <= 30],
        "recent_jobs": jobs,
        "recent_audit": audit_rows,
        "compliance": {
            "auto_renew_coverage_pct": round(
                (sum(1 for c in certs if c.get("auto_renew")) / len(certs) * 100) if certs else 100.0,
                1,
            ),
            "expiring_without_owner": [
                c["common_name"] for c in certs if (c.get("days_left") or 999) <= 30 and not c.get("owner")
            ],
        },
    }


def export_csv() -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["id", "common_name", "sans", "issuer", "not_after", "days_left", "status", "team", "environment", "auto_renew", "key_algorithm"]
    )
    for c in list_certificates():
        writer.writerow(
            [
                c.get("id"),
                c.get("common_name"),
                ",".join(c.get("sans") or []),
                c.get("issuer"),
                c.get("not_after"),
                c.get("days_left"),
                c.get("status"),
                c.get("team"),
                c.get("environment"),
                c.get("auto_renew"),
                c.get("key_algorithm"),
            ]
        )
    return buf.getvalue()


def export_json() -> str:
    return json.dumps(executive_report(), indent=2, default=str)
