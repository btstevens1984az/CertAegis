"""CertAegis command-line interface."""

from __future__ import annotations

import argparse
import json
import sys

from certaegis import __version__
from certaegis.config import HOST, PORT
from certaegis.crypto import ensure_lab_ca, load_or_create_master_key
from certaegis.db import init_db
from certaegis.inventory import dashboard_stats, list_certificates, seed_demo_inventory
from certaegis.reporting import executive_report, export_csv
from certaegis.scheduler import run_cycle
from certaegis.auth import ensure_lab_users


def bootstrap() -> None:
    load_or_create_master_key()
    init_db()
    ensure_lab_ca()
    ensure_lab_users()
    seed_demo_inventory()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="certaegis", description="CertAegis — Enterprise Certificate Lifecycle Platform")
    parser.add_argument("--version", action="version", version=f"CertAegis {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the control plane web UI and API")
    p_serve.add_argument("--host", default=HOST)
    p_serve.add_argument("--port", type=int, default=PORT)

    sub.add_parser("status", help="Print inventory posture")
    sub.add_parser("renew", help="Run one renewal cycle now")
    p_report = sub.add_parser("report", help="Print the executive report")
    p_report.add_argument("--csv", action="store_true")
    sub.add_parser("doctor", help="Validate local runtime health")

    args = parser.parse_args(argv)
    bootstrap()

    if args.command == "serve":
        import uvicorn

        print(f"CertAegis {__version__} listening on http://{args.host}:{args.port}")
        uvicorn.run("certaegis.web.app:app", host=args.host, port=args.port, log_level="info")
        return 0

    if args.command == "status":
        print(json.dumps(dashboard_stats(), indent=2))
        return 0

    if args.command == "renew":
        print(json.dumps(run_cycle("cli"), indent=2))
        return 0

    if args.command == "report":
        if args.csv:
            sys.stdout.write(export_csv())
        else:
            print(json.dumps(executive_report(), indent=2, default=str))
        return 0

    if args.command == "doctor":
        stats = dashboard_stats()
        certs = list_certificates()
        print(json.dumps({"ok": True, "version": __version__, "certificates": len(certs), "stats": stats}, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
