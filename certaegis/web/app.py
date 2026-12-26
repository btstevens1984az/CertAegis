"""FastAPI control plane for CertAegis."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from certaegis import __version__
from certaegis.acme import probe_acme_directories
from certaegis.auth import ensure_lab_users, login, logout, user_from_token
from certaegis.config import LAB_MODE, ensure_data_dirs
from certaegis.connectors.registry import list_connectors
from certaegis.crypto import ensure_lab_ca, load_or_create_master_key
from certaegis.db import audit, connect, init_db, row_to_dict
from certaegis.inventory import (
    add_target,
    dashboard_stats,
    deploy_certificate,
    get_certificate,
    issue_certificate,
    list_certificates,
    list_targets,
    renew_certificate,
    scan_tls,
    seed_demo_inventory,
)
from certaegis.rbac import ROLES, has_permission
from certaegis.reporting import executive_report, export_csv, export_json
from certaegis.scheduler import run_cycle, start_scheduler

WEB_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(WEB_DIR / "templates"))

app = FastAPI(title="CertAegis", version=__version__, docs_url="/api/docs", redoc_url=None)
app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")


def _token(request: Request) -> str | None:
    return request.cookies.get("certaegis_session") or request.headers.get("X-CertAegis-Token")


def current_user(request: Request) -> dict[str, Any] | None:
    return user_from_token(_token(request))


def require_user(request: Request) -> dict[str, Any]:
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def require_perm(request: Request, permission: str) -> dict[str, Any]:
    user = require_user(request)
    if not has_permission(user.get("roles") or [], permission):
        raise HTTPException(status_code=403, detail="Insufficient permission")
    return user


@app.on_event("startup")
def on_startup() -> None:
    ensure_data_dirs()
    load_or_create_master_key()
    init_db()
    ensure_lab_ca()
    ensure_lab_users()
    seed_demo_inventory()
    start_scheduler(300)


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "product": "CertAegis", "version": __version__, "lab_mode": LAB_MODE}


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    return templates.TemplateResponse(
        request,
        "app.html",
        {"user": user, "version": __version__, "lab_mode": LAB_MODE, "roles": ROLES},
    )


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    if current_user(request):
        return RedirectResponse("/", status_code=302)
    return templates.TemplateResponse(request, "login.html", {"lab_mode": LAB_MODE, "version": __version__})


@app.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    user = login(username.strip(), password, ip=request.client.host if request.client else None)
    if not user:
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "lab_mode": LAB_MODE,
                "version": __version__,
                "error": "Access denied. Valid credentials and membership in the required Active Directory group are required.",
            },
            status_code=401,
        )
    resp = RedirectResponse("/", status_code=302)
    resp.set_cookie("certaegis_session", user["token"], httponly=True, samesite="lax", max_age=12 * 3600)
    return resp


@app.post("/logout")
def logout_submit(request: Request):
    token = _token(request)
    if token:
        logout(token)
    resp = RedirectResponse("/login", status_code=302)
    resp.delete_cookie("certaegis_session")
    return resp


@app.get("/api/me")
def api_me(request: Request):
    user = require_user(request)
    return {
        "username": user["username"],
        "display_name": user["display_name"],
        "roles": user.get("roles"),
        "teams": user.get("teams"),
        "primary_role": user.get("primary_role"),
        "source": user.get("source"),
    }


@app.get("/api/dashboard")
def api_dashboard(request: Request):
    require_perm(request, "dashboard.view")
    return {"stats": dashboard_stats(), "certificates": list_certificates()[:8]}


@app.get("/api/certificates")
def api_certs(request: Request, q: str | None = None, team: str | None = None):
    require_perm(request, "certs.view")
    return list_certificates(team=team, q=q)


@app.get("/api/certificates/{cert_id}")
def api_cert(request: Request, cert_id: int):
    require_perm(request, "certs.view")
    cert = get_certificate(cert_id)
    if not cert:
        raise HTTPException(404, "Certificate not found")
    return cert


@app.post("/api/certificates")
async def api_issue(request: Request):
    user = require_perm(request, "certs.request")
    payload = await request.json()
    try:
        cert = issue_certificate(payload, user["username"])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return cert


@app.post("/api/certificates/{cert_id}/renew")
def api_renew(request: Request, cert_id: int):
    user = require_perm(request, "certs.renew")
    try:
        return renew_certificate(cert_id, user["username"])
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.post("/api/certificates/{cert_id}/deploy")
def api_deploy(request: Request, cert_id: int):
    user = require_perm(request, "certs.deploy")
    try:
        return {"results": deploy_certificate(cert_id, user["username"])}
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/targets")
def api_targets(request: Request):
    require_perm(request, "certs.view")
    return list_targets()


@app.post("/api/targets")
async def api_add_target(request: Request):
    user = require_perm(request, "connectors.manage")
    payload = await request.json()
    return add_target(payload, user["username"])


@app.get("/api/connectors")
def api_connectors(request: Request):
    require_perm(request, "certs.view")
    return list_connectors()


@app.post("/api/discovery/scan")
async def api_scan(request: Request):
    user = require_perm(request, "discovery.run")
    payload = await request.json()
    host = (payload.get("host") or "").strip()
    port = int(payload.get("port") or 443)
    if not host:
        raise HTTPException(400, "host is required")
    try:
        result = scan_tls(host, port)
    except Exception as exc:
        raise HTTPException(400, f"Scan failed: {exc}") from exc
    audit(user["username"], "discovery.scan", host, f"port={port}")
    return result


@app.get("/api/reports/executive")
def api_report(request: Request):
    require_perm(request, "reports.view")
    return executive_report()


@app.get("/api/reports/export.csv")
def api_export_csv(request: Request):
    require_perm(request, "reports.export")
    return Response(export_csv(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=certaegis-inventory.csv"})


@app.get("/api/reports/export.json")
def api_export_json(request: Request):
    require_perm(request, "reports.export")
    return Response(export_json(), media_type="application/json")


@app.get("/api/audit")
def api_audit(request: Request):
    require_perm(request, "audit.view")
    with connect() as conn:
        rows = conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200").fetchall()
    return [row_to_dict(r) for r in rows]


@app.get("/api/jobs")
def api_jobs(request: Request):
    require_perm(request, "certs.view")
    with connect() as conn:
        rows = conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 100").fetchall()
    return [row_to_dict(r) for r in rows]


@app.post("/api/scheduler/run")
def api_scheduler(request: Request):
    user = require_perm(request, "certs.renew")
    return run_cycle(user["username"])


@app.get("/api/acme/directories")
def api_acme(request: Request):
    require_perm(request, "certs.view")
    return probe_acme_directories()


@app.get("/api/rbac")
def api_rbac(request: Request):
    require_perm(request, "dashboard.view")
    from certaegis.rbac import AD_GROUP_ROLE_MAP, PERMISSIONS

    return {"roles": ROLES, "permissions": {k: sorted(v) for k, v in PERMISSIONS.items()}, "ad_groups": AD_GROUP_ROLE_MAP}
