"""Authentication: Active Directory / LDAP group gate plus lab evaluation accounts."""

from __future__ import annotations

import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from certaegis import config
from certaegis.crypto import hash_password, verify_password
from certaegis.db import audit, connect, row_to_dict, utcnow
from certaegis.rbac import highest_role, roles_from_ad_groups


def _session_expiry() -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=config.SESSION_TTL_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ldap_configured() -> bool:
    return bool(config.LDAP_URL and config.LDAP_BASE_DN)


def authenticate_ldap(username: str, password: str) -> dict[str, Any] | None:
    """Bind as the user, require membership in the access group, map AD groups to roles."""
    if not ldap_configured():
        return None
    try:
        from ldap3 import ALL, SUBTREE, Connection, Server
        from ldap3.core.exceptions import LDAPException
    except ImportError:
        return None

    server = Server(config.LDAP_URL, get_info=ALL)
    user_dn = None
    groups: list[str] = []
    display = username
    email = None

    try:
        # Search for the user with a service bind when configured, else user bind.
        if config.LDAP_BIND_DN:
            admin = Connection(server, user=config.LDAP_BIND_DN, password=config.LDAP_BIND_PASSWORD, auto_bind=True)
            admin.search(
                config.LDAP_BASE_DN,
                f"(|(sAMAccountName={username})(userPrincipalName={username})(uid={username}))",
                search_scope=SUBTREE,
                attributes=["distinguishedName", "memberOf", "displayName", "mail", "cn"],
            )
            if not admin.entries:
                admin.unbind()
                return None
            entry = admin.entries[0]
            user_dn = str(entry.distinguishedName)
            display = str(getattr(entry, "displayName", username) or username)
            email = str(entry.mail) if getattr(entry, "mail", None) else None
            groups = [str(g) for g in (entry.memberOf.values if getattr(entry, "memberOf", None) else [])]
            admin.unbind()
        else:
            user_dn = username

        user_conn = Connection(server, user=user_dn, password=password, auto_bind=True)
        if not groups:
            user_conn.search(
                config.LDAP_BASE_DN,
                f"(|(sAMAccountName={username})(userPrincipalName={username})(uid={username}))",
                search_scope=SUBTREE,
                attributes=["memberOf", "displayName", "mail"],
            )
            if user_conn.entries:
                entry = user_conn.entries[0]
                groups = [str(g) for g in (entry.memberOf.values if getattr(entry, "memberOf", None) else [])]
                display = str(getattr(entry, "displayName", username) or username)
        user_conn.unbind()
    except Exception:
        return None

    roles = roles_from_ad_groups(groups, config.AD_ACCESS_GROUP)
    if not roles:
        audit(username, "auth.denied", "ad", "Not a member of required access group")
        return None

    teams = []
    for g in groups:
        cn = g.split(",", 1)[0]
        if cn.lower().startswith("cn=certaegis-team-"):
            teams.append(cn[3:])

    return {
        "username": username,
        "display_name": display,
        "email": email,
        "source": "active_directory",
        "roles": roles,
        "teams": teams,
        "ad_groups": groups,
    }


def authenticate_local(username: str, password: str) -> dict[str, Any] | None:
    if not config.LAB_MODE:
        return None
    with connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ? AND source = 'local' AND active = 1", (username,)).fetchone()
    user = row_to_dict(row)
    if not user or not user.get("password_hash"):
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    return user


def upsert_directory_user(profile: dict[str, Any]) -> dict[str, Any]:
    with connect() as conn:
        existing = conn.execute("SELECT * FROM users WHERE username = ?", (profile["username"],)).fetchone()
        if existing:
            conn.execute(
                """UPDATE users SET display_name=?, email=?, source=?, roles=?, teams=?, ad_groups=?, active=1
                   WHERE username=?""",
                (
                    profile["display_name"],
                    profile.get("email"),
                    profile["source"],
                    json.dumps(profile["roles"]),
                    json.dumps(profile.get("teams") or []),
                    json.dumps(profile.get("ad_groups") or []),
                    profile["username"],
                ),
            )
        else:
            conn.execute(
                """INSERT INTO users(username, display_name, email, password_hash, source, roles, teams, ad_groups, active, created_at)
                   VALUES(?,?,?,?,?,?,?,?,1,?)""",
                (
                    profile["username"],
                    profile["display_name"],
                    profile.get("email"),
                    None,
                    profile["source"],
                    json.dumps(profile["roles"]),
                    json.dumps(profile.get("teams") or []),
                    json.dumps(profile.get("ad_groups") or []),
                    utcnow(),
                ),
            )
        row = conn.execute("SELECT * FROM users WHERE username = ?", (profile["username"],)).fetchone()
    return row_to_dict(row)  # type: ignore[return-value]


def login(username: str, password: str, ip: str | None = None) -> dict[str, Any] | None:
    profile = None
    if ldap_configured():
        profile = authenticate_ldap(username, password)
        if profile:
            user = upsert_directory_user(profile)
        else:
            # When AD is configured, local accounts are denied unless lab mode is explicitly on.
            user = authenticate_local(username, password) if config.LAB_MODE else None
    else:
        user = authenticate_local(username, password)

    if not user:
        audit(username, "auth.failed", "session", "Invalid credentials or missing AD group", ip)
        return None

    token = secrets.token_urlsafe(32)
    with connect() as conn:
        conn.execute(
            "INSERT INTO sessions(token, user_id, created_at, expires_at) VALUES(?,?,?,?)",
            (token, user["id"], utcnow(), _session_expiry()),
        )
    audit(user["username"], "auth.login", "session", f"source={user['source']}", ip)
    user["token"] = token
    user["primary_role"] = highest_role(user.get("roles") or [])
    return user


def logout(token: str) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))


def user_from_token(token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    now = utcnow()
    with connect() as conn:
        row = conn.execute(
            """SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token = ? AND s.expires_at > ? AND u.active = 1""",
            (token, now),
        ).fetchone()
    user = row_to_dict(row)
    if user:
        user["primary_role"] = highest_role(user.get("roles") or [])
    return user


def ensure_lab_users() -> None:
    """Create evaluation accounts for lab mode. Passwords are generated once and printed at first start."""
    if not config.LAB_MODE:
        return
    seeds = [
        ("admin", "Aegis Platform Admin", ["platform_admin"], ["Platform"]),
        ("pki", "PKI Operations", ["pki_admin"], ["PKI"]),
        ("netops", "Network Operations", ["team_operator"], ["Network"]),
        ("webops", "Web Platform", ["team_operator"], ["Web"]),
        ("approver", "Change Approver", ["approver"], ["PKI"]),
        ("auditor", "Compliance Auditor", ["auditor"], ["Audit"]),
        ("viewer", "Read Only Analyst", ["viewer"], ["Audit"]),
    ]
    created: list[tuple[str, str]] = []
    with connect() as conn:
        for username, display, roles, teams in seeds:
            exists = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if exists:
                continue
            password = secrets.token_urlsafe(10)
            conn.execute(
                """INSERT INTO users(username, display_name, email, password_hash, source, roles, teams, ad_groups, active, created_at)
                   VALUES(?,?,?,?,?,?,?,?,1,?)""",
                (
                    username,
                    display,
                    f"{username}@lab.certaegis.local",
                    hash_password(password),
                    "local",
                    json.dumps(roles),
                    json.dumps(teams),
                    json.dumps([]),
                    utcnow(),
                ),
            )
            created.append((username, password))
    if created:
        creds_path = config.DATA_DIR / "lab-credentials.txt"
        lines = [
            "CertAegis lab evaluation accounts (generated once).",
            "Disable CERTAEGIS_LAB_MODE in production and use Active Directory.",
            "",
        ]
        for username, password in created:
            lines.append(f"{username}  {password}")
        creds_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            creds_path.chmod(0o600)
        except OSError:
            pass
