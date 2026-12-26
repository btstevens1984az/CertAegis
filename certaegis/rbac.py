"""Role-based access control and Active Directory group mapping."""

from __future__ import annotations

from typing import Iterable

# Platform roles — mapped from AD groups in production
ROLES = {
    "platform_admin": "Platform Administrator",
    "pki_admin": "PKI Administrator",
    "team_operator": "Team Operator",
    "approver": "Approver",
    "auditor": "Auditor",
    "viewer": "Viewer",
}

# Default AD group names (configurable)
AD_GROUP_ROLE_MAP = {
    "CERTAEGIS-PlatformAdmins": "platform_admin",
    "CERTAEGIS-PKIAdmins": "pki_admin",
    "CERTAEGIS-Operators": "team_operator",
    "CERTAEGIS-Approvers": "approver",
    "CERTAEGIS-Auditors": "auditor",
    "CERTAEGIS-Users": "viewer",
}

PERMISSIONS: dict[str, set[str]] = {
    "platform_admin": {
        "dashboard.view",
        "certs.view",
        "certs.request",
        "certs.renew",
        "certs.revoke",
        "certs.deploy",
        "certs.delete",
        "discovery.run",
        "connectors.manage",
        "policies.manage",
        "teams.manage",
        "users.manage",
        "settings.manage",
        "reports.view",
        "reports.export",
        "audit.view",
        "approvals.decide",
    },
    "pki_admin": {
        "dashboard.view",
        "certs.view",
        "certs.request",
        "certs.renew",
        "certs.revoke",
        "certs.deploy",
        "discovery.run",
        "connectors.manage",
        "policies.manage",
        "reports.view",
        "reports.export",
        "audit.view",
        "approvals.decide",
    },
    "team_operator": {
        "dashboard.view",
        "certs.view",
        "certs.request",
        "certs.renew",
        "certs.deploy",
        "discovery.run",
        "reports.view",
    },
    "approver": {
        "dashboard.view",
        "certs.view",
        "approvals.decide",
        "reports.view",
        "audit.view",
    },
    "auditor": {
        "dashboard.view",
        "certs.view",
        "reports.view",
        "reports.export",
        "audit.view",
    },
    "viewer": {
        "dashboard.view",
        "certs.view",
        "reports.view",
    },
}


def normalize_groups(groups: Iterable[str]) -> list[str]:
    cleaned = []
    for g in groups:
        name = g.strip()
        if name:
            cleaned.append(name)
    return cleaned


def roles_from_ad_groups(groups: Iterable[str], access_group: str) -> list[str]:
    """Return roles if the user is in the required access group; otherwise empty (deny)."""
    names = {g.lower() for g in normalize_groups(groups)}
    # Also accept CN=Group,... DN fragments
    cn_names = set()
    for g in names:
        if g.startswith("cn="):
            cn_names.add(g.split(",", 1)[0][3:])
        else:
            cn_names.add(g)
    if access_group.lower() not in cn_names and access_group.lower() not in names:
        return []
    roles: list[str] = []
    for group, role in AD_GROUP_ROLE_MAP.items():
        if group.lower() in cn_names or group.lower() in names:
            if role not in roles:
                roles.append(role)
    if not roles:
        roles.append("viewer")
    return roles


def permissions_for(roles: Iterable[str]) -> set[str]:
    perms: set[str] = set()
    for role in roles:
        perms |= PERMISSIONS.get(role, set())
    return perms


def has_permission(roles: Iterable[str], permission: str) -> bool:
    return permission in permissions_for(roles)


def highest_role(roles: Iterable[str]) -> str:
    order = ["platform_admin", "pki_admin", "approver", "team_operator", "auditor", "viewer"]
    role_set = set(roles)
    for role in order:
        if role in role_set:
            return role
    return "viewer"
