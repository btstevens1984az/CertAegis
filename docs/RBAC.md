# Access Control and Team Permissions

CertAegis is designed for multiple IT teams sharing one control plane.

## Domain gate

When LDAP is configured, a user must:

1. Authenticate with a valid directory password (or UPN bind).
2. Belong to the access group (`CERTAEGIS-Users` by default).

Users outside that group are denied even if their password is correct.

## Role mapping

| AD Group | Role | Typical team |
|---|---|---|
| `CERTAEGIS-PlatformAdmins` | Platform Administrator | Identity / platform engineering |
| `CERTAEGIS-PKIAdmins` | PKI Administrator | PKI / security engineering |
| `CERTAEGIS-Operators` | Team Operator | Web, network, messaging, cloud |
| `CERTAEGIS-Approvers` | Approver | Change advisory |
| `CERTAEGIS-Auditors` | Auditor | GRC / internal audit |
| `CERTAEGIS-Users` | Viewer | Read-only stakeholders |

## Split duties

- **Operators** can request, renew, and deploy certificates for their work, but cannot change platform settings or revoke without PKI rights.
- **Approvers** decide pending change requests and cannot issue certificates.
- **Auditors** can export reports and read the audit log, but cannot renew or deploy.
- **Viewers** can inspect inventory and dashboards only.
- **PKI Admins** manage policies, connectors, revocation, and renewals.
- **Platform Admins** hold every permission, including user and settings management.

Team scope is derived from `CERTAEGIS-Team-*` group membership so Network, Web, Messaging, and Identity teams can share one deployment without seeing each other's operational notes as a single undifferentiated pool.

## Lab mode

Lab mode creates local evaluation accounts for product trials. Disable it in production (`CERTAEGIS_LAB_MODE=false`) so only Active Directory identities can sign in.
