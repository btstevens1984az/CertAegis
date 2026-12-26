# Security Policy

## Design

- Active Directory group gate before any role is granted
- Split RBAC for platform, PKI, operators, approvers, auditors, and viewers
- Private keys encrypted at rest with a local master key (`data/master.key`, mode 0600)
- Session cookies are HttpOnly
- No API keys, tenant secrets, or personal identifiers are stored in git
- Optional Graph, F5, Vault, and webhook credentials are read from environment or target config at runtime

## Reporting a vulnerability

Open a private GitHub Security Advisory on this repository. Do not file public issues for exploitable findings.
