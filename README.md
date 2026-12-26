<div align="center">

<img src="assets/hero-banner.svg" alt="CertAegis — Enterprise Certificate Lifecycle" width="100%"/>

<br/><br/>

![Python](https://img.shields.io/badge/Runtime-Python_3.10%2B-3EE0FF?style=for-the-badge&logo=python&logoColor=white)
![ACME](https://img.shields.io/badge/ACME-RFC_8555_%2B_ARI_9773-E0C36A?style=for-the-badge)
![AD](https://img.shields.io/badge/Access-Active_Directory_Groups-3DD68C?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-1D3154?style=for-the-badge)

</div>

---

## Why CertAegis

**CertAegis** is an enterprise certificate lifecycle platform that discovers, issues, auto-renews, deploys, and reports on certificates across web applications, servers, load balancers, network devices, Kubernetes, and Microsoft Entra ID.

It combines the strengths of ACME clients, Windows renewal agents, ARI-aware rotators, and commercial CLM suites into one control plane — with **Active Directory group access control** and **split permissions for multiple IT teams**.

| Capability | What you get |
|---|---|
| **Auto-renewal** | Background scheduler with RFC 9773-style ARI windows and 30-day policy fallback |
| **Any target** | NGINX, Apache, IIS, HAProxy, F5 BIG-IP, Kubernetes, Entra apps, PAN-OS, FortiGate, Cisco, Tomcat, Exchange, Vault/OpenBao, Windows stores, AD CS, webhooks |
| **Discovery** | Live TLS scans of any host and port |
| **Access control** | Domain users must belong to `CERTAEGIS-Users`; extra groups map to platform, PKI, operator, approver, auditor, and viewer roles |
| **Reporting** | Executive posture, team exposure, algorithm mix, CSV/JSON export, audit log |
| **Lab CA** | Built-in evaluation CA so you can issue, renew, and deploy before connecting a public ACME directory |

---

## Quick start

```bash
git clone https://github.com/btstevens1984az/CertAegis.git
cd CertAegis
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m certaegis serve
```

Open [http://127.0.0.1:8443](http://127.0.0.1:8443). First-run lab accounts are written to `data/lab-credentials.txt` (owner-only). Disable lab mode and configure LDAP before production use.

Full OS-specific instructions: [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## Production Active Directory

1. Create `CERTAEGIS-Users` plus role groups listed in [`docs/RBAC.md`](docs/RBAC.md).
2. Copy `.env.example` to `.env` and set LDAP values. Never commit `.env`.
3. Set `CERTAEGIS_LAB_MODE=false`.
4. Publish the UI behind TLS and restrict the management port.

Users who authenticate but are **not** in the access group are denied.

---

## Architecture

```mermaid
flowchart LR
    AD[Active Directory] --> UI[CertAegis Control Plane]
    UI --> INV[Inventory and Discovery]
    UI --> ACME[ACME + ARI Engine]
    ACME --> CA[Public ACME / Lab CA / AD CS]
    UI --> CONN[Connectors]
    CONN --> WEB[NGINX IIS Apache]
    CONN --> EDGE[F5 HAProxy]
    CONN --> NET[PAN-OS FortiGate Cisco]
    CONN --> ID[Entra ID Apps]
    CONN --> K8S[Kubernetes Secrets]
    UI --> RPT[Reports and Audit]
```

---

## CLI

```bash
python -m certaegis serve
python -m certaegis status
python -m certaegis renew
python -m certaegis report
python -m certaegis doctor
```

---

## Security

- Private keys encrypted at rest
- AD group gate + RBAC
- Secrets only via environment variables
- See [`SECURITY.md`](SECURITY.md)

---

## License

MIT — see [`LICENSE`](LICENSE).
