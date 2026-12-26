"""Runtime configuration loaded from environment variables and first-run defaults."""

from __future__ import annotations

import os
from pathlib import Path


def repo_root() -> Path:
    cwd = Path.cwd()
    if (cwd / "certaegis").is_dir() or (cwd / "pyproject.toml").exists():
        return cwd
    return Path(__file__).resolve().parent.parent


ROOT = repo_root()
DATA_DIR = Path(os.environ.get("CERTAEGIS_DATA_DIR", ROOT / "data"))
DB_PATH = DATA_DIR / "certaegis.db"
MASTER_KEY_PATH = DATA_DIR / "master.key"
CERT_STORE = DATA_DIR / "certs"
LAB_CA_DIR = DATA_DIR / "lab-ca"

HOST = os.environ.get("CERTAEGIS_HOST", "127.0.0.1")
PORT = int(os.environ.get("CERTAEGIS_PORT", "8443"))
LAB_MODE = os.environ.get("CERTAEGIS_LAB_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}

LDAP_URL = os.environ.get("CERTAEGIS_LDAP_URL", "").strip()
LDAP_BASE_DN = os.environ.get("CERTAEGIS_LDAP_BASE_DN", "").strip()
LDAP_BIND_DN = os.environ.get("CERTAEGIS_LDAP_BIND_DN", "").strip()
LDAP_BIND_PASSWORD = os.environ.get("CERTAEGIS_LDAP_BIND_PASSWORD", "")
AD_ACCESS_GROUP = os.environ.get("CERTAEGIS_AD_ACCESS_GROUP", "CERTAEGIS-Users").strip()

WEBHOOK_URL = os.environ.get("CERTAEGIS_WEBHOOK_URL", "").strip()

ENTRA_TENANT_ID = os.environ.get("CERTAEGIS_ENTRA_TENANT_ID", "").strip()
ENTRA_CLIENT_ID = os.environ.get("CERTAEGIS_ENTRA_CLIENT_ID", "").strip()
ENTRA_CLIENT_SECRET = os.environ.get("CERTAEGIS_ENTRA_CLIENT_SECRET", "")

SESSION_TTL_HOURS = 12
PBKDF2_ITERATIONS = 210_000


def ensure_data_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CERT_STORE.mkdir(parents=True, exist_ok=True)
    LAB_CA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
