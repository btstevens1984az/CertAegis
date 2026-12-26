"""ACME (RFC 8555) client with ARI (RFC 9773) renewal-window support."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin

import httpx

from certaegis.crypto import ari_window, load_cert

# Public ACME directories — no API keys required
DIRECTORIES = {
    "letsencrypt": "https://acme-v02.api.letsencrypt.org/directory",
    "letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "zerossl": "https://acme.zerossl.com/v2/DV90",
    "buypass": "https://api.buypass.com/acme/directory",
    "google": "https://dv.acme-v02.api.pki.goog/directory",
    "sslcom": "https://acme.ssl.com/sslcom-dv-rsa",
}


def fetch_directory(name_or_url: str = "letsencrypt-staging") -> dict[str, Any]:
    url = DIRECTORIES.get(name_or_url, name_or_url)
    with httpx.Client(timeout=20.0, follow_redirects=True) as client:
        resp = client.get(url)
        resp.raise_for_status()
        data = resp.json()
        data["_directory_url"] = url
        return data


def fetch_ari(directory: dict[str, Any], cert_pem: str) -> dict[str, Any] | None:
    """Fetch ACME Renewal Information when the CA advertises renewalInfo."""
    renewal_base = directory.get("renewalInfo")
    if not renewal_base:
        return None
    cert = load_cert(cert_pem.encode())
    # RFC 9773 cert identifier: base64url(AKI) + '.' + base64url(serial) — simplified fingerprint fallback
    serial = format(cert.serial_number, "x")
    url = urljoin(renewal_base.rstrip("/") + "/", serial)
    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(url)
            if resp.status_code >= 400:
                return None
            return resp.json()
    except Exception:
        return None


def local_ari_from_pem(cert_pem: str) -> dict[str, Any]:
    cert = load_cert(cert_pem.encode())
    return ari_window(cert.not_valid_before_utc, cert.not_valid_after_utc)


def probe_acme_directories() -> list[dict[str, Any]]:
    results = []
    for name, url in DIRECTORIES.items():
        item = {"name": name, "url": url, "reachable": False, "ari": False}
        try:
            directory = fetch_directory(url)
            item["reachable"] = True
            item["ari"] = bool(directory.get("renewalInfo"))
            item["newOrder"] = directory.get("newOrder")
        except Exception as exc:
            item["error"] = str(exc)
        results.append(item)
    return results
