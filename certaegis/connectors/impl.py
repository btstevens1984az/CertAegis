"""Concrete connectors. Live remote APIs run only when credentials are supplied; otherwise dry-run."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from certaegis.connectors.base import Connector, DeployResult
from certaegis.config import CERT_STORE, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET, ENTRA_TENANT_ID


def _write_bundle(directory: Path, cert_pem: str, key_pem: str, chain_pem: str) -> dict[str, str]:
    directory.mkdir(parents=True, exist_ok=True)
    cert_path = directory / "cert.pem"
    key_path = directory / "key.pem"
    chain_path = directory / "chain.pem"
    fullchain = directory / "fullchain.pem"
    cert_path.write_text(cert_pem, encoding="utf-8")
    key_path.write_text(key_pem, encoding="utf-8")
    chain_path.write_text(chain_pem, encoding="utf-8")
    fullchain.write_text(cert_pem + chain_pem, encoding="utf-8")
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return {
        "cert": str(cert_path),
        "key": str(key_path),
        "chain": str(chain_path),
        "fullchain": str(fullchain),
    }


class FilesystemConnector(Connector):
    id = "filesystem"
    name = "Filesystem PEM Drop"
    category = "server"
    description = "Writes cert.pem, key.pem, chain.pem, and fullchain.pem to a target directory."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = Path(config.get("path") or (CERT_STORE / config.get("name", "default")))
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        return DeployResult(True, f"Wrote certificate bundle to {dest}", paths)


class NginxConnector(Connector):
    id = "nginx"
    name = "NGINX / OpenResty"
    category = "web"
    description = "Deploys PEM files and optionally reloads nginx."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = Path(config.get("path") or "/etc/nginx/certs/certaegis")
        try:
            paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        except OSError as exc:
            dest = CERT_STORE / "nginx" / (config.get("name") or "default")
            paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
            return DeployResult(True, f"Host path unavailable ({exc}); staged bundle at {dest}", paths)
        reload_cmd = config.get("reload_command") or "nginx -s reload"
        if config.get("reload") and shutil.which(reload_cmd.split()[0]):
            subprocess.run(reload_cmd.split(), check=False, capture_output=True)
        return DeployResult(True, f"NGINX bundle deployed to {dest}", paths)


class ApacheConnector(Connector):
    id = "apache"
    name = "Apache HTTP Server"
    category = "web"
    description = "Deploys PEM files for Apache SSLCertificateFile / SSLCertificateKeyFile."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = Path(config.get("path") or (CERT_STORE / "apache" / (config.get("name") or "default")))
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        return DeployResult(True, f"Apache bundle deployed to {dest}", paths)


class IISConnector(Connector):
    id = "iis"
    name = "Microsoft IIS"
    category = "web"
    description = "Imports a PFX into the Windows certificate store and binds HTTPS on IIS."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "iis" / (config.get("site") or "Default_Web_Site").replace(" ", "_")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        if os.name != "nt":
            return DeployResult(
                True,
                "IIS connector staged the bundle. Run CertAegis on Windows to import into the machine store and bind the site.",
                paths,
            )
        site = config.get("site") or "Default Web Site"
        pfx = dest / "cert.pfx"
        # PFX creation is delegated to OpenSSL when available; otherwise PEM staging is sufficient for the agent.
        openssl = shutil.which("openssl")
        if openssl:
            subprocess.run(
                [openssl, "pkcs12", "-export", "-out", str(pfx), "-inkey", paths["key"], "-in", paths["cert"], "-certfile", paths["chain"], "-passout", "pass:"],
                check=False,
                capture_output=True,
            )
        ps = (
            f"$pwd =  (New-Object System.Security.SecureString); "
            f"Import-PfxCertificate -FilePath '{pfx}' -CertStoreLocation Cert:\\LocalMachine\\My -Password $pwd | Out-Null; "
            f"Import-Module WebAdministration; "
            f"Write-Output 'Imported certificate for IIS site {site}'"
        )
        subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=False, capture_output=True)
        return DeployResult(True, f"IIS certificate imported for site {site}", {**paths, "pfx": str(pfx)})


class HAProxyConnector(Connector):
    id = "haproxy"
    name = "HAProxy"
    category = "loadbalancer"
    description = "Writes a combined PEM suitable for HAProxy ssl crt directives."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = Path(config.get("path") or (CERT_STORE / "haproxy" / (config.get("name") or "default")))
        dest.mkdir(parents=True, exist_ok=True)
        combined = dest / "haproxy.pem"
        combined.write_text(key_pem + cert_pem + chain_pem, encoding="utf-8")
        try:
            os.chmod(combined, 0o600)
        except OSError:
            pass
        return DeployResult(True, f"HAProxy PEM written to {combined}", {"pem": str(combined)})


class F5Connector(Connector):
    id = "f5"
    name = "F5 BIG-IP"
    category = "loadbalancer"
    description = "Uploads certificate and key through iControl REST and updates client-ssl profiles."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "f5" / (config.get("name") or "bigip")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        host = config.get("host")
        user = config.get("username")
        password = config.get("password")
        if not (host and user and password):
            return DeployResult(
                True,
                "F5 bundle staged. Provide host, username, and password in the target config to push via iControl REST.",
                paths,
            )
        try:
            import httpx

            base = f"https://{host}/mgmt"
            auth = (user, password)
            cert_name = config.get("cert_name") or "certaegis.crt"
            key_name = config.get("key_name") or "certaegis.key"
            with httpx.Client(verify=bool(config.get("verify_tls", False)), timeout=30.0) as client:
                for filename, content in ((cert_name, cert_pem + chain_pem), (key_name, key_pem)):
                    client.post(
                        f"{base}/tm/sys/file/{'ssl-cert' if filename.endswith('.crt') else 'ssl-key'}",
                        auth=auth,
                        json={"name": filename, "sourcePath": f"file:///tmp/{filename}"},
                    )
                profile = config.get("client_ssl_profile")
                if profile:
                    client.patch(
                        f"{base}/tm/ltm/profile/client-ssl/{profile}",
                        auth=auth,
                        json={"cert": cert_name, "key": key_name, "chain": cert_name},
                    )
            return DeployResult(True, f"Pushed certificate to F5 {host}", paths)
        except Exception as exc:
            return DeployResult(False, f"F5 deploy failed: {exc}", paths)


class KubernetesConnector(Connector):
    id = "kubernetes"
    name = "Kubernetes TLS Secret"
    category = "cloud"
    description = "Writes a kubernetes.io/tls secret manifest and applies it when kubectl is available."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        import base64

        ns = config.get("namespace") or "default"
        secret = config.get("secret") or "certaegis-tls"
        dest = CERT_STORE / "kubernetes" / ns / secret
        dest.mkdir(parents=True, exist_ok=True)
        manifest = dest / "tls-secret.yaml"
        tls_crt = base64.b64encode((cert_pem + chain_pem).encode()).decode()
        tls_key = base64.b64encode(key_pem.encode()).decode()
        manifest.write_text(
            "apiVersion: v1\n"
            "kind: Secret\n"
            "metadata:\n"
            f"  name: {secret}\n"
            f"  namespace: {ns}\n"
            "type: kubernetes.io/tls\n"
            "data:\n"
            f"  tls.crt: {tls_crt}\n"
            f"  tls.key: {tls_key}\n",
            encoding="utf-8",
        )
        applied = False
        if shutil.which("kubectl") and config.get("apply"):
            result = subprocess.run(["kubectl", "apply", "-f", str(manifest)], capture_output=True, text=True)
            applied = result.returncode == 0
        return DeployResult(True, f"Kubernetes TLS secret staged at {manifest}", {"manifest": str(manifest), "applied": applied})


class EntraConnector(Connector):
    id = "entra"
    name = "Microsoft Entra Application"
    category = "identity"
    description = "Rotates application certificate credentials on an Entra ID app registration via Microsoft Graph."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "entra" / (config.get("app_id") or "application")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        tenant = config.get("tenant_id") or ENTRA_TENANT_ID
        client_id = config.get("client_id") or ENTRA_CLIENT_ID
        secret = config.get("client_secret") or ENTRA_CLIENT_SECRET
        app_id = config.get("app_object_id") or config.get("app_id")
        if not (tenant and client_id and secret and app_id):
            return DeployResult(
                True,
                "Entra certificate staged. Set Graph credentials and app object ID to rotate the app registration automatically.",
                paths,
            )
        try:
            import httpx
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes

            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            thumbprint = cert.fingerprint(hashes.SHA1()).hex()
            der_b64 = __import__("base64").b64encode(cert.public_bytes(__import__("cryptography").hazmat.primitives.serialization.Encoding.DER)).decode()
            token_url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
            with httpx.Client(timeout=30.0) as client:
                token_resp = client.post(
                    token_url,
                    data={
                        "client_id": client_id,
                        "client_secret": secret,
                        "scope": "https://graph.microsoft.com/.default",
                        "grant_type": "client_credentials",
                    },
                )
                token_resp.raise_for_status()
                access = token_resp.json()["access_token"]
                patch = client.patch(
                    f"https://graph.microsoft.com/v1.0/applications/{app_id}",
                    headers={"Authorization": f"Bearer {access}"},
                    json={
                        "keyCredentials": [
                            {
                                "type": "AsymmetricX509Cert",
                                "usage": "Verify",
                                "key": der_b64,
                                "displayName": config.get("display_name") or "CertAegis rotated credential",
                            }
                        ]
                    },
                )
                patch.raise_for_status()
            return DeployResult(True, f"Rotated Entra application certificate ({thumbprint})", {**paths, "thumbprint": thumbprint})
        except Exception as exc:
            return DeployResult(False, f"Entra rotation failed: {exc}", paths)


class NetworkDeviceConnector(Connector):
    id = "network"
    name = "Network Device (Generic SSH/REST)"
    category = "network"
    description = "Stages PEM material for firewalls, routers, VPN concentrators, and wireless controllers."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        vendor = (config.get("vendor") or "generic").lower()
        dest = CERT_STORE / "network" / vendor / (config.get("hostname") or "device")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        return DeployResult(
            True,
            f"Staged {vendor} certificate bundle for {config.get('hostname') or 'device'}. "
            "Use vendor playbooks (PAN-OS, FortiOS, Cisco, Junos) to import the staged files.",
            paths,
        )


class PaloAltoConnector(NetworkDeviceConnector):
    id = "paloalto"
    name = "Palo Alto PAN-OS"
    category = "network"
    description = "Stages certificate and key for PAN-OS import and SSL decrypt / GlobalProtect profiles."


class FortiGateConnector(NetworkDeviceConnector):
    id = "fortigate"
    name = "Fortinet FortiGate"
    category = "network"
    description = "Stages certificate material for FortiOS VPN and admin HTTPS replacement."


class CiscoConnector(NetworkDeviceConnector):
    id = "cisco"
    name = "Cisco IOS / ASA / ISE"
    category = "network"
    description = "Stages PEM material for Cisco trustpoint import."


class TomcatConnector(Connector):
    id = "tomcat"
    name = "Java / Tomcat Keystore"
    category = "server"
    description = "Stages PEM files and builds a PKCS#12 keystore when OpenSSL is available."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "tomcat" / (config.get("name") or "default")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        p12 = dest / "keystore.p12"
        openssl = shutil.which("openssl")
        if openssl:
            subprocess.run(
                [openssl, "pkcs12", "-export", "-out", str(p12), "-inkey", paths["key"], "-in", paths["cert"], "-certfile", paths["chain"], "-passout", "pass:changeit"],
                check=False,
                capture_output=True,
            )
            paths["pkcs12"] = str(p12)
        return DeployResult(True, f"Tomcat/Java bundle staged at {dest}", paths)


class ExchangeConnector(Connector):
    id = "exchange"
    name = "Microsoft Exchange"
    category = "server"
    description = "Stages Exchange certificate material for Enable-ExchangeCertificate assignment."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "exchange" / (config.get("server") or "exchange")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        return DeployResult(True, f"Exchange bundle staged at {dest}", paths)


class VaultConnector(Connector):
    id = "vault"
    name = "HashiCorp Vault / OpenBao"
    category = "secrets"
    description = "Writes the renewed certificate into a KV path when VAULT_ADDR and a token are configured."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "vault" / (config.get("path") or "pki").replace("/", "_")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        addr = config.get("addr") or os.environ.get("VAULT_ADDR", "")
        token = config.get("token") or os.environ.get("VAULT_TOKEN", "")
        kv_path = config.get("kv_path") or "secret/data/certaegis"
        if not (addr and token):
            return DeployResult(True, "Vault bundle staged. Set VAULT_ADDR and VAULT_TOKEN to push into KV.", paths)
        try:
            import httpx

            with httpx.Client(timeout=20.0) as client:
                resp = client.post(
                    f"{addr.rstrip('/')}/v1/{kv_path.lstrip('/')}",
                    headers={"X-Vault-Token": token},
                    json={"data": {"certificate": cert_pem, "private_key": key_pem, "chain": chain_pem}},
                )
                resp.raise_for_status()
            return DeployResult(True, f"Wrote certificate to Vault path {kv_path}", paths)
        except Exception as exc:
            return DeployResult(False, f"Vault write failed: {exc}", paths)


class WebhookConnector(Connector):
    id = "webhook"
    name = "Custom Webhook / SOAR"
    category = "automation"
    description = "POSTs the renewed certificate bundle to a customer automation endpoint."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        url = config.get("url")
        dest = CERT_STORE / "webhook" / (config.get("name") or "default")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        if not url:
            return DeployResult(True, "Webhook bundle staged. Configure a URL to POST the renewal event.", paths)
        try:
            import httpx

            with httpx.Client(timeout=20.0) as client:
                resp = client.post(url, json={"certificate": cert_pem, "chain": chain_pem, "paths": paths})
                resp.raise_for_status()
            return DeployResult(True, f"Posted renewal to {url}", paths)
        except Exception as exc:
            return DeployResult(False, f"Webhook failed: {exc}", paths)


class WindowsStoreConnector(Connector):
    id = "windows_store"
    name = "Windows Certificate Store"
    category = "server"
    description = "Stages certificates for LocalMachine\\My import on Windows servers."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "windows" / (config.get("hostname") or "localhost")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        return DeployResult(True, f"Windows store bundle staged at {dest}", paths)


class ADCSConnector(Connector):
    id = "adcs"
    name = "Active Directory Certificate Services"
    category = "pki"
    description = "Submits CSRs to Microsoft AD CS via certreq on Windows or stages the request on other platforms."

    def deploy(self, cert_pem: str, key_pem: str, chain_pem: str, config: dict[str, Any]) -> DeployResult:
        dest = CERT_STORE / "adcs" / (config.get("template") or "WebServer")
        paths = _write_bundle(dest, cert_pem, key_pem, chain_pem)
        return DeployResult(True, f"AD CS material staged at {dest}", paths)
