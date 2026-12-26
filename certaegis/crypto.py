"""Cryptographic helpers: master key, envelope encryption, CSR/cert parsing, lab CA."""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certaegis.config import LAB_CA_DIR, MASTER_KEY_PATH, ensure_data_dirs


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def load_or_create_master_key() -> bytes:
    """Load or create a local Fernet master key. Never committed to git."""
    ensure_data_dirs()
    if MASTER_KEY_PATH.exists():
        return MASTER_KEY_PATH.read_bytes().strip()
    key = Fernet.generate_key()
    MASTER_KEY_PATH.write_bytes(key + b"\n")
    try:
        os.chmod(MASTER_KEY_PATH, 0o600)
    except OSError:
        pass
    return key


def fernet() -> Fernet:
    return Fernet(load_or_create_master_key())


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    return fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(token: str) -> str:
    if not token:
        return ""
    return fernet().decrypt(token.encode("ascii")).decode("utf-8")


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 210_000)
    return f"pbkdf2${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, hash_hex = stored.split("$", 2)
    except ValueError:
        return False
    if scheme != "pbkdf2":
        return False
    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(hash_hex)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 210_000)
    return secrets.compare_digest(actual, expected)


def generate_private_key(algorithm: str = "ecdsa-p256"):
    algo = algorithm.lower()
    if algo in {"rsa", "rsa-2048"}:
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if algo in {"rsa-4096"}:
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return ec.generate_private_key(ec.SECP256R1())


def key_to_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def cert_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def load_cert(pem_or_der: bytes) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(pem_or_der)
    except ValueError:
        return x509.load_der_x509_certificate(pem_or_der)


def fingerprint_sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def cert_sans(cert: x509.Certificate) -> list[str]:
    names: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names.extend(ext.value.get_values_for_type(x509.DNSName))
        names.extend(str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        pass
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn and cn[0].value not in names:
        names.insert(0, str(cn[0].value))
    return names


def cert_summary(cert: x509.Certificate) -> dict[str, Any]:
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    now = _utcnow()
    days_left = int((not_after - now).total_seconds() // 86400)
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key_algo = f"RSA-{pub.key_size}"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_algo = f"ECDSA-{pub.curve.name}"
    else:
        key_algo = type(pub).__name__
    issuer_cn = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return {
        "subject_cn": str(subject_cn[0].value) if subject_cn else "",
        "issuer_cn": str(issuer_cn[0].value) if issuer_cn else "",
        "sans": cert_sans(cert),
        "serial": format(cert.serial_number, "x"),
        "fingerprint": fingerprint_sha256(cert),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": days_left,
        "key_algorithm": key_algo,
        "signature_algorithm": cert.signature_algorithm_oid._name,
    }


def build_csr(common_name: str, sans: list[str], key) -> x509.CertificateSigningRequest:
    names = []
    for name in [common_name, *sans]:
        clean = name.strip()
        if clean and clean not in names:
            names.append(clean)
    san_list = [x509.DNSName(n) for n in names]
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
    )
    return builder.sign(key, hashes.SHA256())


def ensure_lab_ca() -> tuple[Any, x509.Certificate]:
    """Create or load the built-in evaluation CA used for lab issuance and tests."""
    ensure_data_dirs()
    key_path = LAB_CA_DIR / "ca.key"
    cert_path = LAB_CA_DIR / "ca.crt"
    if key_path.exists() and cert_path.exists():
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        cert = load_cert(cert_path.read_bytes())
        return key, cert

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CertAegis Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, "CertAegis Lab Root CA"),
        ]
    )
    now = _utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(key_to_pem(key))
    cert_path.write_bytes(cert_to_pem(cert))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return key, cert


def issue_lab_certificate(
    common_name: str,
    sans: list[str],
    days: int = 90,
    algorithm: str = "ecdsa-p256",
) -> dict[str, Any]:
    """Issue a lab certificate signed by the built-in evaluation CA."""
    ca_key, ca_cert = ensure_lab_ca()
    key = generate_private_key(algorithm)
    now = _utcnow()
    names = []
    for name in [common_name, *sans]:
        clean = name.strip()
        if clean and clean not in names:
            names.append(clean)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=2))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return {
        "private_key_pem": key_to_pem(key).decode("ascii"),
        "certificate_pem": cert_to_pem(cert).decode("ascii"),
        "chain_pem": cert_to_pem(ca_cert).decode("ascii"),
        "summary": cert_summary(cert),
    }


def ari_window(not_before: datetime, not_after: datetime, now: datetime | None = None) -> dict[str, str]:
    """Compute an RFC 9773-style suggested renewal window (1/3 lifetime remaining, staggered)."""
    now = now or _utcnow()
    lifetime = not_after - not_before
    # Renew in the last third of lifetime, with a small deterministic stagger from serial-less hash of dates.
    start = not_after - (lifetime / 3)
    end = not_after - timedelta(days=1)
    if start < not_before:
        start = not_before
    if end < start:
        end = start + timedelta(hours=12)
    return {
        "suggested_start": start.isoformat(),
        "suggested_end": end.isoformat(),
        "should_renew": now >= start,
    }
