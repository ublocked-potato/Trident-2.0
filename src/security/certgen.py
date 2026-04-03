"""
Minimal self-signed TLS certificate generator using only the standard library.

Generates an ECDSA P-256 certificate valid for 365 days.
For development / quick-start only — use a CA-signed cert in production.
"""

from __future__ import annotations

import datetime
import ipaddress
import os


def generate_self_signed_cert(
    common_name: str = "localhost",
) -> tuple[bytes, bytes]:
    """
    Generate a self-signed certificate and private key.

    Returns ``(cert_pem, key_pem)`` as byte strings.

    Uses ``cryptography`` if available; falls back to invoking the system
    ``openssl`` CLI so we remain dependency-free in minimal environments.
    """
    try:
        return _generate_with_cryptography(common_name)
    except ImportError:
        return _generate_with_openssl(common_name)


def _generate_with_cryptography(common_name: str) -> tuple[bytes, bytes]:
    """Generate using the ``cryptography`` package (preferred)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())

    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PyProxy Dev"),
    ])

    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def _generate_with_openssl(common_name: str) -> tuple[bytes, bytes]:
    """
    Fall-back: shell out to ``openssl req`` to generate a self-signed cert.
    Writes to a temp directory and reads the output back.
    """
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as tmpdir:
        key_path = os.path.join(tmpdir, "key.pem")
        cert_path = os.path.join(tmpdir, "cert.pem")

        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256",
                "-keyout", key_path,
                "-out", cert_path,
                "-days", "365",
                "-nodes",
                "-subj", f"/CN={common_name}/O=PyProxy Dev",
            ],
            check=True,
            capture_output=True,
        )

        with open(cert_path, "rb") as f:
            cert_pem = f.read()
        with open(key_path, "rb") as f:
            key_pem = f.read()

    return cert_pem, key_pem
