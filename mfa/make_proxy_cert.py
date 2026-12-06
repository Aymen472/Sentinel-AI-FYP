"""Issue the MFA proxy TLS certificate from the existing Sentinel CA (no new CA, no self-signed cert).

Reads the CA keystore phase-1/Sentinel AI/elasticsearch/config/certs/extracted/ca/ca.p12 (blank password
per its README), creates a new EC P-256 key and a certificate for auth/soc/kibana.sentinel.lab
(valid 397 days), and writes mfa/certs/{proxy.crt, proxy.key, elasticsearch-ca.pem}. All three files are
git-ignored (*.crt, *.key, *.pem). No key material is printed.

Usage: phase-2\\sentinel-ai-ml\\.venv-team\\Scripts\\python.exe mfa\\make_proxy_cert.py
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]
CERTS = ROOT / "phase-1" / "Sentinel AI" / "elasticsearch" / "config" / "certs"
CA_P12 = CERTS / "extracted" / "ca" / "ca.p12"
CA_PEM = CERTS / "kibana" / "elasticsearch-ca.pem"
OUT = Path(__file__).resolve().parent / "certs"
HOSTS = ["auth.sentinel.lab", "soc.sentinel.lab", "kibana.sentinel.lab"]


def main() -> int:
    ca_key, ca_cert, _ = pkcs12.load_key_and_certificates(CA_P12.read_bytes(), b"")
    if ca_key is None or ca_cert is None:
        print("CA keystore does not contain a key and certificate.", file=sys.stderr)
        return 2
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    san = [x509.DNSName(h) for h in HOSTS] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sentinel-mfa-proxy")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=397))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=False, content_commitment=False,
                                     data_encipherment=False, key_agreement=True, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "proxy.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                      serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
    chain = cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)
    (OUT / "proxy.crt").write_bytes(chain)
    (OUT / "elasticsearch-ca.pem").write_bytes(CA_PEM.read_bytes())
    print(f"Proxy certificate issued by '{ca_cert.subject.rfc4514_string()}' for {', '.join(HOSTS)}; "
          f"valid until {cert.not_valid_after_utc:%Y-%m-%d}. Files in {OUT} (git-ignored).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
