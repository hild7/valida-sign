import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.models import SignatureKind


def load_certs(data: bytes) -> list[x509.Certificate]:
    """Certificados de um arquivo: bundle PEM (vários), PEM único ou DER."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            return x509.load_pem_x509_certificates(data)
        except ValueError:
            return []
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        return []


def load_icp_roots(directory: Path) -> set[str]:
    roots: set[str] = set()
    for path in sorted(Path(directory).glob("*")):
        if path.suffix.lower() not in (".crt", ".pem", ".cer"):
            continue
        for cert in load_certs(path.read_bytes()):
            der = cert.public_bytes(serialization.Encoding.DER)
            roots.add(hashlib.sha256(der).hexdigest())
    return roots


def classify_kind(chain_root_fingerprint: str, icp_roots: set[str]) -> SignatureKind:
    if chain_root_fingerprint in icp_roots:
        return SignatureKind.QUALIFICADA
    return SignatureKind.AVANCADA
