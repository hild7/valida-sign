import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.models import SignatureKind


def _load_cert(data: bytes) -> x509.Certificate | None:
    for loader in (x509.load_pem_x509_certificate, x509.load_der_x509_certificate):
        try:
            return loader(data)
        except ValueError:
            continue
    return None


def load_icp_roots(directory: Path) -> set[str]:
    roots: set[str] = set()
    for path in sorted(Path(directory).glob("*")):
        if path.suffix.lower() not in (".crt", ".pem", ".cer"):
            continue
        cert = _load_cert(path.read_bytes())
        if cert is not None:
            der = cert.public_bytes(serialization.Encoding.DER)
            roots.add(hashlib.sha256(der).hexdigest())
    return roots


def classify_kind(chain_root_fingerprint: str, icp_roots: set[str]) -> SignatureKind:
    if chain_root_fingerprint in icp_roots:
        return SignatureKind.QUALIFICADA
    return SignatureKind.AVANCADA
