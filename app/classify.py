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


def dir_signature(directory) -> tuple:
    """Assinatura barata do conteúdo de um diretório (nome, mtime, tamanho) para invalidar caches."""
    d = Path(directory)
    if not d.is_dir():
        return ()
    items = []
    for p in d.iterdir():
        if p.is_file():
            st = p.stat()
            items.append((p.name, st.st_mtime_ns, st.st_size))
    return tuple(sorted(items))


_ROOTS_CACHE: dict = {}


def load_icp_roots(directory: Path) -> set[str]:
    key = (str(directory), dir_signature(directory))
    if key not in _ROOTS_CACHE:
        roots: set[str] = set()
        for path in sorted(Path(directory).glob("*")) if Path(directory).is_dir() else []:
            if path.suffix.lower() not in (".crt", ".pem", ".cer"):
                continue
            for cert in load_certs(path.read_bytes()):
                der = cert.public_bytes(serialization.Encoding.DER)
                roots.add(hashlib.sha256(der).hexdigest())
        _ROOTS_CACHE.clear()  # mantém só a versão atual de cada diretório (poucos diretórios)
        _ROOTS_CACHE[key] = frozenset(roots)
    return set(_ROOTS_CACHE[key])


def classify_kind(chain_root_fingerprint: str, icp_roots: set[str]) -> SignatureKind:
    if chain_root_fingerprint in icp_roots:
        return SignatureKind.QUALIFICADA
    return SignatureKind.AVANCADA
