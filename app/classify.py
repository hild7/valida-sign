import hashlib
import threading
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
_ROOTS_LOCK = threading.Lock()


def load_icp_roots(directory: Path) -> set[str]:
    key = (str(directory), dir_signature(directory))
    with _ROOTS_LOCK:
        cached = _ROOTS_CACHE.get(key)
        if cached is None:
            roots: set[str] = set()
            d = Path(directory)
            for path in sorted(d.glob("*")) if d.is_dir() else []:
                if path.suffix.lower() not in (".crt", ".pem", ".cer"):
                    continue
                for cert in load_certs(path.read_bytes()):
                    der = cert.public_bytes(serialization.Encoding.DER)
                    roots.add(hashlib.sha256(der).hexdigest())
            for old in [k for k in _ROOTS_CACHE if k[0] == key[0]]:
                del _ROOTS_CACHE[old]
            cached = _ROOTS_CACHE[key] = frozenset(roots)
        return set(cached)


def classify_kind(chain_root_fingerprint: str, icp_roots: set[str]) -> SignatureKind:
    if chain_root_fingerprint in icp_roots:
        return SignatureKind.QUALIFICADA
    return SignatureKind.AVANCADA
