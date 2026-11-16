"""Atualiza as raízes de confiança ICP-Brasil em app/trust/icp_brasil/.

Uso:
    python scripts/update_icp_roots.py --url <URL do pacote de certificados da AC Raiz>

A URL é um argumento (publicada pelo ITI em https://acraiz.icpbrasil.gov.br);
ela não é fixada no código para não quebrar se o ITI mudar o endereço.
Aceita certificado único (PEM/DER), bundle PEM ou .zip com certificados.
Só são gravados certificados CA autoassinados (raízes); o resto é ignorado.
"""
import argparse
import hashlib
import io
import sys
import zipfile
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

DEFAULT_OUT = Path(__file__).parent.parent / "app" / "trust" / "icp_brasil"


def _certs_from_blob(data: bytes) -> list[x509.Certificate]:
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                return [c for name in z.namelist() if not name.endswith("/")
                        for c in _certs_from_blob(z.read(name))]
        except zipfile.BadZipFile:
            return []
    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            return x509.load_pem_x509_certificates(data)
        except ValueError:
            return []
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        return []


def _is_self_signed_ca(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    return bc.ca and cert.subject == cert.issuer


def save_roots(blobs: list[bytes], out_dir: Path) -> list[str]:
    """Grava as raízes (deduplicadas) em out_dir e devolve os SHA-256 hex."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    saved: dict[str, bytes] = {}
    for blob in blobs:
        for cert in _certs_from_blob(blob):
            if _is_self_signed_ca(cert):
                der = cert.public_bytes(serialization.Encoding.DER)
                saved[hashlib.sha256(der).hexdigest()] = cert.public_bytes(
                    serialization.Encoding.PEM)
    for fp, pem in saved.items():
        (out_dir / f"{fp[:16]}.crt").write_bytes(pem)
    return list(saved)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", action="append", required=True,
                    help="URL de certificado, bundle PEM ou .zip (repetível)")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)
    blobs = []
    for url in args.url:
        resp = requests.get(url, timeout=60)
        resp.raise_for_status()
        blobs.append(resp.content)
    fps = save_roots(blobs, args.out)
    if not fps:
        print("Nenhuma raiz (CA autoassinada) encontrada; nada gravado.", file=sys.stderr)
        return 1
    for fp in fps:
        print(fp)
    print(f"{len(fps)} raiz(es) gravada(s) em {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
