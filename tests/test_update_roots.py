import importlib.util
import io
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from tests.pdfgen import Cert

spec = importlib.util.spec_from_file_location(
    "update_icp_roots", Path(__file__).parent.parent / "scripts" / "update_icp_roots.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def der(c):
    return c.cert.public_bytes(serialization.Encoding.DER)


def test_keeps_only_self_signed_ca_roots(tmp_path):
    root = Cert("Raiz")
    inter = Cert("Intermediaria", issuer=root)
    saved = mod.save_roots([root.pem, der(inter)], tmp_path)
    assert len(saved) == 1
    assert len(list(tmp_path.glob("*.crt"))) == 1


def test_reads_certs_from_zip_and_pem_bundle(tmp_path):
    a, b = Cert("A"), Cert("B")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.crt", der(a))
        z.writestr("leia-me.txt", b"nao e certificado")
    saved = mod.save_roots([buf.getvalue(), a.pem + b.pem], tmp_path)
    assert len(saved) == 2  # A (duplicado em zip+bundle, deduplicado) e B


def test_garbage_input_is_ignored(tmp_path):
    assert mod.save_roots([b"lixo"], tmp_path) == []


def test_reads_roots_from_pkcs7_p7b(tmp_path):
    from cryptography.hazmat.primitives.serialization import pkcs7
    root = Cert("Raiz P7B")
    inter = Cert("Intermediaria P7B", issuer=root)
    p7b = pkcs7.serialize_certificates([inter.cert, root.cert], serialization.Encoding.DER)
    saved = mod.save_roots([p7b], tmp_path)
    assert len(saved) == 1  # só a raiz autoassinada
