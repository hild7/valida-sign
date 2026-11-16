import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.classify import classify_kind, load_icp_roots
from app.models import SignatureKind


def make_cert(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


def test_root_in_set_is_qualificada():
    assert classify_kind("abc", {"abc"}) == SignatureKind.QUALIFICADA


def test_root_not_in_set_is_avancada():
    assert classify_kind("xyz", {"abc"}) == SignatureKind.AVANCADA


def test_load_icp_roots_reads_pem_and_der(tmp_path):
    c1, c2 = make_cert("a"), make_cert("b")
    (tmp_path / "a.crt").write_bytes(c1.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "b.crt").write_bytes(c2.public_bytes(serialization.Encoding.DER))
    roots = load_icp_roots(tmp_path)
    assert roots == {
        hashlib.sha256(c1.public_bytes(serialization.Encoding.DER)).hexdigest(),
        hashlib.sha256(c2.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }


def test_load_icp_roots_empty_dir_returns_empty_set(tmp_path):
    assert load_icp_roots(tmp_path) == set()
