"""Certificados reais com ocsp-nocheck vazio (ex.: AC Notarial RFB G4) não podem derrubar a validação."""
from asn1crypto import x509 as a_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from app.models import SignatureKind, SignatureStatus
from app.signatures import validate_signatures
from tests.conftest import CRL_URL
from tests.pdfgen import Cert, base_pdf, sign

OCSP_NOCHECK = x509.ObjectIdentifier("1.3.6.1.5.5.7.48.1.5")


def _with_empty_nocheck(cert: Cert) -> Cert:
    """Reemite o certificado com a extensão ocsp-nocheck sem conteúdo (o padrão pede NULL)."""
    old = cert.cert
    b = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.issuer)
         .public_key(old.public_key()).serial_number(old.serial_number)
         .not_valid_before(old.not_valid_before_utc).not_valid_after(old.not_valid_after_utc))
    for e in old.extensions:
        b = b.add_extension(e.value, e.critical)
    b = b.add_extension(x509.UnrecognizedExtension(OCSP_NOCHECK, b""), critical=False)
    cert.cert = b.sign(cert.issuer.key, hashes.SHA256())
    return cert


def test_empty_ocsp_nocheck_does_not_invalidate_signature(write, ca, roots_dir, crl_server):
    leaf = _with_empty_nocheck(Cert("Fulano", issuer=ca, crl_url=CRL_URL))
    [r] = validate_signatures(write("nocheck.pdf", sign(base_pdf(), leaf)), roots_dir)
    assert (r.status, r.kind) == (SignatureStatus.VALIDA, SignatureKind.QUALIFICADA), r.reason


def test_reading_extensions_keeps_certificate_bytes(ca):
    leaf = _with_empty_nocheck(Cert("Fulano", issuer=ca))
    der = leaf.cert.public_bytes(serialization.Encoding.DER)
    parsed = a_x509.Certificate.load(der)
    assert parsed.ocsp_no_check_value is not None  # presente, como o emissor quis
    assert parsed.dump() == der
    assert parsed["tbs_certificate"].dump() == leaf.cert.tbs_certificate_bytes
