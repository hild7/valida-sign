"""PDFs de referência híbrida (ex.: exportados pelo Word) são validados, com aviso."""
import io

from pyhanko.pdf_utils.reader import PdfFileReader

from app.models import SignatureKind, SignatureStatus
from app.signatures import validate_signatures
from tests.conftest import CRL_URL
from tests.pdfgen import Cert, hybrid_base_pdf, sign


def _signed_hybrid(ca) -> bytes:
    return sign(hybrid_base_pdf(), Cert("Fulano", issuer=ca, crl_url=CRL_URL), strict=False)


def test_hybrid_reference_pdf_is_validated_with_warning(write, ca, roots_dir, crl_server):
    data = _signed_hybrid(ca)
    assert PdfFileReader(io.BytesIO(data)).xrefs.hybrid_xrefs_present  # o teste cobre o caso
    [r] = validate_signatures(write("hibrido.pdf", data), roots_dir)
    assert (r.status, r.kind) == (SignatureStatus.VALIDA, SignatureKind.QUALIFICADA), r.reason
    assert "híbrida" in r.warning


def test_tampered_hybrid_pdf_is_still_invalida(write, ca, roots_dir, crl_server):
    data = bytearray(_signed_hybrid(ca))
    data[data.index(b"/MediaBox") + 18] = ord("9")
    [r] = validate_signatures(write("hibrido_alterado.pdf", bytes(data)), roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert "alterado" in r.reason


def test_regular_pdf_has_no_hybrid_warning(signed_pdf, roots_dir, crl_server):
    [r] = validate_signatures(signed_pdf, roots_dir)
    assert "híbrida" not in (r.warning or "")
