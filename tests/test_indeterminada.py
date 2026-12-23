"""Certificado vencido sem carimbo do tempo confiável: indeterminada (como no ITI), não inválida."""
import datetime
from pathlib import Path

from app.models import FileReport, SignatureKind, SignatureResult, SignatureStatus
from app.report import report_rows
from app.signatures import validate_signatures
from tests.conftest import CRL_URL
from tests.pdfgen import NOW, Cert, base_pdf, sign

DAY = datetime.timedelta(days=1)


def _expired(ca) -> Cert:
    return Cert("Antigo", issuer=ca, not_before=NOW - 800 * DAY, days_valid=365, crl_url=CRL_URL)


def test_expired_without_timestamp_is_indeterminada(write, ca, roots_dir, crl_server):
    [r] = validate_signatures(write("v.pdf", sign(base_pdf(), _expired(ca))), roots_dir)
    assert (r.status, r.kind) == (SignatureStatus.INDETERMINADA, SignatureKind.QUALIFICADA), r.reason
    assert "expirado" in r.reason and "carimbo" in r.reason


def test_expired_and_revoked_stays_invalida(write, ca, roots_dir, crl_server):
    leaf = _expired(ca)
    crl_server.revoke(leaf, NOW - 600 * DAY)
    [r] = validate_signatures(write("r.pdf", sign(base_pdf(), leaf)), roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert "revogado" in r.reason


def test_report_and_page_know_every_status():
    html = (Path(__file__).parent.parent / "app" / "static" / "index.html").read_text(encoding="utf-8")
    for status in SignatureStatus:
        [row] = report_rows([FileReport("a.pdf", [SignatureResult("S", "x", status)])])
        assert row["Situação"]
        assert f"{status.value}: [" in html
