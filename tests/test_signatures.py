import pytest
import requests

from app.models import SignatureKind, SignatureStatus
from app.signatures import PdfUnreadable, validate_signatures


pytestmark = pytest.mark.usefixtures("crl_server")


def run(pdf, roots_dir, mode="soft-fail"):
    return validate_signatures(pdf, roots_dir, mode, 2)


def test_unsigned_returns_empty(unsigned_pdf, roots_dir):
    assert run(unsigned_pdf, roots_dir) == []


def test_valid_signature_with_icp_root_is_qualificada(signed_pdf, roots_dir):
    [r] = run(signed_pdf, roots_dir)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.QUALIFICADA
    assert "Fulano" in r.signer


def test_intact_non_icp_chain_is_valida_avancada_with_warning(signed_pdf_non_icp, roots_dir):
    [r] = run(signed_pdf_non_icp, roots_dir)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.AVANCADA
    assert "fora da ICP-Brasil" in r.warning


def test_tampered_is_invalida_with_reason(tampered_pdf, roots_dir):
    [r] = run(tampered_pdf, roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert r.reason


def test_double_signed_returns_two_results(double_signed_pdf, roots_dir):
    rs = run(double_signed_pdf, roots_dir)
    assert [r.field_name for r in rs] == ["S1", "S2"]
    assert all(r.status == SignatureStatus.VALIDA for r in rs)


def test_expired_cert_with_timestamp_validated_at_signing_time(
        signed_with_timestamp_expired_cert, roots_dir):
    [r] = run(signed_with_timestamp_expired_cert, roots_dir)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.QUALIFICADA
    assert not (r.warning and "carimbo" in r.warning)


def test_expired_cert_without_timestamp_has_warning(signed_expired_cert_no_timestamp, roots_dir):
    [r] = run(signed_expired_cert_no_timestamp, roots_dir)
    assert r.status != SignatureStatus.INVALIDA
    assert "carimbo" in r.warning


def test_valid_without_timestamp_warns_current_date(signed_pdf, roots_dir):
    [r] = run(signed_pdf, roots_dir)
    assert "carimbo" in r.warning


def test_crl_url_to_private_ip_is_blocked(signed_pdf_crl_unreachable, roots_dir):
    [r] = run(signed_pdf_crl_unreachable, roots_dir)  # crl_server falha se houver conexão a outra URL
    assert r.status == SignatureStatus.VALIDA_REVOGACAO_NAO_VERIFICADA
    assert r.warning


def test_require_mode_makes_unverifiable_revocation_invalid(signed_pdf_crl_unreachable, roots_dir):
    [r] = run(signed_pdf_crl_unreachable, roots_dir, mode="require")
    assert r.status == SignatureStatus.INVALIDA
    assert "revoga" in r.reason.lower()


def test_encrypted_raises_pdf_unreadable(encrypted_pdf, roots_dir):
    with pytest.raises(PdfUnreadable):
        run(encrypted_pdf, roots_dir)


def test_fake_pdf_raises_pdf_unreadable(fake_pdf, roots_dir):
    with pytest.raises(PdfUnreadable):
        run(fake_pdf, roots_dir)


def test_results_are_plain_serialisable(double_signed_pdf, roots_dir):
    import json
    from dataclasses import asdict
    for r in run(double_signed_pdf, roots_dir):
        assert type(r.field_name) is str and type(r.signer) is str
        json.dumps(asdict(r), default=str)
