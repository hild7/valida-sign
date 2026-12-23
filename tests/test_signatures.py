import datetime

import pytest
import requests

from app.models import SignatureKind, SignatureStatus
from app.signatures import PdfUnreadable, validate_signatures
from tests.conftest import CRL_URL
from tests.pdfgen import NOW, Cert, add_doc_timestamp, base_pdf, incremental_modify, sign

DAY = datetime.timedelta(days=1)


pytestmark = pytest.mark.usefixtures("crl_server")


def run(pdf, roots_dir, mode="soft-fail", other_dir=None):
    return validate_signatures(pdf, roots_dir, mode, 2, other_dir)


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


# ---- correções da revisão final ----

@pytest.fixture
def tsa(ca):
    return Cert("TSA", issuer=ca, not_before=NOW - 900 * DAY, days_valid=2000,
                timestamping=True, crl_url=CRL_URL, use_rsa=True)


@pytest.fixture
def rogue_tsa():
    """TSA fora das raízes confiáveis."""
    return Cert("TSA Falsa", not_before=NOW - 900 * DAY, days_valid=2000,
                timestamping=True, use_rsa=True)


def leaf(ca, start_days_ago=100, days_valid=365, cn="Fulano"):
    return Cert(cn, issuer=ca, not_before=NOW - start_days_ago * DAY,
                days_valid=days_valid, crl_url=CRL_URL)


def test_incremental_update_after_signing_is_flagged(write, ca, roots_dir):
    # Ferramentas reais (ex.: gov.br) fazem atualizações incrementais legítimas que a análise
    # automática não consegue classificar; a assinatura segue criptograficamente válida.
    pdf = incremental_modify(sign(base_pdf(), leaf(ca)))
    [r] = run(write("inc.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.VALIDA_COM_ALTERACOES_POSTERIORES
    assert r.kind == SignatureKind.QUALIFICADA
    assert "O arquivo foi alterado após esta assinatura" in r.warning


def test_bytes_changed_inside_signed_range_stays_invalida(tampered_pdf, roots_dir):
    [r] = run(tampered_pdf, roots_dir)
    assert r.status == SignatureStatus.INVALIDA


def test_certification_then_approval_signature_both_valid(write, ca, roots_dir):
    from pyhanko.sign import fields, signers
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    import io
    first = Cert("Certifica", issuer=ca, crl_url=CRL_URL)
    w = IncrementalPdfFileWriter(io.BytesIO(base_pdf()))
    fields.append_signature_field(w, fields.SigFieldSpec("S1"))
    fields.append_signature_field(w, fields.SigFieldSpec("S2"))
    meta = signers.PdfSignatureMetadata(
        field_name="S1", certify=True, docmdp_permissions=fields.MDPPerm.FILL_FORMS)
    out = signers.sign_pdf(w, meta, signer=first.signer())
    pdf = sign(out.getvalue(), Cert("Aprova", issuer=ca, crl_url=CRL_URL), field_name="S2")
    rs = run(write("cert_then_approve.pdf", pdf), roots_dir)
    assert [r.status for r in rs] == [SignatureStatus.VALIDA, SignatureStatus.VALIDA]


def test_sha1_signature_is_invalida_with_reason(write, ca, roots_dir):
    from pyhanko.sign import signers
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    import io
    c = Cert("Legado", issuer=ca, crl_url=CRL_URL)
    out = signers.sign_pdf(
        IncrementalPdfFileWriter(io.BytesIO(base_pdf())),
        signers.PdfSignatureMetadata(field_name="Sig1", md_algorithm="sha1"), signer=c.signer())
    [r] = run(write("sha1.pdf", out.getvalue()), roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert "SHA-1" in r.reason


def test_forged_timestamp_on_expired_cert_is_not_valid(write, ca, rogue_tsa, roots_dir):
    expired = leaf(ca, start_days_ago=800, days_valid=365)
    pdf = sign(base_pdf(), expired, timestamper=rogue_tsa.timestamper(NOW - 600 * DAY))
    [r] = run(write("forged.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.INDETERMINADA
    assert "expirado" in r.reason
    assert "carimbo" in r.reason


def test_forged_timestamp_cannot_hide_revocation(write, ca, crl_server, rogue_tsa, roots_dir):
    cert = leaf(ca)
    crl_server.revoke(cert, NOW - 50 * DAY)
    pdf = sign(base_pdf(), cert, timestamper=rogue_tsa.timestamper(NOW - 80 * DAY))
    [r] = run(write("forged_rev.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert "revogado" in r.reason


def test_trusted_timestamp_older_than_crl_stays_qualificada(write, ca, tsa, roots_dir):
    pdf = sign(base_pdf(), leaf(ca), timestamper=tsa.timestamper(NOW - 30 * DAY))
    [r] = run(write("ts30.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.QUALIFICADA
    assert "fora da ICP" not in (r.warning or "")


def test_revoked_before_trusted_timestamp_is_invalida(write, ca, tsa, crl_server, roots_dir):
    cert = leaf(ca)
    crl_server.revoke(cert, NOW - 50 * DAY)
    pdf = sign(base_pdf(), cert, timestamper=tsa.timestamper(NOW - 10 * DAY))
    [r] = run(write("rev_before.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert "revogado" in r.reason


def test_revoked_after_trusted_timestamp_stays_valid(write, ca, tsa, crl_server, roots_dir):
    cert = leaf(ca)
    crl_server.revoke(cert, NOW - 50 * DAY)
    pdf = sign(base_pdf(), cert, timestamper=tsa.timestamper(NOW - 80 * DAY))
    [r] = run(write("rev_after.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.QUALIFICADA


def test_expired_cert_without_timestamp_is_indeterminada_with_reason(
        signed_expired_cert_no_timestamp, roots_dir):
    [r] = run(signed_expired_cert_no_timestamp, roots_dir)
    assert r.status == SignatureStatus.INDETERMINADA
    assert "expirado" in r.reason and "carimbo" in r.reason


def test_not_yet_valid_cert_is_invalida(write, ca, roots_dir):
    pdf = sign(base_pdf(), leaf(ca, start_days_ago=-10, days_valid=30))
    [r] = run(write("future.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert r.kind is None or "fora da ICP" not in (r.warning or "")


def test_document_timestamp_is_ignored_not_unreadable(write, ca, tsa, roots_dir):
    pdf = add_doc_timestamp(sign(base_pdf(), leaf(ca)), tsa, NOW)
    [r] = run(write("lta.pdf", pdf), roots_dir)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.QUALIFICADA


def test_revocation_seen_only_in_strict_pass_is_invalida(write, ca, crl_server, roots_dir):
    cert = leaf(ca)
    crl_server.revoke(cert, NOW - 5 * DAY)
    crl_server.fail_first_n = 1  # 1ª busca (passe tolerante) falha; a seguinte traz a LCR
    [r] = run(write("flaky.pdf", sign(base_pdf(), cert)), roots_dir)
    assert r.status == SignatureStatus.INVALIDA
    assert "revogado" in r.reason


def test_multi_cert_pem_bundle_loads_all_roots(tmp_path, ca):
    other = Cert("Outra Raiz")
    d = tmp_path / "bundle"
    d.mkdir()
    (d / "all.pem").write_bytes(ca.pem + other.pem)
    from app.classify import load_icp_roots
    assert len(load_icp_roots(d)) == 2
    pdf = tmp_path / "o.pdf"
    pdf.write_bytes(sign(base_pdf(), Cert("Assina", issuer=other, crl_url=CRL_URL)))
    [r] = run(pdf, d)  # só funciona se a 2ª raiz do bundle foi carregada
    assert r.kind == SignatureKind.QUALIFICADA


def test_chain_to_non_icp_trusted_root_is_avancada_without_icp_warning(
        write, tmp_path, roots_dir, crl_server):
    govbr_root = Cert("Raiz Gov Teste")
    crl_server.add_issuer("http://93.184.216.34/gov.crl", govbr_root)
    other = tmp_path / "other"
    other.mkdir()
    (other / "gov.crt").write_bytes(govbr_root.pem)
    pdf = write("gov.pdf", sign(base_pdf(), Cert(
        "Cidadao", issuer=govbr_root, crl_url="http://93.184.216.34/gov.crl")))
    [r] = run(pdf, roots_dir, other_dir=other)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.AVANCADA
    assert "fora da ICP" not in (r.warning or "")


def test_non_icp_chain_without_other_root_still_warns(write, roots_dir):
    govbr_root = Cert("Raiz Gov Teste")
    pdf = write("gov2.pdf", sign(base_pdf(), Cert("Cidadao", issuer=govbr_root, crl_url=CRL_URL)))
    [r] = run(pdf, roots_dir)
    assert r.kind == SignatureKind.AVANCADA and "fora da ICP" in r.warning


def test_icp_root_stays_qualificada_when_other_dir_present(signed_pdf, roots_dir, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    [r] = run(signed_pdf, roots_dir, other_dir=other)
    assert r.kind == SignatureKind.QUALIFICADA


def test_intermediates_in_other_dir_complete_the_chain(write, tmp_path, roots_dir, crl_server):
    root = Cert("Raiz Gov Teste")
    root_crl, inter_crl = "http://93.184.216.34/r.crl", "http://93.184.216.34/i.crl"
    inter = Cert("Intermediaria Gov Teste", issuer=root, ca=True, crl_url=root_crl)
    crl_server.add_issuer(root_crl, root)
    crl_server.add_issuer(inter_crl, inter)
    other = tmp_path / "other"
    other.mkdir()
    (other / "root.crt").write_bytes(root.pem)
    (other / "inter.crt").write_bytes(inter.pem)
    leaf_cert = Cert("Cidadao", issuer=inter, crl_url=inter_crl)
    pdf = write("chain.pdf", sign(base_pdf(), leaf_cert, embed_issuer=False))  # PDF só com a folha
    [r] = run(pdf, roots_dir, other_dir=other)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.AVANCADA
    assert "fora da ICP" not in (r.warning or "")


def test_intermediate_in_dir_is_not_a_trust_anchor(write, tmp_path, roots_dir):
    root = Cert("Raiz Desconhecida")
    inter = Cert("Intermediaria", issuer=root, ca=True)
    other = tmp_path / "other"
    other.mkdir()
    (other / "inter.crt").write_bytes(inter.pem)  # só a intermediária; sem a raiz
    pdf = write("noanchor.pdf", sign(base_pdf(), Cert("X", issuer=inter), embed_issuer=False))
    [r] = run(pdf, roots_dir, other_dir=other)
    assert "fora da ICP" in r.warning  # sem raiz confiável, continua não verificada


def test_cert_with_digital_signature_but_no_non_repudiation_is_accepted(
        write, tmp_path, roots_dir, crl_server):
    # certificados gov.br de assinatura avançada só trazem digitalSignature; o ITI os aprova
    root = Cert("Raiz Gov Teste")
    crl_server.add_issuer("http://93.184.216.34/gov.crl", root)
    other = tmp_path / "other"
    other.mkdir()
    (other / "gov.crt").write_bytes(root.pem)
    leaf_cert = Cert("Cidadao", issuer=root, crl_url="http://93.184.216.34/gov.crl",
                     non_repudiation=False)
    pdf = write("ds.pdf", sign(base_pdf(), leaf_cert))
    [r] = run(pdf, roots_dir, other_dir=other)
    assert r.status == SignatureStatus.VALIDA
    assert r.kind == SignatureKind.AVANCADA
    assert "fora da ICP" not in (r.warning or "")
