"""Relatório de conformidade em HTML: só o que permite auditar cada documento."""
import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.models import FileReport, PdfaResult, SignatureKind, SignatureResult, SignatureStatus
from app.report import to_html
from app.signatures import validate_signatures
from tests.conftest import CRL_URL
from tests.pdfgen import NOW, Cert, base_pdf, sign
from tests.test_api import client, up  # noqa: F401  (client é uma fixture)

CPF = "12345678909"


def _with_cpf(cert: Cert) -> Cert:
    """Acrescenta o otherName ICP-Brasil 2.16.76.1.3.1 (nascimento + CPF + ...)."""
    old = cert.cert
    b = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.issuer)
         .public_key(old.public_key()).serial_number(old.serial_number)
         .not_valid_before(old.not_valid_before_utc).not_valid_after(old.not_valid_after_utc))
    for e in old.extensions:
        b = b.add_extension(e.value, e.critical)
    value = ("01011990" + CPF + "0" * 26).encode()
    other = x509.OtherName(x509.ObjectIdentifier("2.16.76.1.3.1"), bytes([0x04, len(value)]) + value)
    b = b.add_extension(x509.SubjectAlternativeName([other]), critical=False)
    cert.cert = b.sign(cert.issuer.key, hashes.SHA256())
    return cert


def test_signature_carries_audit_data(write, ca, roots_dir, crl_server):
    leaf = _with_cpf(Cert("Fulano", issuer=ca, crl_url=CRL_URL))
    [r] = validate_signatures(write("a.pdf", sign(base_pdf(), leaf)), roots_dir)
    assert r.cpf == "***.456.789-**"
    assert r.cert_serial == format(leaf.cert.serial_number, "X")
    assert r.cert_issuer == "AC Raiz Teste"
    assert r.cert_valid_to.startswith(str(leaf.cert.not_valid_after_utc.date()))
    assert r.chain == ["Fulano", "AC Raiz Teste"]
    assert r.time_source == "declarada pelo signatário"


def test_api_returns_file_hash_size_and_validation_time(client, signed_pdf):
    data = signed_pdf.read_bytes()
    [rep] = client().post("/api/validate", files=up(("a.pdf", data))).json()["reports"]
    assert rep["sha256"] == hashlib.sha256(data).hexdigest()
    assert rep["size"] == len(data)
    assert datetime.datetime.fromisoformat(rep["validated_at"]) >= NOW - datetime.timedelta(minutes=5)


def _report(**kw) -> FileReport:
    s = SignatureResult(
        "Sig1", kw.pop("signer", "FULANO DE TAL:12345678909"), SignatureStatus.INDETERMINADA,
        SignatureKind.AVANCADA, reason="Certificado expirado", warning="aviso x",
        signed_at="2026-09-21T13:23:37+00:00", cpf="***.456.789-**",
        time_source="declarada pelo signatário", cert_serial="1AF", cert_issuer="AC Final",
        cert_valid_from="2025-11-19T15:20:19+00:00", cert_valid_to="2026-11-19T15:20:19+00:00",
        chain=["Fulano", "AC Final", "Raiz"])
    return FileReport(kw.pop("filename", "declara.pdf"), [s], PdfaResult(False),
                      sha256="ab" * 32, size=1234, validated_at="2026-12-23T22:31:54+00:00")


def test_html_report_has_audit_fields_in_brasilia_time():
    html = to_html([_report()]).decode("utf-8")
    for text in ("Relatório de conformidade", "declara.pdf", "ab" * 32, "1234 bytes",
                 "23/12/2026 19:31:54", "FULANO DE TAL", "***.456.789-**", "Indeterminada",
                 "Avançada", "Certificado expirado", "aviso x", "21/09/2026 10:23:37",
                 "declarada pelo signatário", "1AF", "AC Final", "19/11/2026 12:20:19",
                 "validar.iti.gov.br"):
        assert text in html, text
    assert "12345678909" not in html  # CPF completo nunca sai no relatório


def test_html_report_escapes_everything():
    html = to_html([_report(filename="<img src=x onerror=alert(1)>.pdf",
                            signer="<script>x</script>")]).decode("utf-8")
    assert "<img" not in html and "<script>x" not in html
    assert "default-src 'none'" in html


def test_html_report_of_file_with_error_and_without_signature():
    html = to_html([FileReport("x.pdf", error="PDF protegido por senha"),
                    FileReport("y.pdf", [], PdfaResult(True, "PDF/A-2B"))]).decode("utf-8")
    assert "PDF protegido por senha" in html and "Sem assinatura" in html and "PDF/A-2B" in html


def test_report_endpoint_serves_html(client, signed_pdf):
    c = client()
    payload = c.post("/api/validate", files=up(("a.pdf", signed_pdf.read_bytes()))).json()
    r = c.post("/api/report/html", json=payload)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert payload["reports"][0]["sha256"] in r.text


def test_html_report_separates_one_file_from_the_next():
    html = to_html([_report(filename="um.pdf"), _report(filename="<b>dois.pdf")]).decode("utf-8")
    first, second = html.index("Documento 1 de 2 · um.pdf"), html.index("Documento 2 de 2 · &lt;b&gt;dois.pdf")
    assert first < second and html.count("<section>") == 2
    assert "section+section{border-top:" in html


def test_html_report_numbers_printed_pages():
    html = to_html([_report()]).decode("utf-8")
    assert "@page" in html
    assert 'content:"Página " counter(page) " de " counter(pages)' in html
