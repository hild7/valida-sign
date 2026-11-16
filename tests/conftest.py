import datetime

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from tests.pdfgen import NOW, Cert, base_pdf, sign

DAY = datetime.timedelta(days=1)
CRL_URL = "http://93.184.216.34/ca.crl"  # IP público literal: passa no anti-SSRF sem DNS


class FakeResponse:
    status_code = 200
    is_redirect = False
    headers = {"Content-Type": "application/pkix-crl"}

    def __init__(self, content):
        self.content = content


@pytest.fixture
def crl_server(monkeypatch, ca):
    """Serve uma LCR vazia assinada pela CA de teste em CRL_URL (sem rede real)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    crl = (x509.CertificateRevocationListBuilder()
           .issuer_name(ca.cert.subject).last_update(now - 800 * DAY)
           .next_update(now + 3650 * DAY)
           .sign(ca.key, hashes.SHA256()))
    der = crl.public_bytes(serialization.Encoding.DER)

    def fake_get(url, **kw):
        if url == CRL_URL:
            return FakeResponse(der)
        raise AssertionError(f"conexão inesperada: {url}")

    monkeypatch.setattr(requests, "get", fake_get)


@pytest.fixture(scope="session")
def ca():
    return Cert("AC Raiz Teste")


@pytest.fixture
def roots_dir(tmp_path, ca):
    d = tmp_path / "roots"
    d.mkdir()
    (d / "ca.crt").write_bytes(ca.pem)
    return d


@pytest.fixture
def write(tmp_path):
    def _w(name: str, data: bytes):
        p = tmp_path / name
        p.write_bytes(data)
        return p
    return _w


@pytest.fixture
def unsigned_pdf(write):
    return write("unsigned.pdf", base_pdf())


@pytest.fixture
def signed_pdf(write, ca):
    return write("signed.pdf", sign(base_pdf(), Cert("Fulano", issuer=ca, crl_url=CRL_URL)))


@pytest.fixture
def signed_pdf_non_icp(write):
    return write("non_icp.pdf", sign(base_pdf(), Cert("Outro")))


@pytest.fixture
def tampered_pdf(write, ca):
    data = bytearray(sign(base_pdf(), Cert("Fulano", issuer=ca, crl_url=CRL_URL)))
    data[data.index(b"/MediaBox") + 18] = ord("9")  # altera conteúdo assinado
    return write("tampered.pdf", bytes(data))


@pytest.fixture
def double_signed_pdf(write, ca):
    p = sign(base_pdf(), Cert("Um", issuer=ca, crl_url=CRL_URL), field_name="S1")
    p = sign(p, Cert("Dois", issuer=ca, crl_url=CRL_URL), field_name="S2")
    return write("double.pdf", p)


@pytest.fixture
def encrypted_pdf(write):
    return write("enc.pdf", base_pdf(encrypt_with="segredo"))


@pytest.fixture
def fake_pdf(write):
    return write("fake.pdf", b"isto nao e um pdf")


@pytest.fixture
def signed_with_timestamp_expired_cert(write, ca):
    old = NOW - 800 * DAY
    leaf = Cert("Antigo", issuer=ca, not_before=old, days_valid=365, crl_url=CRL_URL)  # vencido há ~435 dias
    tsa = Cert("TSA", issuer=ca, not_before=old, days_valid=2000, timestamping=True,
               crl_url=CRL_URL, use_rsa=True)
    ts = tsa.timestamper(fixed_dt=NOW - 600 * DAY)
    return write("ts_expired.pdf", sign(base_pdf(), leaf, timestamper=ts))


@pytest.fixture
def signed_expired_cert_no_timestamp(write, ca):
    leaf = Cert("Antigo", issuer=ca, not_before=NOW - 800 * DAY, days_valid=365, crl_url=CRL_URL)
    return write("expired.pdf", sign(base_pdf(), leaf))


@pytest.fixture
def signed_pdf_crl_unreachable(write, ca):
    leaf = Cert("ComCRL", issuer=ca, crl_url="http://10.255.255.1/crl.crl")
    return write("crl.pdf", sign(base_pdf(), leaf))
