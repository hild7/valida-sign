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

    def iter_content(self, chunk_size=65536):
        for i in range(0, len(self.content), chunk_size):
            yield self.content[i:i + chunk_size]


class CrlServer:
    """LCR fake (emitida agora, como as reais) servida em CRL_URL, sem rede real."""

    def __init__(self, ca):
        self.ca = ca
        self.issuers = {CRL_URL: ca}  # url -> emissor da LCR servida nela
        self.revoked = []        # (serial, data de revogação)
        self.fail_first_n = 0    # primeiras N buscas falham (rede instável)
        self.calls = 0

    def revoke(self, cert, when):
        self.revoked.append((cert.cert.serial_number, when))

    def add_issuer(self, url, issuer):
        self.issuers[url] = issuer

    def _der(self, issuer):
        now = datetime.datetime.now(datetime.timezone.utc)
        b = (x509.CertificateRevocationListBuilder()
             .issuer_name(issuer.cert.subject)
             .last_update(now - DAY).next_update(now + 30 * DAY))
        for serial, when in (self.revoked if issuer is self.ca else []):
            b = b.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(when).build())
        return b.sign(issuer.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def get(self, url, **kw):
        if url not in self.issuers:
            raise AssertionError(f"conexão inesperada: {url}")
        self.calls += 1
        if self.calls <= self.fail_first_n:
            raise requests.ConnectionError("rede fora do ar")
        return FakeResponse(self._der(self.issuers[url]))


@pytest.fixture(autouse=True)
def _fresh_fetch_cache():
    from app import safe_fetch
    safe_fetch.clear_cache()
    yield
    safe_fetch.clear_cache()


@pytest.fixture
def crl_server(monkeypatch, ca):
    server = CrlServer(ca)
    monkeypatch.setattr(requests, "get", server.get)
    return server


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
