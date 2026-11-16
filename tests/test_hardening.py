"""Correções do code review completo: robustez, limites, anti-SSRF, desempenho e vazamento de erros."""
import asyncio
import io
import logging
from pathlib import Path

import openpyxl
import pytest
import requests
from fastapi import HTTPException
from fastapi.testclient import TestClient

import app.main as main
import app.safe_fetch as safe_fetch
import app.signatures as sigmod
from app.config import get_settings
from app.limits import ByteBudget, copy_limited
from app.models import FileReport, PdfaResult, SignatureStatus
from app.pdfa import check_pdfa
from app.report import to_csv, to_xlsx
from app.safe_fetch import UnsafeUrl, check_url, read_body_limited
from app.signatures import validate_signatures
from tests.conftest import FakeResponse


# ---------- 1. falha em uma assinatura não derruba as outras ----------

def test_result_survives_unreadable_signer_cert():
    class Bad:
        field_name = "S1"
        self_reported_timestamp = None

        @property
        def signer_cert(self):
            raise ValueError("certificado malformado")

    r = sigmod._result(Bad(), status=SignatureStatus.INVALIDA, reason="x")
    assert r.status == SignatureStatus.INVALIDA
    assert r.signer


@pytest.mark.usefixtures("crl_server")
def test_failure_in_one_signature_keeps_the_others(double_signed_pdf, roots_dir, monkeypatch):
    real, calls = sigmod._validate_one, {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("segredo-interno C:\\caminho")
        return real(*a, **k)

    monkeypatch.setattr(sigmod, "_validate_one", flaky)
    rs = validate_signatures(double_signed_pdf, roots_dir, "soft-fail", 2)
    assert [r.status for r in rs] == [SignatureStatus.INVALIDA, SignatureStatus.VALIDA]
    assert "segredo-interno" not in rs[0].reason


def test_unreadable_pdf_message_is_generic(fake_pdf, roots_dir):
    with pytest.raises(sigmod.PdfUnreadable) as e:
        validate_signatures(fake_pdf, roots_dir, "soft-fail", 2)
    assert str(e.value) == "PDF ilegível ou corrompido"


# ---------- 2. veraPDF: qualquer erro do sistema vira erro do arquivo ----------

def test_check_pdfa_with_unexecutable_binary_returns_error(unsigned_pdf, tmp_path):
    r = check_pdfa(unsigned_pdf, verapdf_bin=str(tmp_path))  # um diretório, não um executável
    assert r.is_pdfa is False and "veraPDF" in r.error


# ---------- 3. relatório: caracteres de controle e células gigantes ----------

def test_xlsx_and_csv_survive_control_chars_and_huge_text():
    reports = [FileReport("a\x00b\x07.pdf", error="x" * 40000, pdfa=PdfaResult(False))]
    ws = openpyxl.load_workbook(io.BytesIO(to_xlsx(reports))).active
    assert all(len(str(c.value or "")) <= 32767 for row in ws.iter_rows() for c in row)
    assert "\x00" not in str(ws.cell(2, 1).value)
    assert to_csv(reports)


# ---------- 4/5. limites de upload e de corpo ----------

def test_copy_limited_writes_file_and_enforces_per_file_limit(tmp_path):
    class Up:
        filename = "a.pdf"

        def __init__(self, data):
            self.file = io.BytesIO(data)

    dest = tmp_path / "a.pdf"
    copy_limited(Up(b"abc"), dest, 10, ByteBudget(100))
    assert dest.read_bytes() == b"abc"
    with pytest.raises(HTTPException) as e:
        copy_limited(Up(b"x" * 11), tmp_path / "b.pdf", 10, ByteBudget(100))
    assert e.value.status_code == 413


def test_copy_limited_enforces_batch_total(tmp_path):
    class Up:
        filename = "a.pdf"

        def __init__(self, data):
            self.file = io.BytesIO(data)

    budget = ByteBudget(15)
    copy_limited(Up(b"x" * 10), tmp_path / "1.pdf", 100, budget)
    with pytest.raises(HTTPException) as e:
        copy_limited(Up(b"x" * 10), tmp_path / "2.pdf", 100, budget)
    assert e.value.status_code == 413 and "lote" in e.value.detail


@pytest.fixture
def api(monkeypatch, roots_dir):
    def make(**env):
        monkeypatch.setenv("VALIDA_ICP_ROOTS_DIR", str(roots_dir))
        monkeypatch.setenv("VALIDA_VERAPDF_BIN", "verapdf-inexistente-xyz")
        for k, v in env.items():
            monkeypatch.setenv(f"VALIDA_{k.upper()}", v)
        get_settings.cache_clear()
        return TestClient(main.app)

    yield make
    get_settings.cache_clear()


def test_batch_total_size_rejected_before_reading_body(api):
    c = api(max_batch_size_mb="1")
    big = [("files", ("a.pdf", b"x" * (2 * 1024 * 1024), "application/pdf"))]
    r = c.post("/api/validate", files=big)
    assert r.status_code == 413


def test_oversized_report_body_is_413_before_parsing(api):
    r = api().post("/api/report/csv", content=b"x" * (6 * 1024 * 1024),
                   headers={"Content-Type": "application/json"})
    assert r.status_code == 413  # não 422: o corpo nem chegou a ser interpretado


def test_validation_pool_is_shared_across_requests():
    s = get_settings()
    assert main.get_pool(s) is main.get_pool(s)


# ---------- 6. busca de LCR/OCSP: tamanho, prazo, proxy, cache, NAT64 ----------

def test_read_body_limited_ok_and_too_big():
    assert read_body_limited(FakeResponse(b"abcdef"), max_bytes=10, deadline_s=5) == b"abcdef"
    with pytest.raises(requests.RequestException):
        read_body_limited(FakeResponse(b"x" * 100), max_bytes=10, deadline_s=5)


def test_read_body_limited_total_deadline(monkeypatch):
    clock = iter([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
    monkeypatch.setattr(safe_fetch.time, "monotonic", lambda: next(clock))
    with pytest.raises(requests.RequestException):
        read_body_limited(FakeResponse(b"x" * 1000), max_bytes=10_000, deadline_s=3, chunk=100)


@pytest.fixture
def captured_get(monkeypatch):
    safe_fetch.clear_cache()
    calls = []

    def fake_get(url, **kw):
        calls.append((url, kw))
        return FakeResponse(b"conteudo")

    monkeypatch.setattr(requests, "get", fake_get)
    yield calls
    safe_fetch.clear_cache()


def _fetch(url):
    f = safe_fetch._GuardedCert(per_request_timeout=2)
    return asyncio.run(f._get(url, acceptable_content_types=("application/pkix-cert",)))


def test_fetch_ignores_proxy_env_and_streams(captured_get):
    _fetch("http://93.184.216.34/a.crt")
    _, kw = captured_get[0]
    assert kw["proxies"] == {"http": None, "https": None}
    assert kw["stream"] is True and kw["allow_redirects"] is False


def test_get_responses_are_cached(captured_get):
    _fetch("http://93.184.216.34/b.crt")
    _fetch("http://93.184.216.34/b.crt")
    assert len(captured_get) == 1


@pytest.mark.parametrize("url", ["http://[64:ff9b::a00:1]/x", "http://[::ffff:10.0.0.1]/x"])
def test_nat64_and_mapped_addresses_blocked(url):
    with pytest.raises(UnsafeUrl):
        check_url(url)


# ---------- 8. raízes não são relidas do disco a cada arquivo ----------

def test_trust_material_is_cached_until_directory_changes(roots_dir, monkeypatch):
    from tests.pdfgen import Cert
    calls = {"n": 0}
    real = sigmod.load_certs

    def counting(data):
        calls["n"] += 1
        return real(data)

    monkeypatch.setattr(sigmod, "load_certs", counting)
    sigmod.load_trust_material(roots_dir)
    first = calls["n"]
    sigmod.load_trust_material(roots_dir)
    assert calls["n"] == first
    (roots_dir / "nova.crt").write_bytes(Cert("Nova").pem)
    sigmod.load_trust_material(roots_dir)
    assert calls["n"] > first


# ---------- 9. erros internos não vazam; aviso quando o login está desligado ----------

def test_internal_error_text_is_not_returned_to_client(api, unsigned_pdf, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("segredo-interno C:\\caminho\\privado")

    monkeypatch.setattr(main, "validate_signatures", boom)
    r = api().post("/api/validate", files=[("files", ("a.pdf", unsigned_pdf.read_bytes(),
                                                       "application/pdf"))])
    [rep] = r.json()["reports"]
    assert rep["error"] and "segredo-interno" not in rep["error"]


def test_pdfa_crash_does_not_break_batch(api, unsigned_pdf, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("falha do veraPDF")

    monkeypatch.setattr(main, "check_pdfa", boom)
    r = api().post("/api/validate", files=[("files", ("a.pdf", unsigned_pdf.read_bytes(),
                                                       "application/pdf"))])
    assert r.status_code == 200
    assert "veraPDF" in r.json()["reports"][0]["pdfa"]["error"]


def test_startup_warns_when_auth_is_disabled(api, caplog):
    with caplog.at_level(logging.WARNING, logger="valida_sign"):
        with api():
            pass
    assert any("login desligado" in m.lower() for m in caplog.messages)
